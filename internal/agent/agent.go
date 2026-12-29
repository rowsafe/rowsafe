package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rowsafe/rowsafe/internal/secretstore"

	"github.com/rowsafe/rowsafe/collect"
	"github.com/rowsafe/rowsafe/internal/pgbackrest"
	"github.com/rowsafe/rowsafe/internal/pginspect"
	"github.com/rowsafe/rowsafe/pglog"
	"github.com/rowsafe/rowsafe/protocol"
	"github.com/rowsafe/rowsafe/release"
)

type state struct {
	HostID     string `json:"host_id"`
	AgentToken string `json:"agent_token"`
}

type Agent struct {
	cfg    Config
	log    *slog.Logger
	runner pgbackrest.Runner
	client *controlClient

	updater *Updater // nil when self-update is unavailable
	// ctrUpd: a Docker sidecar's container update (container_update.go).
	ctrUpd containerUpdateState

	// pusher moves spooled WAL to the repository (docker-sidecar mode only).
	pusher *spoolPusher

	mu      sync.Mutex
	watched []protocol.DatabaseSpec
	// monitored is what built-in monitoring covers (HeartbeatResponse.Monitored).
	monitored []protocol.DatabaseSpec

	// pgArchiveMode reads archive_mode; a restart task uses it to wait
	// until PostgreSQL answers again (tests replace it).
	pgArchiveMode func(context.Context, pginspect.Target) (string, error)

	// fastMu is held while the fast lane runs a restore point, so a
	// restart for an update waits for it.
	fastMu sync.Mutex
	// maintMu is held while the fast lane's side worker runs a maintenance
	// task (a health fix), for the same reason; maintBusy says one runs.
	maintMu   sync.Mutex
	maintBusy atomic.Bool
	// running counts the tasks being run (execute) in every lane, so a
	// stopping agent waits for their reports (waitTasks).
	running atomic.Int32
	// poolerBusy says a pooling task runs beside the fast lane (pooling.go).
	poolerBusy atomic.Bool

	// rewinds records copies and kept data directories (rewindState()).
	rewinds    *rewindStore
	rewindOnce sync.Once
	// inPlaceMu is held while a rewind in place, an undo or the deletion of
	// kept data runs: one at a time.
	inPlaceMu sync.Mutex
	// rewindOps runs the steps of a rewind in place (tests replace it).
	rewindOps inPlaceOps
	// engineControl replaces the engines' ServerControl (tests).
	engineControl ServerControl

	// stream is the WAL shippers of Rowsafe's own PostgreSQL backups (pgstream.go).
	stream streamState

	// files backs up the folders that go with databases (files.go).
	files     *filesRuntime
	filesOnce sync.Once
	// Rowsafe Storage credentials (storage.go); confMu serializes writes
	// of pgBackRest configs (tasks, credential rotation, repo moves).
	storage   managedStorage
	confMu    sync.Mutex
	syncTried sync.Map // stanza -> time of the last repo move attempt
	syncBusy  atomic.Bool
	stanzaMu  sync.Mutex // ensureStanza
	// second is the second copy and storage use (secondcopy.go).
	second secondCopyState
	// PostgreSQL updates and upgrades (software.go, updates.go, upgrade.go):
	// the newest software report, a nudge to refresh it, the upgrade
	// records, and seams for tests.
	swMu             sync.Mutex
	sw               *protocol.SoftwareReport
	swKick           chan struct{}
	upgrades         *upgradeStore
	upgradeOnce      sync.Once
	updateHelperFn   updateHelperFunc
	extOpsFn         func(protocol.DatabaseSpec, *taskLog) extensionOps // tests: what turning on a packaged extension needs (pg_extensions.go)
	pingDB           func(context.Context, protocol.DatabaseSpec) error
	checkArchivingFn func(context.Context, protocol.DatabaseSpec) error
	finishBackupsFn  func(context.Context, protocol.DatabaseSpec) error
	skipAnalyze      bool
	// Standby (standby*.go): the runtime, and its steps (tests replace them).
	sbOnce sync.Once
	sbRT   *standbyRuntime
	sbOps  standbyOps
	// sbLaneMu is held while the standby lane runs a task.
	sbLaneMu sync.Mutex

	// Fork (fork*.go): the runtime, and the steps a fork restore runs
	// (tests replace them).
	fkOnce sync.Once
	fkRT   *forkRuntime
	fkOps  forkOps
	// docker talks to the opt-in container control service (docker_control.go).
	docker dockerControl

	// copies records Guard's preview and safe copies (copyState()).
	copies     *copyStore
	copiesOnce sync.Once
	// copyPasswordMu serializes setting safe copies' passwords.
	copyPasswordMu sync.Mutex

	perms      permissionsState   // what root allowed (permissions.go)
	engTargets engineTargetsCache // engine_standby.go
	// hbAnswered is closed by the first heartbeat answer: from then on
	// the agent knows its databases (watched, monitored).
	hbAnswered     chan struct{}
	hbAnsweredOnce sync.Once

	// machine is the machine the agent runs on and its hold (machine.go);
	// machineSources are where its fingerprint comes from (tests).
	machine        machineState
	machineSources machineSources
	stopRun        context.CancelCauseFunc // Run's, once it runs
}

func New(cfg Config, logger *slog.Logger) *Agent {
	a := &Agent{cfg: cfg, log: logger, runner: pgbackrest.ExecRunner{}, pgArchiveMode: pginspect.ArchiveMode, swKick: make(chan struct{}, 1), hbAnswered: make(chan struct{})}
	u, reason := NewUpdater(cfg, logger)
	if u == nil {
		logger.Warn("agent self-update is off", "reason", reason)
	}
	a.updater = u
	if cfg.Sidecar() {
		a.pusher = newSpoolPusher(cfg.SpoolDir, cfg.SpoolStallAfter, logger, a.spoolCLI)
		a.pusher.healthFile = healthPath(cfg)
	}
	a.initSecondCopy()
	return a
}

// spoolCLI is the pusher's pgBackRest CLI for a stanza, once its config
// exists (written by adopt and before every task).
func (a *Agent) spoolCLI(stanza string) (pgbackrest.CLI, bool) {
	if _, err := os.Stat(a.cfg.configPath(stanza)); err != nil {
		return pgbackrest.CLI{}, false
	}
	return a.cli(protocol.DatabaseSpec{Stanza: stanza}), true
}

func (a *Agent) statePath() string { return filepath.Join(a.cfg.StateDir, "agent.json") }

// identityPurpose binds agent.json's seal (Windows) to what it is.
const identityPurpose = "agent.json"

// enrollWait is how long the first enrollment waits for a control plane
// that is briefly away.
var enrollWait = 5 * time.Minute

// ensureEnrolled loads saved credentials or enrolls with a one-time token.
func (a *Agent) ensureEnrolled(ctx context.Context) error {
	if data, err := secretstore.ReadFile(a.statePath(), identityPurpose); err == nil {
		var st state
		if err := json.Unmarshal(data, &st); err != nil {
			return fmt.Errorf("reading %s: %w", a.statePath(), err)
		}
		a.client = newControlClient(a.cfg.ControlURL, st.AgentToken)
		a.client.machine = a.machineKey
		a.log.Info("loaded agent identity", "host_id", st.HostID)
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if a.cfg.EnrollToken == "" {
		return fmt.Errorf("not enrolled: set ROWSAFE_ENROLL_TOKEN (create one with `rowsafe hosts enroll-token`)")
	}
	hostname, _ := os.Hostname()
	var resp protocol.EnrollResponse
	// A control plane away for a moment (a deploy) is asked again: the
	// token stays unused until it answers (transient.go).
	err := retryTransient(ctx, enrollWait, func(ctx context.Context) error {
		var err error
		resp, err = newControlClient(a.cfg.ControlURL, "").enroll(ctx, protocol.EnrollRequest{
			Token: a.cfg.EnrollToken, Hostname: hostname, AgentVersion: Version,
		})
		return err
	})
	if err != nil {
		return fmt.Errorf("enrolling: %w", err)
	}
	data, _ := json.MarshalIndent(state{HostID: resp.HostID, AgentToken: resp.AgentToken}, "", "  ")
	if err := os.MkdirAll(a.cfg.StateDir, 0o700); err != nil {
		return err
	}
	if err := secretstore.WriteFile(a.statePath(), identityPurpose, data); err != nil { // sealed on Windows
		return err
	}
	_ = secretstore.Delete(a.cfg.StateDir, secretstore.EnrollToken) // used up (Windows keeps it there until now)
	a.client = newControlClient(a.cfg.ControlURL, resp.AgentToken)
	a.client.machine = a.machineKey
	a.log.Info("enrolled; the enrollment token is now used up and can be removed from the environment", "host_id", resp.HostID)
	// A new server: its machine is this one, whatever a copied disk says
	// (machine.go).
	if cur := a.currentMachine(); cur != nil {
		if err := a.recordMachine(cur); err != nil {
			return fmt.Errorf("recording this server's machine: %w", err)
		}
		a.touchSeen()
	}
	return nil
}

// Run heartbeats and executes tasks one at a time until ctx is cancelled.
// It returns ErrRestartForUpdate when systemd should start another version.
func (a *Agent) Run(ctx context.Context) error {
	// WAL shippers (pgstream.go) stop with the agent.
	a.streamRun(ctx)
	if err := a.startLocalControl(ctx); err != nil { // localcontrol.go: without an account
		return err
	}
	// A copy of this server on another machine holds before anything
	// writes to storage (machine.go).
	_, statErr := os.Stat(a.statePath())
	if err := a.machineStart(ctx, statErr == nil); err != nil {
		return fmt.Errorf("checking this server's machine: %w", err)
	}
	if a.heldNow() != nil {
		if err := a.ensureEnrolled(ctx); err != nil {
			return err
		}
		return a.runHeld(ctx)
	}
	if a.pusher != nil {
		if err := SidecarStartupCheck(a.cfg); err != nil {
			return err
		}
		// WAL keeps moving to the repository whatever the control plane
		// does: the pusher starts before enrollment and never waits for it.
		pctx, cancel := context.WithCancel(ctx)
		defer cancel()
		go a.pusher.Run(pctx)
	}
	if a.updater != nil {
		if err := a.updater.Startup(); err != nil {
			return fmt.Errorf("update state: %w", err)
		}
	}
	if err := a.ensureEnrolled(ctx); err != nil {
		return err
	}
	full := fullPlatform() // false: the Windows preview (platform.go)
	// Rowsafe Storage: credentials before any work that needs the repository.
	a.startStorage(ctx)
	// Recover from a previous process that died mid-task: remove its
	// scratch clusters and close the task it was running, so the control
	// plane doesn't wait for a lease to expire before scheduling again.
	a.cleanupStaleDrills()
	// Copies and kept data outlive tasks: start copies again (the agent's
	// restart stopped them), roll back a rewind in place that was
	// interrupted, and delete what expired, even with no control plane.
	a.recoverRewinds(ctx)
	if full {
		a.recoverCopies(ctx) // Guard copies: same, see copies_state.go
	}
	a.reportInterrupted(ctx)
	ctx, cancelRun := context.WithCancelCause(ctx)
	cancel := func() { cancelRun(nil) }
	// On the way out, stop every lane, then give the tasks they run (a Mark,
	// a fence, a health fix...) time to send their outcome: none of them
	// is kept on disk for the next process.
	defer func() {
		cancel()
		if !a.waitTasks(shutdownGrace) {
			a.log.Warn("stopping with tasks still running; the control plane closes them when their lease ends", "tasks", a.running.Load())
		}
	}()
	if full {
		a.startEngines(ctx) // engines' background work (e.g. MongoDB's oplog copying)
	}
	// machine.go: another machine (or the control plane saying so) stops
	// everything; the agent starts again held.
	a.stopRun = cancelRun
	go a.machineLoop(ctx, cancelRun)
	go a.heartbeatLoop(ctx)
	go a.fastLane(ctx)
	go a.rewindHousekeeping(ctx)
	// Rowsafe Storage credentials (storage.go): for this server's own
	// backups, or a standby's of a primary on Rowsafe Storage.
	go a.managedStorageLoop(ctx)
	if full {
		go a.filesLoop(ctx)   // files.go: folder snapshots and the files lane
		go a.standbyLoop(ctx) // fences, primaries seen from standbys (standby.go)
		go a.standbyLane(ctx)
		go a.forkLoop(ctx) // fork.go: rolls back an interrupted fork restore, deletes expired kept data
		a.startSecondCopy(ctx)
		go a.relNamesLoop(ctx)    // Find the moment: names of tables emptied or dropped later
		go a.migrateReporter(ctx) // move-in progress (migrate_status.go)
		go a.softwareLoop(ctx)
		go a.upgradeHousekeeping(ctx)
		go a.copiesHousekeeping(ctx)
		go a.securityLoop(ctx) // security.go
	}
	// Built-in monitoring (package collect): metrics every minute, beside
	// the task loop and never blocking it.
	go collect.Run(ctx, collect.Options{Log: a.log, PGUser: a.cfg.PGUser,
		Databases: a.monitoredDatabases, Engine: a.monitorEngine, Poolers: a.poolerSources,
		Send: func(ctx context.Context, r protocol.MonitoringReport) (ack protocol.MonitoringAck, err error) {
			return ack, a.client.post(ctx, "/v1/agent/monitoring", r, &ack)
		}})
	// The databases' own logs (package pglog; other engines through
	// EngineLogs): redacted here, sent every few seconds.
	go pglog.Run(ctx, pglog.Options{Log: a.log, PGUser: a.cfg.PGUser, StateDir: a.cfg.StateDir, Sidecar: a.cfg.Sidecar(),
		Databases: a.monitoredDatabases, Locate: a.locateLog, Send: func(ctx context.Context, b protocol.LogBatch) (ack protocol.LogAck, err error) {
			return ack, a.client.post(ctx, "/v1/agent/logs", b, &ack)
		}})

	a.finishContainerUpdate(ctx) // container_update.go: before any other work
	backoff := a.cfg.PollInterval
	for {
		// Updates only happen here, between tasks, so a backup or drill is
		// never interrupted by an agent restart.
		if err := a.updater.Tick(ctx); err != nil {
			if errors.Is(err, ErrRestartForUpdate) {
				a.fastMu.Lock()   // let a restore point in progress finish
				a.maintMu.Lock()  // and a health fix
				a.sbLaneMu.Lock() // and a fence or promotion (standby.go)
				poolerMu.Lock()   // and a pooling task (pooling.go)
			}
			return err
		}
		if a.updater.InProbation() {
			// A new version proves itself before it takes on work.
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
			}
			continue
		}
		task, err := a.client.claim(ctx)
		if ctx.Err() != nil {
			if cause := context.Cause(ctx); errors.Is(cause, ErrMachineHold) {
				return cause
			}
			return nil
		}
		if isUnauthorized(err) {
			backoff = RevokedBackoff // the heartbeat loop explains why
		} else if err != nil {
			a.log.Warn("claiming task failed", "err", err)
			backoff = min(backoff*2, 2*time.Minute)
		} else {
			backoff = a.cfg.PollInterval
		}
		if task != nil {
			a.execute(ctx, task, !slices.Contains(fastLaneTypes, task.Type))
			continue // there may be more queued work
		}
		select {
		case <-ctx.Done():
			if cause := context.Cause(ctx); errors.Is(cause, ErrMachineHold) {
				return cause
			}
			return nil
		case <-time.After(backoff):
		}
	}
}

// fastLaneTypes are claimed by the fast lane. They are short, and must not
// wait behind a backup or drill that can take hours.
var fastLaneTypes = []string{protocol.TaskRestorePoint, protocol.TaskCopySchema}

// sideTypes run beside the fast lane, one at a time: health fixes (such as
// ending a session that blocks others), and the Rewind steps people wait
// for in the dashboard (compare, bring back rows, delete a copy or the kept
// data), so they never wait behind a backup or a copy being restored.
var sideTypes = []string{protocol.TaskMaintenance, protocol.TaskRewindCompare, protocol.TaskRewindRows,
	protocol.TaskRewindDrop, protocol.TaskRewindCleanup,
	protocol.TaskFindMoment,        // read-only; people wait for it in the dashboard
	protocol.TaskDBAdmin,           // Databases & users: people wait for it in the dashboard
	protocol.TaskBackupPassphrase,  // cloud servers: people wait for it in the dashboard
	protocol.TaskServerFirewall,    // cloud servers: the firewall changes as soon as people ask
	protocol.TaskServerCertificate, // cloud servers: never waits behind a backup (server_cert.go)
	protocol.TaskMigrate,           // move in: key, check, switchover... (migrate.go)
	protocol.TaskSettings,
	protocol.TaskSecurityScan, protocol.TaskSecurityFix, // security.go
	protocol.TaskPermissions, protocol.TaskPermissionsRemove} // permissions.go: people wait for it in the dashboard

// fastLaneClaim is what the fast lane asks for: restore points, and a side
// task unless one is running already. Side tasks run beside the lane, one
// at a time, so a long VACUUM never holds up a restore point.
func (a *Agent) fastLaneClaim() []string {
	types := slices.Clone(fastLaneTypes)
	if !a.maintBusy.Load() {
		types = append(types, sideTypes...)
	}
	if !a.poolerBusy.Load() {
		types = append(types, poolerTypes...)
	}
	return types
}

// poolerTypes run beside the fast lane, one at a time, and never behind a
// backup or a health fix: pointing PgBouncer at a new primary after a
// failover can't wait.
var poolerTypes = []string{protocol.TaskPoolerRetarget, protocol.TaskPooling}

// runPooler runs a pooling task beside the fast lane.
func (a *Agent) runPooler(ctx context.Context, task *protocol.Task) {
	a.poolerBusy.Store(true)
	go func() {
		defer a.poolerBusy.Store(false)
		a.execute(ctx, task, false)
	}()
}

// runMaintenance runs a maintenance task beside the fast lane.
func (a *Agent) runMaintenance(ctx context.Context, task *protocol.Task) {
	a.maintBusy.Store(true)
	a.maintMu.Lock()
	go func() {
		defer func() {
			a.maintMu.Unlock()
			a.maintBusy.Store(false)
		}()
		a.execute(ctx, task, false)
	}()
}

// fastLane claims and runs restore points (and starts maintenance tasks)
// alongside the main loop.
func (a *Agent) fastLane(ctx context.Context) {
	backoff := a.cfg.PollInterval
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if a.updater.InProbation() {
			continue
		}
		a.fastMu.Lock()
		task, err := a.client.claimTypes(ctx, a.fastLaneClaim())
		switch {
		case ctx.Err() != nil:
		case isUnauthorized(err):
			backoff = RevokedBackoff
		case err != nil:
			a.log.Warn("claiming a restore point failed", "err", err)
			backoff = min(backoff*2, 2*time.Minute)
		default:
			backoff = a.cfg.PollInterval
			switch {
			case task == nil:
			case slices.Contains(sideTypes, task.Type):
				a.runMaintenance(ctx, task)
				backoff = 0
			case slices.Contains(poolerTypes, task.Type):
				a.runPooler(ctx, task)
				backoff = 0
			default:
				a.execute(ctx, task, false)
				backoff = 0 // there may be more
			}
		}
		a.fastMu.Unlock()
	}
}

func (a *Agent) heartbeatLoop(ctx context.Context) {
	hostname, _ := os.Hostname()
	t := time.NewTicker(a.cfg.HeartbeatPeriod)
	defer t.Stop()
	for {
		built := time.Now()
		var slow []string // the parts that took over a second, for the warning below
		timed := func(name string, f func()) {
			t0 := time.Now()
			f()
			if d := time.Since(t0); d > time.Second {
				slow = append(slow, fmt.Sprintf("%s %s", name, d.Round(100*time.Millisecond)))
			}
		}
		req := protocol.HeartbeatRequest{Hostname: hostname, AgentVersion: Version, Platform: release.Platform(), Mode: a.cfg.Mode}
		req.Machine = a.currentMachine() // machine.go
		req.Update = a.updateReport()    // container_update.go
		// The Windows preview (platform.go) reports backups, copies and
		// Pulse; none of the rest.
		full := fullPlatform()
		req.Features = []string{protocol.FeatureDBAdminVerifier} // dbadmin.go: a new owner from the requester's verifier
		timed("archiving", func() { req.Archivers = a.archiverStats(ctx) })
		timed("rewinds", func() { req.Rewinds = append(a.rewindState().states(), a.engineRewindStates()...) })
		timed("managed storage", func() { req.ManagedStorage = a.storageStatus() }) // Rowsafe Storage or own bucket (storage.go)
		if full {
			req.Features = append(req.Features,
				protocol.FeatureQuickSnapshots, // snapshots every few minutes for OpenSearch, Qdrant and Meilisearch (protocol/snapshots.go)
				protocol.FeatureFilesFrom,      // files_restore.go: another server's own folders restored onto this one
				protocol.FeatureForkOwnRepo,    // fork_restore.go: a lost source's backups read with this server's own storage
				protocol.FeatureForkVerify,     // fork_verify.go: restore tests of other servers' databases
				protocol.FeatureSnapshotMove)   // Take it with you for OpenSearch, Qdrant and Meilisearch (snapshot_move.go)
		}
		if full && !a.cfg.Sidecar() {
			req.Features = append(req.Features, protocol.FeatureServerCertificate, // server_cert.go: PostgreSQL's files are the agent's to change
				protocol.FeatureServerCertificateEngines,     // and MySQL's, MariaDB's and Valkey's set up by the installer (EngineCertificates)
				protocol.FeatureServerCertificateClickHouse,  // and ClickHouse's (internal/engine/clickhouse/cert.go)
				protocol.FeatureServerCertificateOpenSearch,  // and OpenSearch's (internal/engine/opensearch/cert.go)
				protocol.FeatureServerCertificateQdrant,      // and Qdrant's (internal/engine/qdrant/cert.go)
				protocol.FeatureServerCertificateMeilisearch) // and Meilisearch's TLS front (internal/engine/meilisearch/cert.go)
		}
		if full {
			timed("restart", func() { req.RestartPorts, req.RestartActions = a.restartPorts(), a.helperActions() })
			timed("permissions", func() { req.PermissionsHeartbeat = a.permissionsHeartbeat() }) // permissions.go, before Software (a changed allow list refreshes it)
			timed("storage", func() { req.Storage, req.SecondCopies = a.storageReports(), a.secondCopyStatuses() })
			timed("software", func() { req.Software = a.softwareForHeartbeat() })
			timed("docker", func() { req.DockerControl = a.dockerControlReport(ctx) })
			timed("copies", func() { req.Copies = a.copiesReport() })
			timed("standby", func() { req.StandbyHeartbeat = a.standbyHeartbeat(ctx) })
			timed("fork", func() { req.ForkHeartbeat = a.forkHeartbeat() })                 // fork.go
			timed("pooler", func() { req.Pooler = a.poolerStatus(ctx) })                    // pooling.go
			timed("pooler databases", func() { req.PoolerDatabases = a.poolerDatabases() }) // for Standby's pooler_retarget (pooling.go)
		}
		if d := time.Since(built); d > 10*time.Second {
			a.log.Warn("putting the heartbeat together took long; the control plane may think this server is offline",
				"took", d.Round(time.Millisecond), "slow", strings.Join(slow, ", "))
		}
		resp, err := a.client.heartbeat(ctx, req)
		if isUnauthorized(err) {
			stop := "sudo systemctl disable --now rowsafe-agent"
			if !full {
				stop = "rowsafe-agent.exe service uninstall, as an administrator"
			}
			if a.cfg.Sidecar() {
				stop = "remove the agent container, or give it a new state volume and ROWSAFE_ENROLL_TOKEN"
			}
			a.log.Error("the control plane rejected this agent's token: the host was removed from Rowsafe. " +
				"Stop the agent (" + stop + ") or re-enroll it; retrying in " + RevokedBackoff.String())
			select {
			case <-ctx.Done():
				return
			case <-time.After(RevokedBackoff):
			}
			continue
		}
		if err != nil && ctx.Err() == nil {
			a.log.Warn("heartbeat failed", "err", err)
		} else if err == nil && resp.Machine != nil && (resp.Machine.Hold || resp.Machine.Wait) && a.stopRun != nil {
			// Another machine is this server (machine.go): nothing else in
			// the answer is for this one.
			a.onMachineInstruction(resp.Machine, a.stopRun)
			return
		} else if err == nil {
			a.mu.Lock()
			a.watched = resp.Databases
			a.monitored = resp.Monitored
			a.mu.Unlock()
			if a.hbAnswered != nil {
				a.hbAnsweredOnce.Do(func() { close(a.hbAnswered) })
			}
			saveWatched(a.cfg, resp.Databases)
			if a.pusher != nil {
				a.ensureConfigs(ctx, resp.Databases)
			}
			if full && a.syncBusy.CompareAndSwap(false, true) { // storage changed: move to the new repository
				go func(dbs []protocol.DatabaseSpec) {
					defer a.syncBusy.Store(false)
					a.syncRepos(ctx, dbs)
				}(resp.Databases)
			}
			a.updater.OnHeartbeat(resp.Update)
			a.ctrUpd.heartbeatOK() // container_update.go
			a.rewindState().setExpiries(resp.RewindExpires, time.Now())
			if full {
				a.setEngineRewindExpiries(resp.RewindExpires)
				a.onCopiesUpdate(ctx, resp.Copies)
				a.applyStandbyInstructions(resp.StandbyInstructions)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// monitoredDatabases is what built-in monitoring covers: every database of
// the host, including ones not adopted yet.
func (a *Agent) monitoredDatabases() []protocol.DatabaseSpec {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.monitored)
}

// RevokedBackoff is how long the agent waits between attempts once the
// control plane rejects its token (401), instead of polling every few seconds.
var RevokedBackoff = 10 * time.Minute

func isUnauthorized(err error) bool {
	var he *httpError
	return errors.As(err, &he) && he.Status == http.StatusUnauthorized
}

func (a *Agent) archiverStats(ctx context.Context) []protocol.ArchiverStats {
	a.mu.Lock()
	watched := append([]protocol.DatabaseSpec(nil), a.watched...)
	a.mu.Unlock()
	var out []protocol.ArchiverStats
	a.stopIdleShippers(watched) // pgstream.go
	for _, db := range watched {
		if !isPostgres(db) {
			if stats, ok := a.engineArchiver(ctx, db); ok {
				out = append(out, stats)
			}
			continue
		}
		if a.streamed(db) {
			stats := a.streamArchiver(ctx, db) // pgstream.go: WAL streams from a slot
			stats.BackupMethod = protocol.BackupMethodStream
			out = append(out, stats)
			continue
		}
		stats, err := pginspect.Archiver(ctx, a.target(db))
		stats.DatabaseID, stats.BackupMethod = db.ID, protocol.BackupMethodPgBackRest
		if err != nil {
			stats.Error = err.Error()
		} else if a.pusher != nil {
			stats = sidecarArchiverStats(stats, a.pusher.Report(db.Stanza))
		}
		out = append(out, stats)
	}
	return out
}

func (a *Agent) target(db protocol.DatabaseSpec) pginspect.Target {
	return pginspect.Target{SocketDir: db.SocketDir, Port: db.Port, User: a.cfg.PGUser}
}

// execute runs one task and reports the outcome. Reporting is retried so a
// brief control plane outage doesn't lose a finished backup. Only the main
// lane persists its task for crash recovery (persist); a restore point or
// health fix interrupted by a crash is closed by its lease.
func (a *Agent) execute(ctx context.Context, task *protocol.Task, persist bool) {
	a.running.Add(1)
	defer a.running.Add(-1)
	log := a.log.With("task_id", task.ID, "type", task.Type)
	log.Info("task started")
	start := time.Now()
	if persist {
		a.saveRunning(runningTask{ID: task.ID, Type: task.Type, StartedAt: start.UTC()})
	}

	tctx, cancel := context.WithTimeout(ctx, protocol.TaskTimeout(task.Type))
	defer cancel()
	tl := &taskLog{}
	result, err := a.runTask(tctx, task, tl)
	if errors.Is(err, errRebooting) && persist && ctx.Err() != nil {
		// Reporting now would close the task as failed before the server is back:
		// the agent after the reboot reports how it went (reportInterrupted, afterReboot).
		log.Info("the server is rebooting; the agent reports this task once it is back")
		return
	}
	if errors.Is(err, errHandedOver) && ctx.Err() != nil { // container_update.go: the next agent reports it
		log.Info("stopped while the agent's container is replaced; the next agent reports the task")
		return
	}

	secrets := a.secretValues() // taskerror.go
	req := protocol.CompleteRequest{Status: protocol.StatusSucceeded, Log: protocol.Redact(tl.String(), secrets...)}
	if result != nil {
		req.Result, _ = json.Marshal(result)
	}
	if err != nil {
		req.Status = protocol.StatusFailed
		req.Error = protocol.Redact(err.Error(), secrets...)
		if te := a.taskErrorOf(err); te != nil {
			req.ErrorInfo = te
			if te.Detail != "" && !containsLine(req.Log, te.Detail) {
				req.Log += te.Tool + " output (last lines):\n" + te.Detail + "\n"
			}
			log = log.With("error_code", te.Code)
		}
		if ctx.Err() != nil {
			req.Error = "the agent was stopped while this task was running: " + req.Error
		}
		log.Error("task failed", "err", err, "duration", time.Since(start).Round(time.Second).String())
	} else {
		log.Info("task succeeded", "duration", time.Since(start).Round(time.Second).String())
	}
	req.Log = clipLog(req.Log, maxReportLog)
	if a.report(ctx, log, task.ID, req) {
		if persist {
			a.clearRunning()
		}
	} else if persist {
		// Keep the outcome on disk; the next agent process sends it.
		a.saveRunning(runningTask{ID: task.ID, Type: task.Type, StartedAt: start.UTC(), Report: &req})
	}
}

// shutdownGrace is how long a stopping agent waits for running tasks to
// report: a cancelled task's report gets one attempt of up to 30 seconds
// (report); systemd waits 120 seconds (TimeoutStopSec) before it kills
// the agent.
const shutdownGrace = 40 * time.Second

// waitTasks waits up to grace for the tasks being run to finish, and
// reports whether they did.
func (a *Agent) waitTasks(grace time.Duration) bool {
	deadline := time.Now().Add(grace)
	for a.running.Load() > 0 {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}

// maxReportLog is the most of a task's log a report carries (the control
// plane caps request bodies at 1 MiB); a longer log keeps its first and
// last lines. A refused report is sent again with at most minReportLog.
const (
	maxReportLog = 256 << 10
	minReportLog = 16 << 10
)

// clipLog keeps the first quarter and the last three quarters of n bytes of
// a long log, cut at line breaks, with a line saying how much was left out.
func clipLog(s string, n int) string {
	if len(s) <= n {
		return s
	}
	head, tailStart := s[:n/4], len(s)-n*3/4
	if i := strings.LastIndexByte(head, '\n'); i > 0 {
		head = head[:i+1]
	}
	if i := strings.IndexByte(s[tailStart:], '\n'); i >= 0 && tailStart+i+1 < len(s) {
		tailStart += i + 1
	}
	return head + fmt.Sprintf("... %d bytes of the log left out ...\n", tailStart-len(head)) + s[tailStart:]
}

// report sends a task outcome, retrying transient failures. It returns false
// if the outcome could not be delivered and should be kept for later. When
// the agent is shutting down it still makes one short attempt.
func (a *Agent) report(ctx context.Context, log *slog.Logger, taskID string, req protocol.CompleteRequest) bool {
	shrunk := false
	for attempt := 1; ; attempt++ {
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		err := a.client.complete(actx, taskID, req)
		cancel()
		if err == nil {
			return true
		}
		var he *httpError
		if errors.As(err, &he) && he.Status == 400 && req.ErrorInfo != nil {
			// A control plane from before error_info: send the outcome without it.
			req.ErrorInfo = nil
			continue
		}
		if errors.As(err, &he) && (he.Status == 400 || he.Status == 413) && !shrunk {
			// Too large, or a result this control plane can't read: send the
			// outcome with a shorter log and, if it had one, without the
			// result, as a failure that says why (rather than losing it).
			shrunk = true
			log.Warn("control plane refused the task report; sending a shorter one", "err", err)
			req.Log = clipLog(req.Log, minReportLog)
			if len(req.Result) > 0 {
				req.Result = nil
				if req.Status == protocol.StatusSucceeded {
					req.Status = protocol.StatusFailed
					req.Error = fmt.Sprintf("the task finished but the control plane refused its result (HTTP %d): %s", he.Status, he.Msg)
				}
			}
			continue
		}
		if errors.As(err, &he) && he.Status < 500 && he.Status != 408 && he.Status != 429 {
			// The task is no longer ours (already closed or reaped).
			log.Error("control plane rejected task report", "err", err)
			return true
		}
		if ctx.Err() != nil || attempt >= 20 {
			log.Error("could not report task result; will retry after restart", "err", err)
			return false
		}
		log.Warn("reporting task result failed, retrying", "err", err)
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(attempt) * 5 * time.Second):
		}
	}
}

// runningTask is persisted while a task runs, so a restarted agent can tell
// the control plane what happened to it.
type runningTask struct {
	ID        string                    `json:"id"`
	Type      string                    `json:"type"`
	StartedAt time.Time                 `json:"started_at"`
	Report    *protocol.CompleteRequest `json:"report,omitempty"` // outcome not yet delivered
}

func (a *Agent) runningPath() string { return filepath.Join(a.cfg.StateDir, "running-task.json") }

func (a *Agent) saveRunning(t runningTask) {
	data, _ := json.Marshal(t)
	if err := writeFileAtomic(a.runningPath(), data, 0o600); err != nil {
		a.log.Warn("saving running task state", "err", err)
	}
}

func (a *Agent) clearRunning() {
	if err := os.Remove(a.runningPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		a.log.Warn("clearing running task state", "err", err)
	}
}

// reportInterrupted closes the task a previous agent process was running
// when it died, or delivers the outcome it could not send.
func (a *Agent) reportInterrupted(ctx context.Context) {
	data, err := os.ReadFile(a.runningPath())
	if err != nil {
		return
	}
	var t runningTask
	if json.Unmarshal(data, &t) != nil || t.ID == "" {
		a.clearRunning()
		return
	}
	cleanup := "any scratch drill cluster has been removed"
	switch t.Type {
	case protocol.TaskRewindInPlace, protocol.TaskRewindUndo:
		cleanup = "the interrupted rewind was rolled back when the agent started again: the database runs on the data it had before (see the agent's log)"
	case protocol.TaskRewindCopy:
		cleanup = "the half-restored copy has been removed"
	case protocol.TaskPreviewMigration, protocol.TaskSafeCopy:
		cleanup = "the unfinished copy has been removed; nothing was changed on production"
	case protocol.TaskUpgrade, protocol.TaskUpgradeUndo:
		cleanup = "the root helper finishes (or rolls back) on its own and the agent follows it through; the database's Upgrade page shows where it stands"
	case protocol.TaskUpgradeRehearsal:
		cleanup = "the rehearsal's scratch copy has been removed; production was not touched"
	}
	req := protocol.CompleteRequest{
		Status: protocol.StatusFailed,
		Error: fmt.Sprintf("the agent stopped while this %s task was running (started %s): crash, kill or reboot; %s",
			t.Type, t.StartedAt.Format(time.RFC3339), cleanup),
	}
	if t.Report == nil && t.Type == protocol.TaskAgentContainerUpdate {
		a.ctrUpd.pending = &t // container_update.go: finished once the heartbeat runs
		return
	}
	if t.Report != nil {
		req = *t.Report
	} else if t.Type == protocol.TaskReboot {
		if r, ok := a.afterReboot(ctx, t.ID); ok {
			req = r
		}
	}
	log := a.log.With("task_id", t.ID, "type", t.Type)
	log.Warn("reporting task interrupted by an agent restart", "status", req.Status)
	if a.report(ctx, log, t.ID, req) {
		a.clearRunning()
	}
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	// A temporary file of its own (created exclusively, never a planted
	// one or a symlink), in the same directory so the rename is atomic.
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	done := false
	defer func() {
		if !done {
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	done = true
	return nil
}
