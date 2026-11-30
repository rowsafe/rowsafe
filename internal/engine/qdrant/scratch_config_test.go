package qdrant

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// customerConfig is a /etc/qdrant/config.yaml someone wrote by hand on a
// server with Qdrant's Debian package: TLS with client certificates, keys,
// metrics on a port of their own, a temp folder, audit and log files, and
// snapshots kept in S3.
const customerConfig = `
log_level: INFO
logger:
  on_disk:
    enabled: true
    log_file: /var/log/qdrant/qdrant.log
storage:
  storage_path: /var/lib/qdrant/storage
  snapshots_path: /var/lib/qdrant/snapshots
  temp_path: /var/lib/qdrant/tmp
  snapshots_config:
    snapshots_storage: s3
    s3_config:
      bucket: their-snapshots
service:
  host: 0.0.0.0
  http_port: 6333
  grpc_port: 6334
  metrics_port: 9090
  enable_tls: true
  verify_https_client_certificate: true
  api_key: their-admin-key
  alt_api_key: their-alt-key
  read_only_api_key: their-read-only-key
  jwt_rbac: true
  static_content_dir: /var/lib/qdrant/static
  enable_snapshot_url_recovery: true
tls:
  cert: /etc/qdrant/tls/cert.pem
  key: /etc/qdrant/tls/key.pem
  ca_cert: /etc/qdrant/tls/ca.pem
audit:
  enabled: true
  dir: /var/lib/qdrant/audit
inference:
  address: https://inference.example
`

// TestScratchConfigOverridesSystemConfig: Qdrant's Debian package reads
// /etc/qdrant/config.yaml beneath the temporary server's own file. Merged
// the way Qdrant merges them, the temporary server must still listen in
// plain HTTP on 127.0.0.1 only, behind its own key alone, and write only in
// its own folder, whatever production's file says (with the installer's
// enable_tls: true it spoke HTTPS and every Proof failed).
func TestScratchConfigOverridesSystemConfig(t *testing.T) {
	dir := t.TempDir()
	s := scratch{Dir: dir}
	st := scratchState{Bin: "/usr/bin/qdrant", HTTPPort: 35511, Key: "scratch-key", Version: 1_19_02}
	if err := s.writeConfig(st); err != nil {
		t.Fatal(err)
	}
	ours := readYAML(t, s.configFile())

	for name, prod := range map[string]map[string]any{
		"installer (--listen-public)": installerConfig(t, "0.0.0.0", "true"),
		"hand-written":                parseYAML(t, customerConfig),
	} {
		t.Run(name, func(t *testing.T) {
			eff := mergeConfig(mergeConfig(map[string]any{}, prod), ours)
			for path, want := range map[string]any{
				"service.host":                               "127.0.0.1",
				"service.http_port":                          35511,
				"service.grpc_port":                          nil,
				"service.metrics_port":                       nil,
				"service.enable_tls":                         false,
				"service.verify_https_client_certificate":    false,
				"service.api_key":                            "scratch-key",
				"service.alt_api_key":                        nil,
				"service.read_only_api_key":                  nil,
				"service.jwt_rbac":                           false,
				"service.enable_static_content":              false,
				"service.static_content_dir":                 nil,
				"service.enable_snapshot_url_recovery":       false,
				"cluster.enabled":                            false,
				"tls":                                        nil,
				"audit":                                      nil,
				"inference":                                  nil,
				"logger.on_disk.enabled":                     false,
				"storage.storage_path":                       filepath.Join(dir, "storage"),
				"storage.snapshots_path":                     filepath.Join(dir, "snapshots"),
				"storage.temp_path":                          nil,
				"storage.snapshots_config.snapshots_storage": "local",
				"telemetry_disabled":                         true,
			} {
				got, ok := lookup(eff, path)
				if !ok {
					t.Errorf("%s isn't set: the temporary server would take production's or Qdrant's default", path)
					continue
				}
				if got != want {
					t.Errorf("%s = %#v, want %#v", path, got, want)
				}
			}
		})
	}
}

// installerConfig runs scripts/install.sh's qdrant_config HOST TLS.
func installerConfig(t *testing.T, host, tls string) map[string]any {
	t.Helper()
	src, err := os.ReadFile("../../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`(?ms)^qdrant_config\(\) \{\n.*?^\}\n`).Find(src)
	if fn == nil {
		t.Fatal("qdrant_config isn't in scripts/install.sh")
	}
	script := "QDRANT_DATA=/var/lib/qdrant QDRANT_ENV_FILE=/etc/qdrant/env QDRANT_TLS_DIR=/etc/ssl/rowsafe-qdrant\n" + string(fn) +
		"qdrant_config '" + host + "' " + tls + "\n"
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("qdrant_config: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "enable_tls: "+tls) {
		t.Fatalf("qdrant_config didn't set enable_tls: %s\n%s", tls, out)
	}
	return parseYAML(t, string(out))
}

func readYAML(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return parseYAML(t, string(data))
}

func parseYAML(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("not YAML: %v\n%s", err, s)
	}
	return m
}

// mergeConfig merges over into base the way Qdrant's configuration loader
// (the config crate) layers its files: tables merge key by key, anything
// else (a null included) replaces what was there.
func mergeConfig(base, over map[string]any) map[string]any {
	for k, v := range over {
		if vm, ok := v.(map[string]any); ok {
			bm, _ := base[k].(map[string]any)
			if bm == nil {
				bm = map[string]any{}
			}
			base[k] = mergeConfig(bm, vm)
			continue
		}
		base[k] = v
	}
	return base
}

func lookup(m map[string]any, path string) (any, bool) {
	parts := strings.Split(path, ".")
	var cur any = m
	for _, p := range parts {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = mm[p]; !ok {
			return nil, false
		}
	}
	return cur, true
}
