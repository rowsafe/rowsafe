package agent

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// A PostgreSQL container can run as any uid (`user: "10002:10002"`), and the
// agent beside it must run as the same one. The published image has a user
// for the postgres images' own uids only (999, or 70 for Alpine). Tools it
// starts look the uid up: the scratch PostgreSQL of Proof and Rewind copies
// needs a name for peer authentication. So for a uid without a user, the
// agent writes a passwd and a group file in which it is "postgres", and has
// the tools read them with nss_wrapper, as the official postgres image does
// for initdb. Nothing is written outside the agent's state directory.

// containerUserName is the name a uid without a user gets.
const containerUserName = "postgres"

// nssWrapperGlobs are where libnss_wrapper is (Debian's libnss-wrapper).
var nssWrapperGlobs = []string{"/usr/lib/*/libnss_wrapper.so", "/usr/lib/libnss_wrapper.so"}

// containerUserAdopted: AdoptContainerUser gave this process's uid a name.
var containerUserAdopted bool

// AdoptContainerUser gives a sidecar's uid a name when the image has none.
// It must run before anything else is started. It does nothing for the
// image's own user, outside sidecar mode, or in an image without
// nss_wrapper (SidecarStartupCheck then says what to do).
func AdoptContainerUser(cfg Config) error {
	uid, gid := os.Geteuid(), os.Getegid()
	if !cfg.Sidecar() || uid <= 0 {
		return nil
	}
	if _, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		return nil
	}
	lib := findNSSWrapper()
	if lib == "" {
		return nil
	}
	if err := checkOwnVolume(cfg.StateDir, "state", uid, gid); err != nil {
		return err
	}
	passwd, _ := os.ReadFile("/etc/passwd")
	group, _ := os.ReadFile("/etc/group")
	pf, gf := filepath.Join(cfg.StateDir, "nss-passwd"), filepath.Join(cfg.StateDir, "nss-group")
	if err := writeFileAtomic(pf, []byte(passwdWith(string(passwd), uid, gid, cfg.StateDir)), 0o600); err != nil {
		return fmt.Errorf("writing the container user's passwd file: %w", err)
	}
	if err := writeFileAtomic(gf, []byte(groupWith(string(group), gid)), 0o600); err != nil {
		return fmt.Errorf("writing the container user's group file: %w", err)
	}
	preload := lib
	if cur := os.Getenv("LD_PRELOAD"); cur != "" {
		preload += ":" + cur
	}
	for k, v := range map[string]string{"LD_PRELOAD": preload, "NSS_WRAPPER_PASSWD": pf, "NSS_WRAPPER_GROUP": gf,
		// Go looks users up in /etc/passwd itself, and falls back to these.
		"USER": containerUserName, "HOME": cfg.StateDir} {
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	containerUserAdopted = true
	return nil
}

func findNSSWrapper() string {
	for _, g := range nssWrapperGlobs {
		if m, _ := filepath.Glob(g); len(m) > 0 {
			return m[0]
		}
	}
	return ""
}

// withoutName drops name's line from a passwd or group file.
func withoutName(file, name string) string {
	var b strings.Builder
	for l := range strings.Lines(file) {
		if !strings.HasPrefix(l, name+":") && strings.TrimSpace(l) != "" {
			b.WriteString(strings.TrimRight(l, "\n") + "\n")
		}
	}
	return b.String()
}

// passwdWith is passwd with containerUserName as uid:gid, in place of the
// image's own user of that name.
func passwdWith(passwd string, uid, gid int, home string) string {
	return withoutName(passwd, containerUserName) +
		fmt.Sprintf("%s:x:%d:%d:PostgreSQL:%s:/usr/sbin/nologin\n", containerUserName, uid, gid, home)
}

// groupWith is group with a name for gid: its own, when it has one.
func groupWith(group string, gid int) string {
	for l := range strings.Lines(group) {
		if f := strings.Split(strings.TrimSpace(l), ":"); len(f) >= 3 && f[2] == strconv.Itoa(gid) {
			return group
		}
	}
	return withoutName(group, containerUserName) + fmt.Sprintf("%s:x:%d:\n", containerUserName, gid)
}

// checkOwnVolume verifies that a volume is the agent's to write to. A new,
// empty volume takes its owner from the image (999, or 70), so one that
// goes with another uid has to be given to it once.
func checkOwnVolume(dir, what string, uid, gid int) error {
	info, err := os.Stat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil // made (or refused, with its own error) later
	}
	if err != nil {
		return err
	}
	if owner := fileUID(info); owner != uid {
		return fmt.Errorf("the agent's %s volume %s belongs to uid %d, but the agent runs as uid %d: give it to the agent once "+
			"(chown %d:%d; see https://rowsafe.sh/docs/guides/docker#run-as-another-user)", what, dir, owner, uid, uid, gid)
	}
	return nil
}
