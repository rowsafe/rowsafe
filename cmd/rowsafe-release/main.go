// Command rowsafe-release builds, signs and verifies agent release
// manifests. It runs offline (in CI or on a release manager's machine) and
// never talks to the control plane: the private key must never reach it.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/rowsafe/rowsafe/protocol"
	"github.com/rowsafe/rowsafe/release"
)

const usage = `rowsafe-release - sign Rowsafe agent releases (offline)

Usage:
  rowsafe-release keygen
      print a new Ed25519 key pair; store the private key in your secret store
  rowsafe-release manifest --version V --base-url URL --dist DIR
      describe DIR/rowsafe-agent-linux-{amd64,arm64}, DIR/rowsafe-agent-windows-{amd64,arm64}.exe,
      DIR/rowsafe-windows-{amd64,arm64}.exe (the CLI, as cli/windows/<arch>) and the
      rendered DIR/install.sh (when there) as a release manifest on stdout;
      artifacts are expected at URL/V/<file name>
  rowsafe-release sign [--key-env ROWSAFE_RELEASE_PRIVATE_KEY] MANIFEST
      write MANIFEST.sig; the private key is read from the named environment variable
  rowsafe-release verify --public-key B64 MANIFEST SIG
      check a signature and print the release
  rowsafe-release images --version V --digests DIR
      the release's Docker agent images as a document on stdout: DIR holds one file
      per image variant (pg17, pg17-alpine...) containing its digest (sha256:...)
  rowsafe-release sign-images [--key-env ROWSAFE_RELEASE_PRIVATE_KEY] IMAGES
      write IMAGES.sig (rowsafe-docker-control checks it before updating an agent container)
  rowsafe-release verify-images --public-key B64 IMAGES SIG

Then publish the binaries, and on the control plane run
  rowsafed release add --manifest MANIFEST --signature MANIFEST.sig
`

// agentPlatforms are the agent builds a release can contain (Windows: the
// preview).
var agentPlatforms = []string{"linux/amd64", "linux/arm64", "windows/amd64", "windows/arm64"}

// CLIArtifactKey is the manifest key of the rowsafe CLI for a platform
// ("cli/windows/amd64"): not an agent platform, so agents and the control
// plane's update offers never match it.
func CLIArtifactKey(platform string) string { return "cli/" + platform }

// agentFileName is a platform's agent binary in the dist directory and
// under the release URL: rowsafe-agent-linux-amd64,
// rowsafe-agent-windows-amd64.exe.
func agentFileName(platform string) string {
	name := "rowsafe-agent-" + strings.ReplaceAll(platform, "/", "-")
	if strings.HasPrefix(platform, "windows/") {
		name += ".exe"
	}
	return name
}

// maxArtifactSize matches what agents accept (see release.Verify).
const maxArtifactSize = 512 << 20

// installerName is the rendered installer in a release's dist directory,
// listed under protocol.ReleaseInstallerKey.
const installerName = "install.sh"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Stdout)
	case "manifest":
		err = manifestCmd(os.Args[2:], os.Stdout, time.Now)
	case "sign":
		err = signCmd(os.Args[2:], os.Getenv, os.Stderr)
	case "verify":
		err = verifyCmd(os.Args[2:], os.Stdout)
	case "images":
		err = imagesCmd(os.Args[2:], os.Stdout)
	case "sign-images":
		err = signImagesCmd(os.Args[2:], os.Getenv, os.Stderr)
	case "verify-images":
		err = verifyImagesCmd(os.Args[2:], os.Stdout)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// parseArgs accepts flags before and after positional arguments and
// requires exactly want positionals.
func parseArgs(fs *flag.FlagSet, args []string, want int) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
	if len(positional) != want {
		return nil, fmt.Errorf("%s: expected %d argument(s), got %d", fs.Name(), want, len(positional))
	}
	return positional, nil
}

func keygen(w io.Writer) error {
	pub, priv, err := release.GenerateKey()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "public: %s\nprivate: %s\n", pub, priv)
	return err
}

func manifestCmd(args []string, w io.Writer, now func() time.Time) error {
	fs := flag.NewFlagSet("manifest", flag.ContinueOnError)
	version := fs.String("version", "", "release version, MAJOR.MINOR.PATCH")
	baseURL := fs.String("base-url", "", "https URL the versioned artifacts are published under")
	dist := fs.String("dist", "", "directory containing rowsafe-agent-linux-<arch> binaries")
	if _, err := parseArgs(fs, args, 0); err != nil {
		return err
	}
	if *version == "" || *baseURL == "" || *dist == "" {
		return errors.New("--version, --base-url and --dist are required")
	}
	m, err := buildManifest(*version, *baseURL, *dist, now().UTC())
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(out, '\n'))
	return err
}

func buildManifest(version, baseURL, dist string, releasedAt time.Time) (protocol.ReleaseManifest, error) {
	v, err := release.ParseVersion(version)
	if err != nil {
		return protocol.ReleaseManifest{}, err
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return protocol.ReleaseManifest{}, errors.New("--base-url must be an https URL")
	}
	base := strings.TrimRight(baseURL, "/")
	m := protocol.ReleaseManifest{
		Version:    v.String(),
		ReleasedAt: releasedAt.Truncate(time.Second),
		Artifacts:  map[string]protocol.Artifact{},
	}
	for _, platform := range agentPlatforms {
		name := agentFileName(platform)
		a, err := describeArtifact(filepath.Join(dist, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return m, err
		}
		a.URL = fmt.Sprintf("%s/%s/%s", base, v, name)
		m.Artifacts[platform] = a
	}
	// The rowsafe CLI for Windows, which install.ps1 installs next to the
	// agent (checked against this signed manifest like the agent).
	for _, arch := range []string{"amd64", "arm64"} {
		name := "rowsafe-windows-" + arch + ".exe"
		a, err := describeArtifact(filepath.Join(dist, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return m, err
		}
		a.URL = fmt.Sprintf("%s/%s/%s", base, v, name)
		m.Artifacts[CLIArtifactKey("windows/"+arch)] = a
	}
	_, amd := m.Artifacts["linux/amd64"]
	_, arm := m.Artifacts["linux/arm64"]
	if !amd && !arm {
		return m, fmt.Errorf("no agent binaries in %s (want rowsafe-agent-linux-amd64 and/or -arm64)", dist)
	}
	// The installer, so the copy it leaves on each server
	// (/usr/local/lib/rowsafe/install.sh) is checked against this signed
	// manifest. Only a rendered one: the placeholder key makes it refuse to run.
	path := filepath.Join(dist, installerName)
	a, err := describeArtifact(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return m, err
	default:
		data, err := os.ReadFile(path)
		if err != nil {
			return m, err
		}
		if !bytes.Contains(data, []byte("\nRELEASE_PUBLIC_KEY='")) || bytes.Contains(data, []byte("@RELEASE_PUBLIC_KEY@")) {
			return m, fmt.Errorf("%s is not a rendered installer (its release key is missing)", path)
		}
		a.URL = fmt.Sprintf("%s/%s/%s", base, v, installerName)
		m.Artifacts[protocol.ReleaseInstallerKey] = a
	}
	return m, nil
}

func describeArtifact(path string) (protocol.Artifact, error) {
	f, err := os.Open(path)
	if err != nil {
		return protocol.Artifact{}, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return protocol.Artifact{}, fmt.Errorf("reading %s: %w", path, err)
	}
	if n == 0 || n > maxArtifactSize {
		return protocol.Artifact{}, fmt.Errorf("%s: implausible size %d bytes", path, n)
	}
	return protocol.Artifact{SHA256: release.SHA256Hex(h.Sum(nil)), Size: n}, nil
}

func signCmd(args []string, getenv func(string) string, log io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	keyEnv := fs.String("key-env", "ROWSAFE_RELEASE_PRIVATE_KEY", "environment variable holding the base64 private key")
	pos, err := parseArgs(fs, args, 1)
	if err != nil {
		return err
	}
	keyB64 := getenv(*keyEnv)
	if keyB64 == "" {
		return fmt.Errorf("%s is not set", *keyEnv)
	}
	priv, err := release.ParsePrivateKey(keyB64)
	if err != nil {
		return err
	}
	manifest, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	sig := release.Sign(priv, manifest)
	pub := priv.Public().(ed25519.PublicKey)
	// Refuse to sign anything an agent would reject.
	m, err := release.Verify(pub, manifest, sig)
	if err != nil {
		return fmt.Errorf("not signing an invalid manifest: %w", err)
	}
	sigPath := pos[0] + ".sig"
	if err := os.WriteFile(sigPath, []byte(sig+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(log, "Signed release %s -> %s\nPublic key: %s\n", m.Version, sigPath, base64.StdEncoding.EncodeToString(pub))
	return nil
}

func verifyCmd(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubB64 := fs.String("public-key", "", "base64 Ed25519 public key")
	pos, err := parseArgs(fs, args, 2)
	if err != nil {
		return err
	}
	if *pubB64 == "" {
		return errors.New("--public-key is required")
	}
	pub, err := release.ParsePublicKey(*pubB64)
	if err != nil {
		return err
	}
	manifest, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(pos[1])
	if err != nil {
		return err
	}
	m, err := release.Verify(pub, manifest, string(sig))
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "OK: release %s, released %s\n", m.Version, m.ReleasedAt.UTC().Format(time.RFC3339))
	platforms := make([]string, 0, len(m.Artifacts))
	for p := range m.Artifacts {
		platforms = append(platforms, p)
	}
	sort.Strings(platforms)
	for _, p := range platforms {
		a := m.Artifacts[p]
		fmt.Fprintf(w, "  %-12s %s  %d bytes  %s\n", p, a.SHA256, a.Size, a.URL)
	}
	return nil
}
