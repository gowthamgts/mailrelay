// Package updater checks GitHub for new mailrelay releases and replaces the
// running binary with one when asked to.
package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultReleaseURL returns the newest release that isn't a draft or prerelease.
const DefaultReleaseURL = "https://api.github.com/repos/gowthamgts/mailrelay/releases/latest"

const (
	checkInterval = 24 * time.Hour
	retryInterval = time.Hour

	checkTimeout   = 30 * time.Second
	installTimeout = 10 * time.Minute

	maxMetadataBytes = 2 << 20
	maxArchiveBytes  = 200 << 20
	maxBinaryBytes   = 500 << 20

	binaryName    = "mailrelay"
	checksumsName = "checksums.txt"
)

// State is the progress of an update.
type State string

const (
	StateIdle       State = "idle"
	StateUpdating   State = "updating"
	StateRestarting State = "restarting"
	StateFailed     State = "failed"
)

var (
	ErrNoUpdate   = errors.New("no update is available")
	ErrInProgress = errors.New("an update is already in progress")
)

// Status describes the running version and the newest release.
type Status struct {
	Version    string `json:"version"`
	Latest     string `json:"latest,omitempty"`
	ReleaseURL string `json:"release_url,omitempty"`
	Available  bool   `json:"available"`
	// CanUpdate is false when the update has to be installed by hand; Reason says why.
	CanUpdate bool   `json:"can_update"`
	Reason    string `json:"reason,omitempty"`
	State     State  `json:"state"`
	Error     string `json:"error,omitempty"`
}

type asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
}

type release struct {
	TagName string  `json:"tag_name"`
	HTMLURL string  `json:"html_url"`
	Assets  []asset `json:"assets"`
}

func (r *release) assetURL(name string) string {
	for _, a := range r.Assets {
		if a.Name == name {
			return a.URL
		}
	}
	return ""
}

// Updater tracks the newest release and installs it on request.
type Updater struct {
	version     string
	releaseURL  string
	execPath    string
	client      *http.Client
	inContainer func() bool

	requests chan struct{}
	restart  chan struct{}

	mu      sync.Mutex
	status  Status
	release *release
	// failedVersion and failure describe the last failed update, and stay in the
	// status until another update starts or a newer release is out.
	failedVersion string
	failure       string
}

// New creates an updater for the running version. The executable's path is
// resolved here, because after an update the OS may report the replaced file.
func New(version, releaseURL string) (*Updater, error) {
	execPath, err := executable()
	if err != nil {
		return nil, err
	}
	return newUpdater(version, releaseURL, execPath), nil
}

func executable() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locating executable: %w", err)
	}
	if path, err = filepath.EvalSymlinks(path); err != nil {
		return "", fmt.Errorf("resolving executable: %w", err)
	}
	return path, nil
}

func newUpdater(version, releaseURL, execPath string) *Updater {
	u := &Updater{
		version:     version,
		releaseURL:  releaseURL,
		execPath:    execPath,
		client:      &http.Client{},
		inContainer: inContainer,
		requests:    make(chan struct{}, 1),
		restart:     make(chan struct{}, 1),
		status:      Status{Version: version, State: StateIdle},
	}
	// Report an update that failed or was rolled back before this start.
	if rec, err := readRecord(execPath); err != nil {
		slog.Warn("couldn't read the last update's result", "error", err)
	} else if rec != nil && rec.State == trialFailed {
		u.failedVersion, u.failure = rec.To, rec.Error
		u.status.State, u.status.Error = StateFailed, rec.Error
	}
	return u
}

// IsRelease reports whether version is a published release. Development and
// snapshot builds have nothing meaningful to compare with.
func IsRelease(version string) bool {
	_, ok := parseVersion(version)
	return ok && !strings.Contains(version, "SNAPSHOT")
}

// ExecPath is the path of the binary that updates replace.
func (u *Updater) ExecPath() string { return u.execPath }

// Restart receives a value once a new binary is staged. The caller should shut
// down, call Apply and execute ExecPath.
func (u *Updater) Restart() <-chan struct{} { return u.restart }

// Status returns a snapshot of the current status.
func (u *Updater) Status() Status {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.status
}

// Start asks Run to install the available update and returns immediately.
func (u *Updater) Start() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	switch {
	case u.status.State == StateUpdating || u.status.State == StateRestarting:
		return ErrInProgress
	case !u.status.Available:
		return ErrNoUpdate
	case !u.status.CanUpdate:
		return errors.New(u.status.Reason)
	}
	u.status.State = StateUpdating
	u.status.Error = ""
	u.failedVersion, u.failure = "", ""
	u.requests <- struct{}{}
	return nil
}

// Run checks for updates now and then daily, and installs one when Start is
// called. It blocks until ctx is cancelled or an update is ready to apply.
func (u *Updater) Run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			next := checkInterval
			if err := u.check(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				slog.Warn("update check failed", "error", err)
				next = retryInterval
			}
			timer.Reset(next)
		case <-u.requests:
			if err := u.install(ctx); err != nil {
				slog.Error("update failed", "error", err)
				u.mu.Lock()
				u.status.State = StateFailed
				u.status.Error = err.Error()
				u.failedVersion, u.failure = u.status.Latest, err.Error()
				u.mu.Unlock()
				continue
			}
			u.mu.Lock()
			u.status.State = StateRestarting
			u.mu.Unlock()
			u.restart <- struct{}{}
			return
		}
	}
}

func (u *Updater) check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()

	body, err := u.get(ctx, u.releaseURL, maxMetadataBytes)
	if err != nil {
		return err
	}
	var rel release
	if err := json.Unmarshal(body, &rel); err != nil {
		return fmt.Errorf("parsing release: %w", err)
	}
	if _, ok := parseVersion(rel.TagName); !ok {
		return fmt.Errorf("unexpected release version %q", rel.TagName)
	}

	latest := strings.TrimPrefix(rel.TagName, "v")
	available := newer(latest, u.version)
	var reason string
	if available {
		reason = u.manualReason(&rel, latest)
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	// A request may have arrived during the check; it installs the release the user saw.
	if u.status.State == StateUpdating {
		return nil
	}
	if available && u.status.Latest != latest {
		slog.Info("update available", "version", u.version, "latest", latest)
	}
	u.release = &rel
	u.status = Status{
		Version:    u.version,
		Latest:     latest,
		ReleaseURL: rel.HTMLURL,
		Available:  available,
		CanUpdate:  available && reason == "",
		Reason:     reason,
		State:      StateIdle,
	}
	if u.failure != "" && u.failedVersion == latest {
		u.status.State, u.status.Error = StateFailed, u.failure
	}
	return nil
}

// manualReason explains why the update can't be installed from the web UI, or
// returns "" if it can.
func (u *Updater) manualReason(rel *release, latest string) string {
	if u.inContainer() {
		return "Pull the new image and recreate the container to update."
	}
	if rel.assetURL(archiveName(latest)) == "" || rel.assetURL(checksumsName) == "" {
		return fmt.Sprintf("This release has no download for %s/%s, so it has to be updated manually.", runtime.GOOS, runtime.GOARCH)
	}
	if hasFileCapabilities(u.execPath) {
		return "The mailrelay binary has file capabilities (setcap), which an update would drop. Update it manually."
	}
	dir := filepath.Dir(u.execPath)
	f, err := os.CreateTemp(dir, ".mailrelay-update-*")
	if err != nil {
		return fmt.Sprintf("mailrelay can't write to %s, so it has to be updated manually.", dir)
	}
	f.Close()
	os.Remove(f.Name())
	return ""
}

func archiveName(version string) string {
	return fmt.Sprintf("mailrelay_%s_%s_%s.tar.gz", version, runtime.GOOS, runtime.GOARCH)
}

// install downloads and verifies the available release, stages it next to the
// running binary and backs that one up. Apply does the swap.
func (u *Updater) install(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, installTimeout)
	defer cancel()

	u.mu.Lock()
	rel, latest := u.release, u.status.Latest
	u.mu.Unlock()
	name := archiveName(latest)
	slog.Info("installing update", "version", u.version, "latest", latest)

	checksums, err := u.get(ctx, rel.assetURL(checksumsName), maxMetadataBytes)
	if err != nil {
		return fmt.Errorf("downloading checksums: %w", err)
	}
	want, err := findChecksum(checksums, name)
	if err != nil {
		return err
	}
	archive, err := u.get(ctx, rel.assetURL(name), maxArchiveBytes)
	if err != nil {
		return fmt.Errorf("downloading %s: %w", name, err)
	}
	if got := sha256.Sum256(archive); hex.EncodeToString(got[:]) != want {
		return fmt.Errorf("checksum mismatch for %s", name)
	}

	// Same directory as the target, so the final rename is atomic.
	tmp, err := os.CreateTemp(filepath.Dir(u.execPath), ".mailrelay-update-*")
	if err != nil {
		return fmt.Errorf("creating new binary: %w", err)
	}
	defer os.Remove(tmp.Name()) // no-op once renamed
	err = extractBinary(archive, tmp)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("extracting %s: %w", name, err)
	}

	info, err := os.Stat(u.execPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), info.Mode().Perm()); err != nil {
		return err
	}
	if err := verifyBinary(ctx, tmp.Name(), latest); err != nil {
		return err
	}

	if err := copyFile(u.execPath, backupPath(u.execPath), info.Mode().Perm()); err != nil {
		return fmt.Errorf("backing up current binary: %w", err)
	}
	if err := os.Rename(tmp.Name(), stagedPath(u.execPath)); err != nil {
		return fmt.Errorf("staging binary: %w", err)
	}
	slog.Info("update ready, restarting", "latest", latest, "previous_binary", backupPath(u.execPath))
	return nil
}

func (u *Updater) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// Deliberately generic: don't tell the server which software or version is running.
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("GET %s: response is larger than %d bytes", url, limit)
	}
	return body, nil
}

// findChecksum reads the SHA-256 for name from sha256sum-style output.
func findChecksum(checksums []byte, name string) (string, error) {
	for line := range strings.Lines(string(checksums)) {
		if fields := strings.Fields(line); len(fields) == 2 && fields[1] == name {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("no checksum for %s", name)
}

func extractBinary(archive []byte, dst io.Writer) error {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("no %s binary in archive", binaryName)
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Name != binaryName {
			continue
		}
		if hdr.Size > maxBinaryBytes {
			return fmt.Errorf("%s is larger than %d bytes", binaryName, maxBinaryBytes)
		}
		_, err = io.Copy(dst, tr)
		return err
	}
}

// verifyBinary checks that the downloaded binary runs here and is the expected version.
func verifyBinary(ctx context.Context, path, version string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "-version").Output()
	if err != nil {
		return fmt.Errorf("new binary doesn't run: %w", err)
	}
	if !strings.HasPrefix(string(out), "mailrelay "+version+" ") {
		return fmt.Errorf("new binary reports an unexpected version: %q", strings.TrimSpace(string(out)))
	}
	return nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	// Replace rather than truncate: dst may still be running from an earlier update.
	if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	return err
}

// inContainer reports whether mailrelay runs in Docker, Podman or Kubernetes,
// where a replaced binary would be lost when the container is recreated.
func inContainer() bool {
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	return os.Getenv("KUBERNETES_SERVICE_HOST") != ""
}

type semver struct {
	major, minor, patch int
	prerelease          bool
}

func parseVersion(s string) (semver, bool) {
	s, _, _ = strings.Cut(strings.TrimPrefix(s, "v"), "+")
	core, _, prerelease := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	var n [3]int
	for i, part := range parts {
		v, err := strconv.ParseUint(part, 10, 31)
		if err != nil {
			return semver{}, false
		}
		n[i] = int(v)
	}
	return semver{n[0], n[1], n[2], prerelease}, true
}

// newer reports whether latest is a newer version than current. Latest is never
// a prerelease, so prereleases only need to sort before their final release.
func newer(latest, current string) bool {
	l, ok := parseVersion(latest)
	if !ok {
		return false
	}
	c, ok := parseVersion(current)
	if !ok {
		return false
	}
	switch {
	case l.major != c.major:
		return l.major > c.major
	case l.minor != c.minor:
		return l.minor > c.minor
	case l.patch != c.patch:
		return l.patch > c.patch
	default:
		return c.prerelease && !l.prerelease
	}
}
