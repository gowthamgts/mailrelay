package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewer(t *testing.T) {
	for _, tc := range []struct {
		latest, current string
		want            bool
	}{
		{"1.3.2", "1.3.1", true},
		{"v1.4.0", "1.3.9", true},
		{"1.10.0", "1.9.0", true},
		{"2.0.0", "1.99.99", true},
		{"1.3.1", "1.3.1", false},
		{"1.3.0", "1.3.1", false},
		{"1.9.0", "1.10.0", false},
		{"1.4.0", "1.4.0-rc.1", true},
		{"1.3.0", "1.4.0-rc.1", false},
		{"1.4.0", "dev", false},
		{"nightly", "1.3.1", false},
	} {
		if got := newer(tc.latest, tc.current); got != tc.want {
			t.Errorf("newer(%q, %q) = %v, want %v", tc.latest, tc.current, got, tc.want)
		}
	}
}

func TestIsRelease(t *testing.T) {
	for version, want := range map[string]bool{
		"1.3.1": true, "v1.3.1": true, "1.4.0-rc.1": true,
		"dev": false, "": false, "1.3": false, "1.3.x": false, "1.3.1-SNAPSHOT-3bf757f": false,
	} {
		if got := IsRelease(version); got != want {
			t.Errorf("IsRelease(%q) = %v, want %v", version, got, want)
		}
	}
}

// fakeRelease serves a release whose "binary" is a shell script.
type fakeRelease struct {
	version  string // reported by the script
	checksum string // overrides the real one
	entry    string // file name in the archive
	script   string // overrides the whole script
	raw      string // overrides the archive
	noAsset  bool
	missing  string // path that returns 404
}

func (f fakeRelease) serve(t *testing.T) string {
	t.Helper()
	const tag = "2.0.0"
	if f.version == "" {
		f.version = tag
	}
	if f.entry == "" {
		f.entry = binaryName
	}
	script := fmt.Sprintf("#!/bin/sh\necho \"mailrelay %s (commit abc, built now)\"\n", f.version)
	if f.script != "" {
		script = f.script
	}

	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{"README.md": "hi", f.entry: script} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	if f.raw != "" {
		archive.Reset()
		archive.WriteString(f.raw)
	}
	if f.checksum == "" {
		f.checksum = fmt.Sprintf("%x", sha256.Sum256(archive.Bytes()))
	}

	mux := http.NewServeMux()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == f.missing {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	name := archiveName(tag)
	mux.HandleFunc("/latest", func(w http.ResponseWriter, r *http.Request) {
		if ua := r.UserAgent(); strings.Contains(strings.ToLower(ua), "mailrelay") {
			t.Errorf("User-Agent %q identifies mailrelay", ua)
		}
		rel := release{TagName: "v" + tag, HTMLURL: "https://example.com/v2"}
		if !f.noAsset {
			rel.Assets = []asset{{name, srv.URL + "/archive"}, {checksumsName, srv.URL + "/checksums"}}
		}
		json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/archive", func(w http.ResponseWriter, r *http.Request) { w.Write(archive.Bytes()) })
	mux.HandleFunc("/checksums", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%064d  other.tar.gz\n%s  %s\n", 0, f.checksum, name)
	})
	return srv.URL + "/latest"
}

func newTestUpdater(t *testing.T, releaseURL string) *Updater {
	t.Helper()
	execPath := filepath.Join(t.TempDir(), "mailrelay")
	if err := os.WriteFile(execPath, []byte("old binary"), 0o750); err != nil {
		t.Fatal(err)
	}
	u := New("1.0.0", releaseURL, execPath)
	u.inContainer = func() bool { return false }
	return u
}

func waitFor(t *testing.T, u *Updater, what string, cond func(Status) bool) Status {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s := u.Status()
		if cond(s) {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s: %+v", what, s)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func runUpdater(t *testing.T, u *Updater) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { u.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func assertUntouched(t *testing.T, u *Updater) {
	t.Helper()
	if got, _ := os.ReadFile(u.execPath); string(got) != "old binary" {
		t.Errorf("binary was changed to %q", got)
	}
	entries, _ := os.ReadDir(filepath.Dir(u.execPath))
	if len(entries) != 1 {
		t.Errorf("leftover files: %v", entries)
	}
}

func TestUpdate(t *testing.T) {
	u := newTestUpdater(t, fakeRelease{}.serve(t))
	if err := u.Start(); !errors.Is(err, ErrNoUpdate) {
		t.Fatalf("Start before a check = %v, want ErrNoUpdate", err)
	}
	runUpdater(t, u)

	s := waitFor(t, u, "update", func(s Status) bool { return s.Available })
	if s.Version != "1.0.0" || s.Latest != "2.0.0" || s.ReleaseURL != "https://example.com/v2" || !s.CanUpdate || s.State != StateIdle {
		t.Fatalf("status = %+v", s)
	}
	if err := u.Start(); err != nil {
		t.Fatal(err)
	}
	if err := u.Start(); !errors.Is(err, ErrInProgress) {
		t.Errorf("second Start = %v, want ErrInProgress", err)
	}
	select {
	case <-u.Restart():
	case <-time.After(10 * time.Second):
		t.Fatalf("no restart: %+v", u.Status())
	}
	if s := u.Status(); s.State != StateRestarting {
		t.Errorf("state = %q", s.State)
	}
	if got, _ := os.ReadFile(u.execPath); string(got) != "old binary" {
		t.Errorf("binary was swapped before Apply: %q", got)
	}
	dbPath := filepath.Join(t.TempDir(), "mail.db")
	os.WriteFile(dbPath, []byte("old data"), 0o600)
	if trial, err := u.Apply(dbPath, copyTo(dbPath)); err != nil || trial == nil {
		t.Fatalf("Apply = %v, %v", trial, err)
	}

	if got, _ := os.ReadFile(u.execPath); !strings.Contains(string(got), "mailrelay 2.0.0 ") {
		t.Errorf("binary = %q", got)
	}
	if info, err := os.Stat(u.execPath); err != nil || info.Mode().Perm() != 0o750 {
		t.Errorf("mode = %v, %v; want the old binary's", info.Mode(), err)
	}
	if got, _ := os.ReadFile(u.execPath + ".old"); string(got) != "old binary" {
		t.Errorf("backup = %q", got)
	}
}

func TestUpdate_FailureKeepsCurrentBinary(t *testing.T) {
	for name, tc := range map[string]struct {
		release fakeRelease
		want    string
	}{
		"checksum mismatch": {fakeRelease{checksum: strings.Repeat("0", 64)}, "checksum mismatch"},
		"wrong version":     {fakeRelease{version: "1.9.9"}, "unexpected version"},
		"not an archive":    {fakeRelease{raw: "<html>"}, "extracting"},
		"doesn't run":       {fakeRelease{script: "#!/bin/sh\nexit 1\n"}, "doesn't run"},
		"no archive":        {fakeRelease{missing: "/archive"}, "404"},
		"no checksums":      {fakeRelease{missing: "/checksums"}, "downloading checksums"},
		"no binary":         {fakeRelease{entry: "something-else"}, "no mailrelay binary"},
	} {
		t.Run(name, func(t *testing.T) {
			u := newTestUpdater(t, tc.release.serve(t))
			runUpdater(t, u)
			waitFor(t, u, "update", func(s Status) bool { return s.CanUpdate })
			if err := u.Start(); err != nil {
				t.Fatal(err)
			}
			s := waitFor(t, u, "failure", func(s Status) bool { return s.State == StateFailed })
			if !strings.Contains(s.Error, tc.want) {
				t.Errorf("error = %q, want %q", s.Error, tc.want)
			}
			assertUntouched(t, u)
			if err := u.Start(); err != nil {
				t.Errorf("retry = %v", err)
			}
		})
	}
}

func TestCheck_ManualUpdate(t *testing.T) {
	for name, tc := range map[string]struct {
		release fakeRelease
		setup   func(*testing.T, *Updater)
		want    string
	}{
		"container": {setup: func(_ *testing.T, u *Updater) { u.inContainer = func() bool { return true } }, want: "image"},
		"no asset":  {release: fakeRelease{noAsset: true}, want: "no download"},
		"read-only directory": {setup: func(t *testing.T, u *Updater) {
			if os.Geteuid() == 0 {
				t.Skip("root ignores directory permissions")
			}
			dir := filepath.Dir(u.execPath)
			os.Chmod(dir, 0o500)
			t.Cleanup(func() { os.Chmod(dir, 0o700) })
		}, want: "can't write"},
	} {
		t.Run(name, func(t *testing.T) {
			u := newTestUpdater(t, tc.release.serve(t))
			if tc.setup != nil {
				tc.setup(t, u)
			}
			if err := u.check(context.Background()); err != nil {
				t.Fatal(err)
			}
			s := u.Status()
			if !s.Available || s.CanUpdate || !strings.Contains(s.Reason, tc.want) {
				t.Errorf("status = %+v", s)
			}
			if err := u.Start(); err == nil || err.Error() != s.Reason {
				t.Errorf("Start = %v, want the reason", err)
			}
			assertUntouched(t, u)
		})
	}
}

func TestCheck_Errors(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"rate limited": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) },
		"not json":     func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>")) },
		"odd tag":      func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"tag_name":"nightly"}`)) },
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(handler)
			defer srv.Close()
			u := newTestUpdater(t, srv.URL)
			if err := u.check(context.Background()); err == nil {
				t.Error("expected an error")
			}
			if s := u.Status(); s.Available || s.State != StateIdle {
				t.Errorf("status = %+v", s)
			}
		})
	}
}

func TestGet_SizeLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, 11)) }))
	defer srv.Close()
	u := newTestUpdater(t, srv.URL)
	if _, err := u.get(context.Background(), srv.URL, 10); err == nil {
		t.Error("expected an error for a response over the limit")
	}
	if b, err := u.get(context.Background(), srv.URL, 11); err != nil || len(b) != 11 {
		t.Errorf("get = %d bytes, %v", len(b), err)
	}
}

func TestUpdate_BackupFailureKeepsCurrentBinary(t *testing.T) {
	u := newTestUpdater(t, fakeRelease{}.serve(t))
	if err := u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(backupPath(u.execPath), "in-the-way"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := u.install(context.Background()); err == nil || !strings.Contains(err.Error(), "backing up") {
		t.Errorf("install = %v", err)
	}
	if got := readFile(t, u.execPath); got != "old binary" {
		t.Errorf("binary = %q", got)
	}
	if got := readFile(t, stagedPath(u.execPath)); got != "<missing>" {
		t.Errorf("staged binary = %q", got)
	}
}

func TestFindChecksum(t *testing.T) {
	sums := []byte("AB12  a.tar.gz\nmalformed\n")
	if got, err := findChecksum(sums, "a.tar.gz"); err != nil || got != "ab12" {
		t.Errorf("findChecksum = %q, %v", got, err)
	}
	if _, err := findChecksum(sums, "b.tar.gz"); err == nil {
		t.Error("expected an error for an unlisted file")
	}
}

// A failed check must not stop mailrelay from checking again or shutting down.
func TestRun_SurvivesFailedChecks(t *testing.T) {
	requests := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		requests <- struct{}{}
	}))
	defer srv.Close()
	u := newTestUpdater(t, srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { u.Run(ctx); close(done) }()
	<-requests
	time.Sleep(50 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("Run gave up after a failed check")
	default:
	}
	cancel()
	<-done
}

func TestRun_StopsDuringCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	}))
	defer srv.Close()
	newTestUpdater(t, srv.URL).Run(ctx)
}

// The release the user clicked on stays the one that gets installed.
func TestCheck_LeavesRequestedUpdateAlone(t *testing.T) {
	u := newTestUpdater(t, fakeRelease{}.serve(t))
	if err := u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	requested := u.release
	if err := u.Start(); err != nil {
		t.Fatal(err)
	}
	if err := u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if u.release != requested || u.Status().State != StateUpdating {
		t.Errorf("check replaced the requested update: %+v", u.Status())
	}
}

func TestInContainer_Kubernetes(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
	if !inContainer() {
		t.Error("Kubernetes not detected")
	}
}

func TestExecutable(t *testing.T) {
	path, err := Executable()
	if err != nil || !filepath.IsAbs(path) {
		t.Errorf("Executable = %q, %v", path, err)
	}
}

func TestCopyFile_AtomicAndPreservesExisting(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := copyFile(src, dst, 0o750); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, dst); got != "new" {
		t.Errorf("dst = %q, want %q", got, "new")
	}
	if info, err := os.Stat(dst); err != nil || info.Mode().Perm() != 0o750 {
		t.Errorf("dst mode = %v, %v; want 0750", info.Mode(), err)
	}

	if err := copyFile(filepath.Join(dir, "missing"), dst, 0o750); err == nil {
		t.Fatal("expected error for missing src")
	}
	if got := readFile(t, dst); got != "new" {
		t.Errorf("dst changed after failed copy: %q", got)
	}

	stuck := filepath.Join(dir, "stuck")
	if err := os.MkdirAll(filepath.Join(stuck, "child"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(src, stuck, 0o750); err == nil {
		t.Fatal("expected error when dst is a non-empty directory")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".mailrelay-update-") {
			t.Errorf("leftover temp file: %s", entry.Name())
		}
	}
}
