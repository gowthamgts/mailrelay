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
	noAsset  bool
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
	if f.checksum == "" {
		f.checksum = fmt.Sprintf("%x", sha256.Sum256(archive.Bytes()))
	}

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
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
	u := newUpdater("1.0.0", releaseURL, execPath)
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
