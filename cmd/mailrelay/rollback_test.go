package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gowthamgts/mailrelay/internal/httpcsrf"
	"github.com/gowthamgts/mailrelay/internal/models"
	"github.com/gowthamgts/mailrelay/internal/storage"
	"github.com/gowthamgts/mailrelay/internal/updater"
)

// These tests cover each way a start can go after an update, inside the test
// process. update_test.go does the main ones with real binaries.

// inProcess stands in for an installed mailrelay. Its "binaries" are scripts.
type inProcess struct {
	t                  *testing.T
	execPath, dbPath   string
	cfgPath            string
	smtpAddr, httpAddr string
}

const oldScript = "#!/bin/sh\n# old\n"

func newInProcess(t *testing.T) *inProcess {
	t.Helper()
	if _, err := os.Stat("/.dockerenv"); err == nil {
		t.Skip("updates are manual in containers")
	}
	dir := t.TempDir()
	p := &inProcess{
		t: t, execPath: filepath.Join(dir, "mailrelay"), dbPath: filepath.Join(dir, "mail.db"),
		cfgPath: filepath.Join(dir, "config.yaml"), smtpAddr: freePort(t), httpAddr: freePort(t),
	}
	if err := os.WriteFile(p.execPath, []byte(oldScript), 0o755); err != nil {
		t.Fatal(err)
	}
	p.writeConfig("")

	oldVersion, oldURL, oldExecutable, oldExecve := version, releaseURL, executable, execve
	t.Cleanup(func() {
		version, releaseURL, executable, execve = oldVersion, oldURL, oldExecutable, oldExecve
		slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	})
	version = "1.0.0"
	releaseURL = scriptRelease(t)
	executable = func() (string, error) { return p.execPath, nil }
	execve = func(string, []string, []string) error {
		t.Error("unexpected restart")
		return errors.New("unexpected restart")
	}
	return p
}

func (p *inProcess) writeConfig(extra string) {
	p.t.Helper()
	cfg := fmt.Sprintf("smtp:\n  addr: %q\nhttp:\n  addr: %q\nwebui:\n  db_path: %q\n%s", p.smtpAddr, p.httpAddr, p.dbPath, extra)
	if err := os.WriteFile(p.cfgPath, []byte(cfg), 0o600); err != nil {
		p.t.Fatal(err)
	}
}

// scriptRelease serves version 2.0.0, a script that only knows -version.
func scriptRelease(t *testing.T) string {
	t.Helper()
	script := "#!/bin/sh\necho 'mailrelay 2.0.0 (commit abc, built now)'\n"
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "mailrelay", Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(script))})
	tw.Write([]byte(script))
	tw.Close()
	gz.Close()

	name := fmt.Sprintf("mailrelay_2.0.0_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/latest", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"tag_name":"v2.0.0","assets":[{"name":%q,"browser_download_url":"%s/archive"},{"name":"checksums.txt","browser_download_url":"%s/checksums"}]}`, name, srv.URL, srv.URL)
	})
	mux.HandleFunc("/archive", func(w http.ResponseWriter, r *http.Request) { w.Write(archive.Bytes()) })
	mux.HandleFunc("/checksums", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%x  %s\n", sha256.Sum256(archive.Bytes()), name)
	})
	return srv.URL + "/latest"
}

func (p *inProcess) run(args ...string) error {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return run(ctx, append([]string{"-config", p.cfgPath}, args...), io.Discard)
}

// update runs 1.0.0, clicks Update now, and returns what run asks main to do.
func (p *inProcess) update() *restartError {
	p.t.Helper()
	done := make(chan error, 1)
	go func() { done <- p.run() }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			p.t.Fatal("the update was never accepted")
		}
		req, _ := http.NewRequest(http.MethodPost, "http://"+p.httpAddr+"/api/update", nil)
		req.AddCookie(&http.Cookie{Name: httpcsrf.CookieName, Value: "token"})
		req.Header.Set("X-CSRF-Token", "token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusAccepted {
			break
		}
	}
	err := <-done
	var restart *restartError
	if !errors.As(err, &restart) || restart.execPath != p.execPath {
		p.t.Fatalf("run = %v, want a restart", err)
	}
	return restart
}

// updated returns an installation whose 2.0.0 is swapped in but not started. An
// email saved since the snapshot marks the database that a rollback must undo.
func updated(t *testing.T) *inProcess {
	t.Helper()
	p := newInProcess(t)
	if restart := p.update(); restart.trial == nil {
		t.Fatal("the new version isn't on trial")
	}
	if p.binary() == oldScript {
		t.Fatal("the binary wasn't swapped")
	}
	store, err := storage.Open(p.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.SaveEmail(context.Background(), &models.EmailRecord{ID: "new", Status: models.EmailStatusDropped}); err != nil {
		t.Fatal(err)
	}
	version = "2.0.0"
	return p
}

func (p *inProcess) binary() string {
	p.t.Helper()
	b, err := os.ReadFile(p.execPath)
	if err != nil {
		p.t.Fatal(err)
	}
	return string(b)
}

func (p *inProcess) emails() int {
	p.t.Helper()
	store, err := storage.Open(p.dbPath)
	if err != nil {
		p.t.Fatal(err)
	}
	defer store.Close()
	ids, err := store.AllEmailIDs(context.Background())
	if err != nil {
		p.t.Fatal(err)
	}
	return len(ids)
}

func (p *inProcess) checkRolledBack(reason string) {
	p.t.Helper()
	if p.binary() != oldScript {
		p.t.Error("the old binary wasn't restored")
	}
	if n := p.emails(); n != 0 {
		p.t.Errorf("the database wasn't restored: %d emails", n)
	}
	if s := updater.New("1.0.0", "", p.execPath).Status(); s.State != updater.StateFailed || !strings.Contains(s.Error, reason) {
		p.t.Errorf("status = %+v, want the reason %q", s, reason)
	}
}

func TestRollback_StartupFailures(t *testing.T) {
	occupy := func(t *testing.T, addr string) {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
	}
	for name, tc := range map[string]struct {
		breakIt func(*testing.T, *inProcess)
		args    []string
		reason  string
	}{
		"config rejected": {breakIt: func(_ *testing.T, p *inProcess) { p.writeConfig("auth:\n  spf: sometimes\n") }, reason: "invalid mode"},
		"flag removed":    {args: []string{"-gone"}, reason: "-gone"},
		"web port taken":  {breakIt: func(t *testing.T, p *inProcess) { occupy(t, p.httpAddr) }, reason: "HTTP server"},
		"SMTP port taken": {breakIt: func(t *testing.T, p *inProcess) { occupy(t, p.smtpAddr) }, reason: "SMTP server"},
		"crashed before": {breakIt: func(t *testing.T, p *inProcess) {
			if _, err := updater.StartTrial("2.0.0", p.execPath); err != nil {
				t.Fatal(err)
			}
		}, reason: "crashed while starting"},
	} {
		t.Run(name, func(t *testing.T) {
			p := updated(t)
			if tc.breakIt != nil {
				tc.breakIt(t, p)
			}
			err := p.run(tc.args...)
			var restart *restartError
			if !errors.As(err, &restart) || restart.execPath != p.execPath || restart.trial != nil {
				t.Fatalf("run = %#v, want a restart into the old version", err)
			}
			p.checkRolledBack(tc.reason)
		})
	}
}

func TestRollback_NotPossible(t *testing.T) {
	p := updated(t)
	os.Remove(p.execPath + ".old")
	p.writeConfig("auth:\n  spf: sometimes\n")
	err := p.run()
	var restart *restartError
	if err == nil || errors.As(err, &restart) {
		t.Fatalf("run = %v, want an error", err)
	}
	for _, want := range []string{"invalid mode", "rolling back the update"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q doesn't mention %q", err, want)
		}
	}
	if n := p.emails(); n != 1 {
		t.Errorf("the database was changed: %d emails", n)
	}
}

// Being stopped while starting says nothing about the new version.
func TestRollback_NotWhenStopped(t *testing.T) {
	p := updated(t)
	p.writeConfig("auth:\n  spf: sometimes\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := run(ctx, []string{"-config", p.cfgPath}, io.Discard)
	var restart *restartError
	if errors.As(err, &restart) || p.binary() == oldScript {
		t.Fatalf("rolled back: %v", err)
	}
	if trial, err := updater.StartTrial("2.0.0", p.execPath); err != nil || trial == nil || trial.Crashed {
		t.Errorf("trial = %+v, %v; want one that can continue", trial, err)
	}
}

func TestRestart_NewVersionCantBeExecuted(t *testing.T) {
	p := newInProcess(t)
	restart := p.update()
	var started []string
	execve = func(path string, _, _ []string) error {
		started = append(started, p.binary())
		return errors.New("exec format error")
	}
	// The fake can't replace the process, so the old version "fails" as well.
	// That must end in an error rather than another round.
	if err := restartIfAsked(restart); err == nil || !strings.Contains(err.Error(), "exec format error") {
		t.Errorf("restartIfAsked = %v", err)
	}
	if len(started) != 2 || started[0] == oldScript || started[1] != oldScript {
		t.Errorf("started %q, want the new version and then the old one", started)
	}
	p.checkRolledBack("exec format error")

	if err := restartIfAsked(nil); err != nil {
		t.Errorf("restartIfAsked(nil) = %v", err)
	}
}

// If the snapshot can't be saved, the current version restarts and says so.
func TestUpdate_SnapshotFailure(t *testing.T) {
	p := newInProcess(t)
	if err := os.MkdirAll(p.dbPath+".pre-update/in-the-way", 0o755); err != nil {
		t.Fatal(err)
	}
	if restart := p.update(); restart.trial != nil {
		t.Error("nothing was installed, so nothing should be on trial")
	}
	p.checkRolledBack("pre-update")
}

func TestRun_UnknownExecutable(t *testing.T) {
	p := newInProcess(t)
	executable = func() (string, error) { return "", errors.New("no /proc") }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"-config", p.cfgPath}, io.Discard) }()
	code := 0
	for deadline := time.Now().Add(5 * time.Second); code == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if resp, err := http.Get("http://" + p.httpAddr + "/api/update"); err == nil {
			resp.Body.Close()
			code = resp.StatusCode
		}
	}
	if code != http.StatusNotFound {
		t.Errorf("GET /api/update = %d; want mailrelay running without updates", code)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("run = %v", err)
	}
}
