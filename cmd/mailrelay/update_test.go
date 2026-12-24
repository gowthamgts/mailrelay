package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gowthamgts/mailrelay/internal/httpcsrf"
	"github.com/gowthamgts/mailrelay/internal/storage"
	"github.com/gowthamgts/mailrelay/internal/updater"
)

// updateEnv is a real 1.0.0 build that is offered a real 2.0.0 build.
type updateEnv struct {
	t        *testing.T
	dir      string
	binary   string
	dbPath   string
	smtpAddr string
	httpAddr string
	proc     *exec.Cmd
	exited   chan error
}

// newUpdateEnv builds both versions and starts 1.0.0. If breakMigration is set,
// it is Go code put at the start of the new version's database migration.
func newUpdateEnv(t *testing.T, breakMigration string) *updateEnv {
	t.Helper()
	if _, err := os.Stat("/.dockerenv"); err == nil {
		t.Skip("updates are manual in containers")
	}
	dir := t.TempDir()
	mux := http.NewServeMux()
	releases := httptest.NewServer(mux)
	t.Cleanup(releases.Close)

	build := func(version, out string, extra ...string) {
		t.Helper()
		ldflags := fmt.Sprintf("-s -w -X main.version=%s -X main.releaseURL=%s/latest", version, releases.URL)
		cmd := exec.Command("go", append(append([]string{"build", "-ldflags", ldflags, "-o", out}, extra...), ".")...)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build: %v\n%s", err, b)
		}
	}
	e := &updateEnv{
		t: t, dir: dir, binary: filepath.Join(dir, "mailrelay"), dbPath: filepath.Join(dir, "mailrelay.db"),
		smtpAddr: freePort(t), httpAddr: freePort(t),
	}
	newDir := filepath.Join(dir, "new")
	os.Mkdir(newDir, 0o755)
	build("1.0.0", e.binary)
	var overlay []string
	if breakMigration != "" {
		overlay = []string{"-overlay", brokenMigration(t, dir, breakMigration)}
	}
	build("2.0.0", filepath.Join(newDir, "mailrelay"), overlay...)

	name := fmt.Sprintf("mailrelay_2.0.0_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	archive, err := exec.Command("tar", "-czf", "-", "-C", newDir, "mailrelay").Output()
	if err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("/latest", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"tag_name":"v2.0.0","assets":[{"name":%q,"browser_download_url":"%s/archive"},{"name":"checksums.txt","browser_download_url":"%s/checksums"}]}`,
			name, releases.URL, releases.URL)
	})
	mux.HandleFunc("/archive", func(w http.ResponseWriter, r *http.Request) { w.Write(archive) })
	mux.HandleFunc("/checksums", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%x  %s\n", sha256.Sum256(archive), name)
	})

	os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(fmt.Sprintf(
		"smtp:\n  addr: %q\nhttp:\n  addr: %q\nauth:\n  spf: \"off\"\n  dkim: \"off\"\n  dmarc: \"off\"\nwebui:\n  db_path: %q\n",
		e.smtpAddr, e.httpAddr, e.dbPath)), 0o600)
	e.start()
	return e
}

// brokenMigration returns a build overlay that adds code to storage.migrate.
func brokenMigration(t *testing.T, dir, code string) string {
	t.Helper()
	path, err := filepath.Abs("../../internal/storage/store.go")
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const start = "func migrate(db *sql.DB) error {\n"
	if strings.Count(string(src), start) != 1 {
		t.Fatal("storage.migrate has changed; update this test")
	}
	broken := filepath.Join(dir, "store.go")
	os.WriteFile(broken, []byte(strings.Replace(string(src), start, start+code+"\n", 1)), 0o600)
	overlay, _ := json.Marshal(map[string]any{"Replace": map[string]string{path: broken}})
	file := filepath.Join(dir, "overlay.json")
	os.WriteFile(file, overlay, 0o600)
	return file
}

func (e *updateEnv) start() {
	e.t.Helper()
	log, err := os.OpenFile(filepath.Join(e.dir, "log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		e.t.Fatal(err)
	}
	defer log.Close()
	proc := exec.Command(e.binary, "-config", filepath.Join(e.dir, "config.yaml"))
	proc.Stdout, proc.Stderr = log, log
	if err := proc.Start(); err != nil {
		e.t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- proc.Wait() }()
	e.t.Cleanup(func() { proc.Process.Kill() })
	e.proc, e.exited = proc, exited
}

func (e *updateEnv) fatalf(format string, args ...any) {
	e.t.Helper()
	log, _ := os.ReadFile(filepath.Join(e.dir, "log"))
	e.t.Fatalf(format+"\n%s", append(args, log)...)
}

func (e *updateEnv) waitStatus(what string, cond func(updater.Status) bool) updater.Status {
	e.t.Helper()
	var s updater.Status
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		resp, err := http.Get("http://" + e.httpAddr + "/api/update")
		if err != nil {
			continue
		}
		s = updater.Status{}
		err = json.NewDecoder(resp.Body).Decode(&s)
		resp.Body.Close()
		if err == nil && cond(s) {
			return s
		}
	}
	e.fatalf("timed out waiting for %s: %+v", what, s)
	return s
}

func (e *updateEnv) postUpdate(token string) int {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "http://"+e.httpAddr+"/api/update", nil)
	req.AddCookie(&http.Cookie{Name: httpcsrf.CookieName, Value: "token"})
	req.Header.Set("X-CSRF-Token", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (e *updateEnv) update() {
	e.t.Helper()
	e.waitStatus("the update", func(s updater.Status) bool { return s.CanUpdate })
	if code := e.postUpdate("token"); code != http.StatusAccepted {
		e.fatalf("update = %d", code)
	}
}

func (e *updateEnv) sendMail(subject string) {
	e.t.Helper()
	if err := sendEmail(e.t, e.smtpAddr, "a@example.com", []string{"b@example.com"}, rawMessage("a@example.com", "b@example.com", subject, "hi")); err != nil {
		e.fatalf("send %q: %v", subject, err)
	}
}

// stop ends mailrelay with SIGTERM and returns the subjects in its database.
func (e *updateEnv) stop() string {
	e.t.Helper()
	select {
	case err := <-e.exited:
		e.fatalf("the process exited instead of restarting in place: %v", err)
	default:
	}
	e.proc.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-e.exited:
		if err != nil {
			e.fatalf("exit after SIGTERM: %v", err)
		}
	case <-time.After(10 * time.Second):
		e.fatalf("did not stop after SIGTERM")
	}
	store, err := storage.Open(e.dbPath)
	if err != nil {
		e.t.Fatal(err)
	}
	defer store.Close()
	list, err := store.ListEmails(context.Background(), storage.EmailFilter{Limit: 10})
	if err != nil {
		e.t.Fatal(err)
	}
	var subjects []string
	for _, email := range list.Emails {
		subjects = append([]string{email.Subject}, subjects...)
	}
	return strings.Join(subjects, ",")
}

func hasTable(t *testing.T, dbPath, table string) bool {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = ?`, table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// The same process comes back as the new version while a dashboard is connected.
func TestUpdate_RestartsIntoNewVersion(t *testing.T) {
	t.Parallel()
	e := newUpdateEnv(t, "")
	e.waitStatus("the update", func(s updater.Status) bool { return s.CanUpdate })
	e.sendMail("before")

	// An open dashboard must not hold up the restart.
	stream, err := http.Get("http://" + e.httpAddr + "/api/events")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()

	if code := e.postUpdate("wrong"); code != http.StatusForbidden {
		t.Fatalf("update without a valid CSRF token = %d", code)
	}
	e.update()
	e.waitStatus("the new version", func(s updater.Status) bool { return s.Version == "2.0.0" })
	e.sendMail("after")
	if got := e.stop(); got != "before,after" {
		t.Errorf("emails = %q", got)
	}
	for _, leftover := range []string{e.binary + ".update.json", e.binary + ".new", e.dbPath + ".pre-update", e.dbPath + ".failed-update"} {
		if _, err := os.Stat(leftover); !os.IsNotExist(err) {
			t.Errorf("%s left behind", filepath.Base(leftover))
		}
	}

	// A confirmed update is never rolled back, however it ends.
	e.start()
	e.waitStatus("a restart", func(s updater.Status) bool { return s.Version == "2.0.0" })
	e.proc.Process.Kill()
	<-e.exited
	e.start()
	e.waitStatus("a restart after a crash", func(s updater.Status) bool { return s.Version == "2.0.0" })
}

func (e *updateEnv) checkRolledBack(reason string) {
	e.t.Helper()
	s := e.waitStatus("the rollback", func(s updater.Status) bool {
		return s.Version == "1.0.0" && s.State == updater.StateFailed && s.Available
	})
	if !strings.Contains(s.Error, "2.0.0 couldn't start") || !strings.Contains(s.Error, reason) {
		e.t.Errorf("error = %q, want the reason %q", s.Error, reason)
	}
	e.sendMail("after")
	if got := e.stop(); got != "before,after" {
		e.t.Errorf("emails = %q", got)
	}
	if hasTable(e.t, e.dbPath, "from_the_future") {
		e.t.Error("the database wasn't restored")
	}
	if !hasTable(e.t, e.dbPath+".failed-update", "from_the_future") {
		e.t.Error("the failed version's database wasn't kept")
	}
}

func TestUpdate_RollsBackWhenStartupFails(t *testing.T) {
	t.Parallel()
	e := newUpdateEnv(t, `if _, err := db.Exec("CREATE TABLE from_the_future (x)"); err == nil { return fmt.Errorf("simulated migration failure") }`)
	e.sendMailOnceUp("before")
	e.update()
	e.checkRolledBack("simulated migration failure")
}

func TestUpdate_RollsBackAfterCrash(t *testing.T) {
	t.Parallel()
	e := newUpdateEnv(t, `db.Exec("CREATE TABLE from_the_future (x)"); panic("simulated crash")`)
	e.sendMailOnceUp("before")
	e.update()
	select {
	case err := <-e.exited:
		if err == nil {
			t.Error("a crash must not look like a clean exit")
		}
	case <-time.After(20 * time.Second):
		e.fatalf("the new version didn't crash")
	}
	e.start() // what systemd does
	e.checkRolledBack("crashed while starting")
}

func (e *updateEnv) sendMailOnceUp(subject string) {
	e.t.Helper()
	e.waitStatus("startup", func(s updater.Status) bool { return s.Version != "" })
	e.sendMail(subject)
}

// A failing SMTP port must be an error, or systemd's Restart=on-failure ignores it.
func TestRun_SMTPPortInUse(t *testing.T) {
	busy := httptest.NewServer(nil)
	defer busy.Close()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(cfgPath, []byte(fmt.Sprintf("smtp:\n  addr: %q\nhttp:\n  addr: %q\nwebui:\n  enabled: false\n",
		strings.TrimPrefix(busy.URL, "http://"), freePort(t))), 0o600)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := run(ctx, []string{"-config", cfgPath}, new(strings.Builder)); err == nil || !strings.Contains(err.Error(), "SMTP server") {
		t.Errorf("run = %v", err)
	}
}

// Outside of an update, a busy web UI port must not stop mail from arriving.
func TestRun_HTTPPortInUseKeepsReceivingMail(t *testing.T) {
	busy := httptest.NewServer(nil)
	defer busy.Close()
	smtpAddr := freePort(t)
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(cfgPath, []byte(fmt.Sprintf("smtp:\n  addr: %q\nhttp:\n  addr: %q\nauth:\n  spf: \"off\"\nwebui:\n  enabled: false\n",
		smtpAddr, strings.TrimPrefix(busy.URL, "http://"))), 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"-config", cfgPath}, new(strings.Builder)) }()
	var err error
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if err = sendEmail(t, smtpAddr, "a@example.com", []string{"b@example.com"}, rawMessage("a@example.com", "b@example.com", "s", "b")); err == nil {
			break
		}
	}
	if err != nil {
		t.Errorf("send: %v", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("run = %v", err)
	}
}
