package updater

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func copyTo(src string) func(string) error {
	return func(dst string) error { return copyFile(src, dst, 0o600) }
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "<missing>"
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// applied returns an updater from 1.0.0 whose update to 2.0.0 was just swapped in.
func applied(t *testing.T) (u *Updater, dbPath string) {
	t.Helper()
	u = newTestUpdater(t, "http://127.0.0.1:0")
	u.status.Latest = "2.0.0"
	dbPath = filepath.Join(t.TempDir(), "mail.db")
	for path, body := range map[string]string{
		stagedPath(u.execPath):             "new binary",
		backupPath(u.execPath):             "old binary",
		dbPath:                             "old data",
		dbPath + ".pre-update":             "stale snapshot",
		dbPath + ".failed-update":          "stale",
		dbPath + ".failed-update" + "-wal": "stale",
	} {
		if err := os.WriteFile(path, []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := u.Apply(dbPath, copyTo(dbPath)); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, u.execPath); got != "new binary" {
		t.Fatalf("binary = %q", got)
	}
	return u, dbPath
}

func mustStart(t *testing.T, version, execPath string) *Trial {
	t.Helper()
	trial, err := startTrial(version, execPath)
	if err != nil {
		t.Fatal(err)
	}
	return trial
}

func TestTrial_Confirm(t *testing.T) {
	u, dbPath := applied(t)
	trial := mustStart(t, "2.0.0", u.execPath)
	if trial == nil || trial.Crashed {
		t.Fatalf("trial = %+v", trial)
	}
	if err := trial.Confirm(); err != nil || !trial.Confirmed() {
		t.Fatal(err)
	}
	if got := readFile(t, dbPath+".pre-update"); got != "<missing>" {
		t.Errorf("snapshot = %q", got)
	}
	// Nothing may trigger a rollback to old data later on.
	if trial := mustStart(t, "2.0.0", u.execPath); trial != nil {
		t.Errorf("still on trial: %+v", trial)
	}
}

func TestTrial_ConfirmFailureIsReported(t *testing.T) {
	u, _ := applied(t)
	trial := mustStart(t, "2.0.0", u.execPath)
	os.Remove(recordPath(u.execPath))
	if err := trial.Confirm(); err == nil || trial.Confirmed() {
		t.Error("expected an error")
	}
}

func TestTrial_PauseIsNotACrash(t *testing.T) {
	u, _ := applied(t)
	if err := mustStart(t, "2.0.0", u.execPath).Pause(); err != nil {
		t.Fatal(err)
	}
	if trial := mustStart(t, "2.0.0", u.execPath); trial == nil || trial.Crashed {
		t.Errorf("trial = %+v", trial)
	}
	if trial := mustStart(t, "2.0.0", u.execPath); trial == nil || !trial.Crashed {
		t.Errorf("trial after a crash = %+v", trial)
	}
}

func TestTrial_Rollback(t *testing.T) {
	u, dbPath := applied(t)
	trial := mustStart(t, "2.0.0", u.execPath)
	os.WriteFile(dbPath, []byte("migrated data"), 0o640)
	os.WriteFile(dbPath+"-wal", []byte("new wal"), 0o640)

	if err := trial.Rollback(errors.New("boom")); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		u.execPath:                         "old binary",
		dbPath:                             "old data",
		dbPath + "-wal":                    "<missing>",
		dbPath + ".pre-update":             "<missing>",
		dbPath + ".failed-update":          "migrated data",
		dbPath + ".failed-update" + "-wal": "new wal",
	} {
		if got := readFile(t, path); got != want {
			t.Errorf("%s = %q, want %q", filepath.Base(path), got, want)
		}
	}
	if info, _ := os.Stat(dbPath); info.Mode().Perm() != 0o640 {
		t.Errorf("database mode = %v", info.Mode())
	}

	// The old version isn't on trial, and tells the UI what happened, also after
	// a check has found the same release again.
	if trial := mustStart(t, "1.0.0", u.execPath); trial != nil {
		t.Errorf("old version is on trial: %+v", trial)
	}
	old := newUpdater("1.0.0", fakeRelease{}.serve(t), u.execPath)
	old.inContainer = u.inContainer
	for _, when := range []string{"at startup", "after a check"} {
		if s := old.Status(); s.State != StateFailed || !strings.Contains(s.Error, "boom") {
			t.Errorf("status %s = %+v", when, s)
		}
		if err := old.check(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Start(); err != nil {
		t.Errorf("retry = %v", err)
	}
}

// A rollback cut short after restoring the database must not lose it on the next try.
func TestTrial_RollbackCanBeRepeated(t *testing.T) {
	u, dbPath := applied(t)
	if err := mustStart(t, "2.0.0", u.execPath).restoreDB(); err != nil {
		t.Fatal(err)
	}
	trial := mustStart(t, "2.0.0", u.execPath)
	if trial == nil || !trial.Crashed {
		t.Fatalf("trial = %+v", trial)
	}
	if err := trial.Rollback(errors.New("boom")); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, dbPath); got != "old data" {
		t.Errorf("database = %q", got)
	}
	if got := readFile(t, u.execPath); got != "old binary" {
		t.Errorf("binary = %q", got)
	}
}

func TestTrial_RollbackWithoutOldBinaryChangesNothing(t *testing.T) {
	u, dbPath := applied(t)
	trial := mustStart(t, "2.0.0", u.execPath)
	os.WriteFile(dbPath, []byte("migrated data"), 0o640)
	os.Remove(backupPath(u.execPath))
	if err := trial.Rollback(errors.New("boom")); err == nil {
		t.Fatal("expected an error")
	}
	if got := readFile(t, dbPath); got != "migrated data" {
		t.Errorf("database = %q", got)
	}
}

// The old binary put back by hand may have received mail since: keep its database.
func TestTrial_OldBinaryRestoredByHand(t *testing.T) {
	u, dbPath := applied(t)
	os.WriteFile(dbPath, []byte("newer mail"), 0o640)
	if trial := mustStart(t, "1.0.0", u.execPath); trial != nil {
		t.Fatalf("trial = %+v", trial)
	}
	if got := readFile(t, dbPath); got != "newer mail" {
		t.Errorf("database = %q", got)
	}
	if s := newUpdater("1.0.0", "", u.execPath).Status(); s.State != StateFailed {
		t.Errorf("status = %+v", s)
	}
}

func TestTrial_RecordProblemsDontBlockStartup(t *testing.T) {
	u, _ := applied(t)
	if trial := mustStart(t, "3.0.0", u.execPath); trial != nil {
		t.Errorf("unrelated version is on trial: %+v", trial)
	}
	if got := readFile(t, recordPath(u.execPath)); got != "<missing>" {
		t.Errorf("record = %q", got)
	}
	os.WriteFile(recordPath(u.execPath), []byte("{garbage"), 0o600)
	if trial := mustStart(t, "2.0.0", u.execPath); trial != nil {
		t.Errorf("trial = %+v", trial)
	}
}

func TestApply_SnapshotFailureKeepsCurrentVersion(t *testing.T) {
	u := newTestUpdater(t, "http://127.0.0.1:0")
	u.status.Latest = "2.0.0"
	os.WriteFile(stagedPath(u.execPath), []byte("new binary"), 0o700)
	dbPath := filepath.Join(t.TempDir(), "mail.db")
	os.WriteFile(dbPath, []byte("old data"), 0o600)
	trial, err := u.Apply(dbPath, func(string) error { return errors.New("disk full") })
	if err == nil || trial != nil {
		t.Fatalf("Apply = %v, %v", trial, err)
	}
	if got := readFile(t, u.execPath); got != "old binary" {
		t.Errorf("binary = %q", got)
	}
	if got := readFile(t, stagedPath(u.execPath)); got != "<missing>" {
		t.Errorf("staged binary = %q", got)
	}
	if s := newUpdater("1.0.0", "", u.execPath).Status(); s.State != StateFailed || !strings.Contains(s.Error, "disk full") {
		t.Errorf("status = %+v", s)
	}
}
