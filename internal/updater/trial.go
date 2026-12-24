package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
)

// An update is on trial from the moment the binary is swapped until the new
// version has opened its database and ports. A record next to the binary keeps
// track, so that even a version that crashes is rolled back on its next start.
//
// The new version accepts no mail and serves no requests while on trial, which
// is what makes it safe to go back to the database snapshot.

const (
	trialPending = "pending"
	trialFailed  = "failed" // rolled back; kept so the web UI can say why
)

type trialRecord struct {
	From     string `json:"from"`
	To       string `json:"to"`
	State    string `json:"state"`
	Started  bool   `json:"started,omitempty"` // the new version has been started before
	Error    string `json:"error,omitempty"`
	DBPath   string `json:"db_path,omitempty"`
	Snapshot string `json:"snapshot,omitempty"`
}

func recordPath(execPath string) string { return execPath + ".update.json" }
func stagedPath(execPath string) string { return execPath + ".new" }
func backupPath(execPath string) string { return execPath + ".old" }

// readRecord returns nil if there is no record.
func readRecord(execPath string) (*trialRecord, error) {
	data, err := os.ReadFile(recordPath(execPath))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec trialRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("reading %s: %w", recordPath(execPath), err)
	}
	return &rec, nil
}

// write replaces the record atomically and flushes it to disk.
func (rec *trialRecord) write(execPath string) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(execPath), ".mailrelay-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op once renamed
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), recordPath(execPath))
}

// Apply swaps in the binary that install staged and puts it on trial. Call it
// after everything has shut down, so that the snapshot misses nothing. On error
// the current binary is still in place, and will report the failure once restarted.
func (u *Updater) Apply(dbPath string, snapshot func(path string) error) (*Trial, error) {
	u.mu.Lock()
	latest := u.status.Latest
	u.mu.Unlock()

	rec := &trialRecord{From: u.version, To: latest, State: trialPending}
	err := u.apply(rec, dbPath, snapshot)
	if err == nil {
		return &Trial{execPath: u.execPath, rec: rec}, nil
	}
	if rec.Snapshot != "" {
		os.Remove(rec.Snapshot)
	}
	os.Remove(stagedPath(u.execPath))
	rec.State, rec.Error, rec.DBPath, rec.Snapshot = trialFailed, err.Error(), "", ""
	if writeErr := rec.write(u.execPath); writeErr != nil {
		slog.Warn("couldn't record the failed update", "error", writeErr)
	}
	return nil, err
}

func (u *Updater) apply(rec *trialRecord, dbPath string, snapshot func(string) error) error {
	dbPath, err := resolvePath(dbPath)
	if err != nil {
		return fmt.Errorf("locating the database: %w", err)
	}
	dbInfo, err := os.Stat(dbPath)
	if err != nil {
		return err
	}
	// Leftovers of earlier updates must not get mixed up with this one.
	snapshotPath := dbPath + ".pre-update"
	for _, path := range []string{snapshotPath, failedDBPath(dbPath), failedDBPath(dbPath) + "-wal", failedDBPath(dbPath) + "-shm"} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	rec.DBPath, rec.Snapshot = dbPath, snapshotPath
	if err := snapshot(snapshotPath); err != nil {
		return fmt.Errorf("saving a database snapshot: %w", err)
	}
	if err := os.Chmod(snapshotPath, dbInfo.Mode().Perm()); err != nil {
		return err
	}
	if err := rec.write(u.execPath); err != nil {
		return fmt.Errorf("recording the update: %w", err)
	}
	if err := os.Rename(stagedPath(u.execPath), u.execPath); err != nil {
		return fmt.Errorf("replacing binary: %w", err)
	}
	return nil
}

func resolvePath(path string) (string, error) {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	return filepath.Abs(path)
}

func failedDBPath(dbPath string) string { return dbPath + ".failed-update" }

// Trial is an update that hasn't proven itself yet.
type Trial struct {
	execPath string
	rec      *trialRecord
	// Crashed is set if the new version was started before and never got as far
	// as Confirm, Pause or Rollback.
	Crashed bool

	confirmed bool
}

// StartTrial returns the trial that the running version is on, or nil. Problems
// that can't affect a trial are only logged, so they never keep mailrelay down.
func StartTrial(version string) (*Trial, error) {
	execPath, err := executable()
	if err != nil {
		slog.Debug("can't look for a finished update", "error", err)
		return nil, nil
	}
	return startTrial(version, execPath)
}

func startTrial(version, execPath string) (*Trial, error) {
	rec, err := readRecord(execPath)
	if err != nil {
		slog.Warn("couldn't read the last update's result", "error", err)
		return nil, nil
	}
	if rec == nil {
		return nil, nil
	}
	switch {
	case rec.State == trialPending && version == rec.To:
		t := &Trial{execPath: execPath, rec: rec, Crashed: rec.Started}
		rec.Started = true
		if err := rec.write(execPath); err != nil {
			return nil, fmt.Errorf("recording the update: %w", err)
		}
		return t, nil
	case version != rec.From:
		// Some other version was installed by hand, so the record is history.
		err = os.Remove(recordPath(execPath))
	case rec.State == trialPending:
		// Interrupted around the swap, or the old binary was put back by hand.
		// The database may have been used since, so leave it alone.
		slog.Warn("an update was interrupted", "to", rec.To, "database_snapshot", rec.Snapshot)
		rec.State = trialFailed
		rec.Error = fmt.Sprintf("the update to %s was interrupted, so %s is still installed", rec.To, rec.From)
		err = rec.write(execPath)
	}
	if err != nil {
		slog.Warn("couldn't update the last update's result", "error", err)
	}
	return nil, nil
}

// Confirmed reports whether Confirm succeeded.
func (t *Trial) Confirmed() bool { return t.confirmed }

// ExecPath is the path of the binary on trial.
func (t *Trial) ExecPath() string { return t.execPath }

// Confirm ends the trial successfully. If it fails, the caller must not go on:
// a later start would mistake this one for a crash and restore the old database.
func (t *Trial) Confirm() error {
	if err := os.Remove(recordPath(t.execPath)); err != nil {
		return fmt.Errorf("confirming the update: %w", err)
	}
	t.confirmed = true
	if err := os.Remove(t.rec.Snapshot); err != nil && !os.IsNotExist(err) {
		slog.Warn("couldn't remove the database snapshot", "path", t.rec.Snapshot, "error", err)
	}
	slog.Info("update confirmed", "from", t.rec.From, "to", t.rec.To)
	return nil
}

// Pause keeps the trial open for the next start, for when mailrelay is stopped
// before it finished starting.
func (t *Trial) Pause() error {
	t.rec.Started = false
	return t.rec.write(t.execPath)
}

// Rollback restores the previous database and binary, which the caller should
// then start. The database must be closed. It can be repeated if interrupted.
func (t *Trial) Rollback(cause error) error {
	old := backupPath(t.execPath)
	if _, err := os.Stat(old); err != nil {
		return fmt.Errorf("previous binary: %w", err)
	}
	if err := t.restoreDB(); err != nil {
		return fmt.Errorf("restoring the database: %w", err)
	}
	if err := os.Rename(old, t.execPath); err != nil {
		return fmt.Errorf("restoring the binary: %w", err)
	}
	t.rec.State = trialFailed
	t.rec.Error = fmt.Sprintf("%s couldn't start, so mailrelay went back to %s (%v)", t.rec.To, t.rec.From, cause)
	if err := t.rec.write(t.execPath); err != nil {
		// startTrial copes with a pending record in the old version.
		slog.Warn("couldn't record the rollback", "error", err)
	}
	return nil
}

// restoreDB puts the snapshot back. The new version's database is kept rather
// than deleted. The write-ahead log goes first: next to the snapshot it would
// be applied to the wrong database.
func (t *Trial) restoreDB() error {
	if _, err := os.Stat(t.rec.Snapshot); err != nil {
		if os.IsNotExist(err) {
			return nil // already restored by an interrupted rollback
		}
		return err
	}
	for _, suffix := range []string{"-wal", "-shm", ""} {
		err := os.Rename(t.rec.DBPath+suffix, failedDBPath(t.rec.DBPath)+suffix)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return os.Rename(t.rec.Snapshot, t.rec.DBPath)
}
