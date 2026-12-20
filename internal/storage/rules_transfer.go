package storage

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/gowthamgts/mailrelay/internal/models"
)

// ImportRules applies the entire file atomically; callers must validate items first
// (rules.Decode and rules.ValidateImport).
// Merge preserves the identity of existing rules, matching exact names.
// Importing a rule as enabled approves it, since only people can import. One that
// was exported while waiting for approval keeps waiting.
func (s *Store) ImportRules(ctx context.Context, items []models.TransferRule, replace bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if replace {
		if _, err := tx.ExecContext(ctx, `DELETE FROM rules`); err != nil {
			return err
		}
	}
	for _, r := range items {
		match, _ := json.Marshal(r.Match)
		wh, _ := json.Marshal(r.Webhook)
		now := time.Now().UTC()
		_, err := tx.ExecContext(ctx, `INSERT INTO rules (id,name,enabled,match_config,webhook_config,position,created_at,updated_at,pending_approval) VALUES (?,?,?,?,?,?,?,?,?)
   ON CONFLICT(name) DO UPDATE SET enabled=excluded.enabled, match_config=excluded.match_config, webhook_config=excluded.webhook_config, position=excluded.position, updated_at=excluded.updated_at,
     pending_approval = CASE WHEN excluded.enabled THEN 0 ELSE MAX(pending_approval, excluded.pending_approval) END
   WHERE enabled != excluded.enabled OR match_config != excluded.match_config OR webhook_config != excluded.webhook_config OR position != excluded.position OR pending_approval < excluded.pending_approval`, uuid.NewString(), r.Name, boolToInt(r.Enabled), string(match), string(wh), r.Position, now, now, boolToInt(r.PendingApproval && !r.Enabled))
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}
