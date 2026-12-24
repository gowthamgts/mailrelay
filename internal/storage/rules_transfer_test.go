package storage

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/gowthamgts/mailrelay/internal/models"
)

func TestRulesTransfer(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "rules.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	n := 7
	enabled := false
	source := []models.TransferRule{{Name: "alerts", Enabled: true, Position: 3, Match: models.MatcherConfig{Mode: "any", Conditions: []models.MatchCondition{{Field: "subject", Pattern: "/invoice/i/"}}}, Webhook: models.WebhookConfig{URL: "https://example.com/hook?token=secret", Method: "PUT", Headers: map[string]string{"Authorization": "Bearer secret"}, PayloadTemplate: `{"text": {{ .Subject }}}`, Timeout: &n, RetryOnTimeout: &enabled}}}
	if err := s.ImportRules(ctx, source, false); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		records, err := s.ListRules(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var decoded []models.TransferRule
		for _, r := range records {
			decoded = append(decoded, models.TransferRule{Name: r.Name, Enabled: r.Enabled, Position: r.Position, Match: r.Match, Webhook: r.Webhook})
		}
		if !reflect.DeepEqual(decoded, source) {
			t.Fatalf("round trip: %#v", decoded)
		}
		if err := s.ImportRules(ctx, decoded, true); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := s.ListRules(ctx)
	other := models.TransferRule{Name: "other", Enabled: false, Position: 8, Webhook: models.WebhookConfig{URL: "https://example.com/other", Method: "POST"}}
	if err := s.ImportRules(ctx, []models.TransferRule{other}, false); err != nil {
		t.Fatal(err)
	}
	records, _ := s.ListRules(ctx)
	if len(records) != 2 {
		t.Fatal("merge removed a rule")
	}
	source[0].Enabled = false
	if err := s.ImportRules(ctx, source, false); err != nil {
		t.Fatal(err)
	}
	current, err := s.GetRule(ctx, before[0].ID)
	if err != nil || current.Enabled {
		t.Fatalf("merge did not update existing identity: %v", err)
	}
	baseline, _ := s.ListRules(ctx)
	// A database error after the first insert must roll back that insert and deletion.
	if _, err := s.db.Exec(`CREATE TRIGGER reject_import BEFORE INSERT ON rules WHEN new.name = 'fail' BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	fail := other
	fail.Name = "fail"
	if err := s.ImportRules(ctx, []models.TransferRule{other, fail}, true); err == nil {
		t.Fatal("expected transaction error")
	}
	records, _ = s.ListRules(ctx)
	if !reflect.DeepEqual(records, baseline) {
		t.Fatal("transaction did not roll back")
	}
	if err := s.ImportRules(ctx, []models.TransferRule{other}, true); err != nil {
		t.Fatal(err)
	}
	records, _ = s.ListRules(ctx)
	if len(records) != 1 || records[0].Name != "other" {
		t.Fatal("replace kept absent rule")
	}
	if err := s.ImportRules(ctx, []models.TransferRule{}, true); err != nil {
		t.Fatal(err)
	}
	records, _ = s.ListRules(ctx)
	if len(records) != 0 {
		t.Fatal("empty replace did not clear rules")
	}
}

func TestRulesImportDatabaseFailures(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "rules.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	original := models.TransferRule{Name: "original", Enabled: true, Webhook: models.WebhookConfig{URL: "https://example.com"}}
	if err := s.ImportRules(ctx, []models.TransferRule{original}, false); err != nil {
		t.Fatal(err)
	}
	before, err := s.ListRules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER reject_delete BEFORE DELETE ON rules BEGIN SELECT RAISE(ABORT, 'deletion denied'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportRules(ctx, []models.TransferRule{}, true); err == nil {
		t.Fatal("expected deletion failure")
	}
	after, err := s.ListRules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("failed replace changed existing rules")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportRules(ctx, []models.TransferRule{original}, false); err == nil {
		t.Fatal("expected closed database failure")
	}
}

func TestImportApprovesOnlyEnabledRules(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	rule := &models.RuleRecord{Name: "a", PendingApproval: true, Webhook: models.WebhookConfig{URL: "https://example.com/", Method: "POST"}}
	if err := s.SaveRule(ctx, rule); err != nil {
		t.Fatal(err)
	}
	item := models.TransferRule{Name: "a", Position: 3, Webhook: rule.Webhook}
	for _, enabled := range []bool{false, true} {
		item.Enabled = enabled
		if err := s.ImportRules(ctx, []models.TransferRule{item}, false); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetRule(ctx, rule.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.PendingApproval == enabled {
			t.Errorf("enabled = %v: pending = %v", enabled, got.PendingApproval)
		}
	}
}

func TestRestoreKeepsPendingApproval(t *testing.T) {
	ctx := context.Background()
	item := models.TransferRule{Name: "a", PendingApproval: true, Webhook: models.WebhookConfig{URL: "https://example.com/", Method: "POST"}}
	for name, replace := range map[string]bool{"merge": false, "replace": true} {
		t.Run(name, func(t *testing.T) {
			s, err := Open(filepath.Join(t.TempDir(), "test.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			// The rule was approved and paused since the export.
			if err := s.SaveRule(ctx, &models.RuleRecord{Name: "a", Webhook: item.Webhook}); err != nil {
				t.Fatal(err)
			}
			for _, enabled := range []bool{false, true} {
				item.Enabled = enabled
				if err := s.ImportRules(ctx, []models.TransferRule{item}, replace); err != nil {
					t.Fatal(err)
				}
				got, err := s.ListRules(ctx)
				if err != nil || len(got) != 1 {
					t.Fatal(got, err)
				}
				if got[0].PendingApproval == enabled {
					t.Errorf("enabled = %v: pending = %v", enabled, got[0].PendingApproval)
				}
			}
		})
	}
}

func TestApproveRule(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	rule := &models.RuleRecord{Name: "a", PendingApproval: true, Webhook: models.WebhookConfig{URL: "https://example.com/", Method: "POST"}}
	if err := s.SaveRule(ctx, rule); err != nil {
		t.Fatal(err)
	}
	stale := rule.UpdatedAt
	if err := s.UpdateRule(ctx, rule); err != nil {
		t.Fatal(err)
	}
	current := rule.UpdatedAt
	for _, step := range []struct {
		name string
		at   time.Time
		want bool
	}{{"stale", stale, false}, {"current", current, true}, {"again", current, false}} {
		if ok, err := s.ApproveRule(ctx, rule.ID, step.at); err != nil || ok != step.want {
			t.Errorf("%s = %v, %v", step.name, ok, err)
		}
	}
	if got, err := s.GetRule(ctx, rule.ID); err != nil || !got.Enabled || got.PendingApproval {
		t.Errorf("rule = %+v, %v", got, err)
	}
}

func TestApproveRuleFailures(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	rule := &models.RuleRecord{Name: "a", PendingApproval: true, Webhook: models.WebhookConfig{URL: "https://example.com/", Method: "POST"}}
	if err := s.SaveRule(ctx, rule); err != nil {
		t.Fatal(err)
	}
	mustFail := func(step string) {
		t.Helper()
		if ok, err := s.ApproveRule(ctx, rule.ID, rule.UpdatedAt); ok || err == nil {
			t.Errorf("%s: approved = %v, err = %v", step, ok, err)
		}
	}
	if _, err := s.db.Exec(`CREATE TRIGGER no_update BEFORE UPDATE ON rules BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	mustFail("update refused")
	if got, err := s.GetRule(ctx, rule.ID); err != nil || got.Enabled || !got.PendingApproval {
		t.Errorf("rule = %+v, %v", got, err)
	}
	if _, err := s.db.Exec(`DROP TABLE rules`); err != nil {
		t.Fatal(err)
	}
	mustFail("no table")
	s.Close()
	mustFail("closed")
}
