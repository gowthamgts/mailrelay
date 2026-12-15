package rules

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/gowthamgts/mailrelay/internal/models"
)

func TestImportValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*models.RuleRecord)
	}{
		{"regex", func(r *models.RuleRecord) {
			r.Match.Conditions = []models.MatchCondition{{Field: "subject", Pattern: "/[/"}}
		}},
		{"glob", func(r *models.RuleRecord) {
			r.Match.Conditions = []models.MatchCondition{{Field: "from", Pattern: "["}}
		}},
		{"field", func(r *models.RuleRecord) {
			r.Match.Conditions = []models.MatchCondition{{Field: "unknown", Pattern: "*"}}
		}},
		{"operator", func(r *models.RuleRecord) {
			r.Match.Conditions = []models.MatchCondition{{Field: "from", Operator: "starts_with", Pattern: "*"}}
		}},
		{"glob with not_matches", func(r *models.RuleRecord) {
			r.Match.Conditions = []models.MatchCondition{{Field: "from", Operator: "not_matches", Pattern: "["}}
		}},
		{"pattern with present", func(r *models.RuleRecord) {
			r.Match.Conditions = []models.MatchCondition{{Field: "from", Operator: "present", Pattern: "*"}}
		}},
		{"missing pattern with contains", func(r *models.RuleRecord) {
			r.Match.Conditions = []models.MatchCondition{{Field: "from", Operator: "not_contains"}}
		}},
		{"template", func(r *models.RuleRecord) { r.Webhook.PayloadTemplate = "{{ broken }}" }},
		{"url", func(r *models.RuleRecord) { r.Webhook.URL = "/relative" }},
		{"header", func(r *models.RuleRecord) { r.Webhook.Headers = map[string]string{"Authorization": "x\r\ny"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := models.RuleRecord{Name: "test", Webhook: models.WebhookConfig{URL: "https://example.com", Method: "POST"}}
			tc.change(&r)
			if Validate(&r) == nil {
				t.Fatal("expected rejection")
			}
		})
	}
	for _, input := range []string{`version: 2
rules: []`, `version: 1
rules: []
unknown: true`, `version: 1
rules: []
---
rules: []`, `version: 1
rules: []
rules: []`} {
		if _, err := Decode([]byte(input)); err == nil {
			t.Fatalf("accepted %s", input)
		}
	}
	r := TransferRule{Name: "same", Webhook: models.WebhookConfig{URL: "https://example.com"}}
	if err := ValidateImport([]TransferRule{r, r}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatal(err)
	}
}

func TestValidateOperators(t *testing.T) {
	for _, c := range []models.MatchCondition{
		{Field: "subject", Pattern: "*"},
		{Field: "subject", Operator: "matches", Pattern: "*"},
		{Field: "subject", Operator: "not_matches", Pattern: "/x/"},
		{Field: "subject", Operator: "equals", Pattern: "[unbalanced"},
		{Field: "subject", Operator: "not_equals", Pattern: "/not a regex"},
		{Field: "subject", Operator: "contains", Pattern: "[unbalanced"},
		{Field: "subject", Operator: "not_contains", Pattern: "/not a regex"},
		{Field: "cc", Operator: "present"},
		{Field: "header", Header: "List-Id", Operator: "not_present"},
	} {
		r := models.RuleRecord{Name: "test", Webhook: models.WebhookConfig{URL: "https://example.com", Method: "POST"}}
		r.Match.Conditions = []models.MatchCondition{c}
		if err := Validate(&r); err != nil {
			t.Errorf("Validate(%+v) = %v", c, err)
		}
	}
}

func TestImportValidationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*models.RuleRecord)
		want   string
	}{
		{"blank name", func(r *models.RuleRecord) { r.Name = " \t" }, "rule name is required"},
		{"negative position", func(r *models.RuleRecord) { r.Position = -1 }, "position must be non-negative"},
		{"invalid method", func(r *models.RuleRecord) { r.Webhook.Method = "POST GET" }, "invalid webhook method"},
		{"invalid header name", func(r *models.RuleRecord) { r.Webhook.Headers = map[string]string{"Bad Header": "value"} }, "invalid webhook header name"},
		{"empty header name", func(r *models.RuleRecord) { r.Webhook.Headers = map[string]string{"": "value"} }, "invalid webhook header"},
		{"negative timeout", func(r *models.RuleRecord) { n := -1; r.Webhook.Timeout = &n }, "timeout and max retries must be non-negative"},
		{"negative retries", func(r *models.RuleRecord) { n := -1; r.Webhook.MaxRetries = &n }, "timeout and max retries must be non-negative"},
		{"zero initial wait", func(r *models.RuleRecord) { n := 0; r.Webhook.InitialWait = &n }, "retry waits must be at least 1 second"},
		{"negative max wait", func(r *models.RuleRecord) { n := -1; r.Webhook.MaxWait = &n }, "retry waits must be at least 1 second"},
		{"inverted waits", func(r *models.RuleRecord) { a, b := 2, 1; r.Webhook.InitialWait, r.Webhook.MaxWait = &a, &b }, "initial wait cannot exceed max wait"},
		{"unknown mode", func(r *models.RuleRecord) { r.Match.Mode = "none" }, "match mode must be all or any"},
		{"missing header name", func(r *models.RuleRecord) {
			r.Match.Conditions = []models.MatchCondition{{Field: "header", Pattern: "*"}}
		}, "header conditions require a header name"},
		{"blank pattern", func(r *models.RuleRecord) {
			r.Match.Conditions = []models.MatchCondition{{Field: "subject", Pattern: " \t"}}
		}, "condition pattern is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := models.RuleRecord{Name: "test", Webhook: models.WebhookConfig{URL: "https://example.com", Method: "POST"}}
			tc.change(&r)
			err := ValidateImport([]TransferRule{Portable(r)})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	// Zero disables timeouts/retries; waits accept one second and may be equal.
	zero, one := 0, 1
	r := models.RuleRecord{Name: "boundaries", Webhook: models.WebhookConfig{URL: "http://example.com", Timeout: &zero, MaxRetries: &zero, InitialWait: &one, MaxWait: &one}, Match: models.MatcherConfig{Mode: "all", Conditions: []models.MatchCondition{{Field: "header", Header: "X-Source", Pattern: "alerts*"}}}}
	if err := Validate(&r); err != nil {
		t.Fatal(err)
	}
}

func TestDecodeRejectsMalformedFiles(t *testing.T) {
	for _, input := range []string{
		"version: [",                         // Invalid YAML.
		"? [complex, key]\n: value",          // Non-string map key cannot become JSON.
		"version: 1\nrules: []\nextra: .nan", // Non-finite YAML numbers cannot become JSON.
		"version: 1\nrules: null",            // Do not accidentally interpret null as replace-all.
		"version: 1\nrules:\n  - name: invalid\n    webhook:\n      url: /relative",
		"version: 1\nrules:\n  - name: invalid\n    webhook:\n      url: https://example.com\n      unknown: true",
	} {
		t.Run(input, func(t *testing.T) {
			if _, err := Decode([]byte(input)); err == nil {
				t.Fatal("invalid file accepted")
			}
		})
	}
}

func TestExportImportKeepsOperators(t *testing.T) {
	var conds []models.MatchCondition
	for _, op := range append([]string{""}, models.MatchOperators...) {
		c := models.MatchCondition{Field: "subject", Operator: op, Pattern: "weekly"}
		if !c.NeedsPattern() {
			c.Pattern = ""
		}
		conds = append(conds, c)
	}
	conds = append(conds, models.MatchCondition{Field: "header", Header: "List-Id", Operator: models.OperatorPresent})
	// An explicit "matches" imports as the implicit default, like the editor stores it.
	want := append([]models.MatchCondition(nil), conds...)
	for i := range want {
		if want[i].Operator == models.OperatorMatches {
			want[i].Operator = ""
		}
	}
	records := []models.RuleRecord{{Name: "all-ops", Enabled: true, Match: models.MatcherConfig{Mode: "any", Conditions: conds},
		Webhook: models.WebhookConfig{URL: "https://example.com/hook", Method: "POST"}}}

	for _, format := range []string{"yaml", "json"} {
		t.Run(format, func(t *testing.T) {
			b, err := Export(records, format)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Decode(b)
			if err != nil {
				t.Fatalf("Decode: %v\n%s", err, b)
			}
			if !reflect.DeepEqual(got[0].Match.Conditions, want) {
				t.Errorf("conditions = %+v, want %+v", got[0].Match.Conditions, want)
			}
			// The default operator stays implicit, so old exports and new ones look alike.
			if n := strings.Count(string(b), "operator"); n != len(models.MatchOperators)+1 {
				t.Errorf("operator keys = %d, want %d:\n%s", n, len(models.MatchOperators)+1, b)
			}
		})
	}
}

func TestExampleRulesFileIsValid(t *testing.T) {
	b, err := os.ReadFile("../../rules.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	items, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	ops := map[string]bool{}
	for _, c := range items[0].Match.Conditions {
		ops[c.EffectiveOperator()] = true
	}
	if !ops[models.OperatorMatches] || !ops[models.OperatorNotContains] || !ops[models.OperatorNotPresent] {
		t.Errorf("example no longer shows operators: %+v", items[0].Match.Conditions)
	}
}
