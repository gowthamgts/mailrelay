package rules

import (
	"strings"
	"testing"

	"github.com/gowthamgts/mailrelay/internal/models"
)

func TestMatchPattern(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		value   string
		want    bool
	}{
		{"glob exact", "user@example.com", "user@example.com", true},
		{"glob case insensitive", "USER@EXAMPLE.COM", "user@example.com", true},
		{"glob wildcard", "*@example.com", "anyone@example.com", true},
		{"glob no match", "user@example.com", "other@example.com", false},
		{"regex match", "/^user@/", "user@example.com", true},
		{"regex no match", "/^admin@/", "user@example.com", false},
		{"regex invalid returns false", "/[invalid/", "anything", false},
		{"wildcard star", "*", "anything", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := matchPattern(tt.pattern, tt.value)
			if got != tt.want {
				t.Errorf("matchPattern(%q, %q) = %v, want %v", tt.pattern, tt.value, got, tt.want)
			}
		})
	}
}

func TestMatchAny(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		values  []string
		want    bool
	}{
		{"matches one of many", "*@example.com", []string{"a@foo.com", "b@example.com"}, true},
		{"matches none", "*@example.com", []string{"a@foo.com", "b@bar.com"}, false},
		{"empty values", "*@example.com", nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := matchAny(tt.pattern, tt.values)
			if got != tt.want {
				t.Errorf("matchAny(%q, %v) = %v, want %v", tt.pattern, tt.values, got, tt.want)
			}
		})
	}
}

func TestMatchRule(t *testing.T) {
	email := &models.ParsedEmail{
		From:         "sender@example.com",
		To:           []string{"recipient@dest.com"},
		EnvelopeFrom: "bounce@ses.example.com",
		EnvelopeTo:   []string{"recipient@dest.com"},
		Subject:      "Hello World",
	}

	tests := []struct {
		name  string
		match models.MatcherConfig
		want  bool
	}{
		{
			"empty conditions match everything",
			models.MatcherConfig{},
			true,
		},
		{
			"all mode - all match",
			models.MatcherConfig{Conditions: []models.MatchCondition{
				{Field: "from", Pattern: "*@example.com"},
				{Field: "to", Pattern: "*@dest.com"},
				{Field: "subject", Pattern: "Hello*"},
			}},
			true,
		},
		{
			"all mode - one fails",
			models.MatcherConfig{Conditions: []models.MatchCondition{
				{Field: "from", Pattern: "*@example.com"},
				{Field: "to", Pattern: "*@other.com"},
			}},
			false,
		},
		{
			"any mode - one matches",
			models.MatcherConfig{Mode: "any", Conditions: []models.MatchCondition{
				{Field: "from", Pattern: "*@nope.com"},
				{Field: "subject", Pattern: "Hello*"},
			}},
			true,
		},
		{
			"any mode - none match",
			models.MatcherConfig{Mode: "any", Conditions: []models.MatchCondition{
				{Field: "from", Pattern: "*@nope.com"},
				{Field: "subject", Pattern: "Goodbye*"},
			}},
			false,
		},
		{
			"from matches header From",
			models.MatcherConfig{Conditions: []models.MatchCondition{
				{Field: "from", Pattern: "*@example.com"},
			}},
			true,
		},
		{
			"mail_from matches envelope",
			models.MatcherConfig{Conditions: []models.MatchCondition{
				{Field: "mail_from", Pattern: "*@ses.example.com"},
			}},
			true,
		},
		{
			"from does not match envelope",
			models.MatcherConfig{Conditions: []models.MatchCondition{
				{Field: "from", Pattern: "*@ses.example.com"},
			}},
			false,
		},
		{
			"from_domain matches header From domain",
			models.MatcherConfig{Conditions: []models.MatchCondition{
				{Field: "from_domain", Pattern: "example.com"},
			}},
			true,
		},
		{
			"to_domain matches header To domain",
			models.MatcherConfig{Conditions: []models.MatchCondition{
				{Field: "to_domain", Pattern: "dest.com"},
			}},
			true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := matchRule(tt.match, email)
			if got != tt.want {
				t.Errorf("matchRule() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestEngineMatch(t *testing.T) {
	testRules := []models.Rule{
		{Name: "rule1", Match: models.MatcherConfig{Conditions: []models.MatchCondition{
			{Field: "from_domain", Pattern: "example.com"},
		}}},
		{Name: "rule2", Match: models.MatcherConfig{Conditions: []models.MatchCondition{
			{Field: "from_domain", Pattern: "other.com"},
		}}},
		{Name: "rule3", Match: models.MatcherConfig{Conditions: []models.MatchCondition{
			{Field: "subject", Pattern: "*World*"},
		}}},
	}
	engine := NewEngine()
	engine.SetRules(testRules)

	email := &models.ParsedEmail{
		From:         "sender@example.com",
		To:           []string{"r@dest.com"},
		EnvelopeFrom: "sender@example.com",
		EnvelopeTo:   []string{"r@dest.com"},
		Subject:      "Hello World",
	}

	matched := engine.Match(email)
	if len(matched) != 2 {
		t.Fatalf("expected 2 matches, got %d: %v", len(matched), matched)
	}
	if matched[0].Name != "rule1" {
		t.Errorf("first match = %q, want rule1", matched[0].Name)
	}
	if matched[1].Name != "rule3" {
		t.Errorf("second match = %q, want rule3", matched[1].Name)
	}

	// No matches.
	noMatchEmail := &models.ParsedEmail{
		From:         "sender@nowhere.com",
		EnvelopeFrom: "sender@nowhere.com",
		EnvelopeTo:   []string{"r@dest.com"},
		Subject:      "Nothing",
	}
	if got := engine.Match(noMatchEmail); got != nil {
		t.Errorf("expected nil matches, got %v", got)
	}
}

func TestMatchConditionOperators(t *testing.T) {
	email := &models.ParsedEmail{
		From:         "Alerts@Example.com",
		To:           []string{"ops@dest.com", "dev@dest.com"},
		EnvelopeFrom: "bounce@ses.example.com",
		EnvelopeTo:   []string{"ops@dest.com"},
		Subject:      "[URGENT] Disk usage high",
		TextBody:     "please check the server",
		Headers:      map[string][]string{"X-Priority": {"1"}, "X-Empty": {""}},
	}

	tests := []struct {
		name string
		cond models.MatchCondition
		want bool
	}{
		{"empty operator is matches", models.MatchCondition{Field: "from", Pattern: "*@example.com"}, true},
		{"matches glob", models.MatchCondition{Field: "from", Operator: "matches", Pattern: "alerts@*"}, true},
		{"matches regex", models.MatchCondition{Field: "subject", Operator: "matches", Pattern: "/^\\[URGENT\\]/"}, true},
		{"not matches", models.MatchCondition{Field: "from", Operator: "not_matches", Pattern: "*@other.com"}, true},
		{"not matches miss", models.MatchCondition{Field: "from", Operator: "not_matches", Pattern: "*@example.com"}, false},
		{"not matches multi-value: one matches", models.MatchCondition{Field: "to", Operator: "not_matches", Pattern: "dev@*"}, false},
		{"equals exact, case-insensitive", models.MatchCondition{Field: "from", Operator: "equals", Pattern: " alerts@example.COM "}, true},
		{"equals is literal, not glob", models.MatchCondition{Field: "from", Operator: "equals", Pattern: "*@example.com"}, false},
		{"equals is literal, not regex", models.MatchCondition{Field: "subject", Operator: "equals", Pattern: "/URGENT/"}, false},
		{"equals whole value only", models.MatchCondition{Field: "subject", Operator: "equals", Pattern: "Disk usage high"}, false},
		{"equals miss", models.MatchCondition{Field: "from", Operator: "equals", Pattern: "x@example.com"}, false},
		{"not equals", models.MatchCondition{Field: "from", Operator: "not_equals", Pattern: "x@example.com"}, true},
		{"not equals miss", models.MatchCondition{Field: "from", Operator: "not_equals", Pattern: "ALERTS@example.com"}, false},
		{"not equals is literal", models.MatchCondition{Field: "from", Operator: "not_equals", Pattern: "*@example.com"}, true},
		{"not equals multi-value: none match", models.MatchCondition{Field: "to", Operator: "not_equals", Pattern: "ceo@dest.com"}, true},
		{"not equals multi-value: one matches", models.MatchCondition{Field: "to", Operator: "not_equals", Pattern: "dev@dest.com"}, false},
		{"contains case-insensitive", models.MatchCondition{Field: "subject", Operator: "contains", Pattern: "disk USAGE"}, true},
		{"contains is literal, not glob", models.MatchCondition{Field: "subject", Operator: "contains", Pattern: "disk*"}, false},
		{"contains is literal, not regex", models.MatchCondition{Field: "subject", Operator: "contains", Pattern: "[urgent]"}, true},
		{"contains miss", models.MatchCondition{Field: "subject", Operator: "contains", Pattern: "memory"}, false},
		{"contains body", models.MatchCondition{Field: "body", Operator: "contains", Pattern: "server"}, true},
		{"not contains", models.MatchCondition{Field: "subject", Operator: "not_contains", Pattern: "memory"}, true},
		{"not contains miss", models.MatchCondition{Field: "subject", Operator: "not_contains", Pattern: "urgent"}, false},
		{"not contains multi-value", models.MatchCondition{Field: "to", Operator: "not_contains", Pattern: "dev@"}, false},
		{"present", models.MatchCondition{Field: "subject", Operator: "present"}, true},
		{"present missing cc", models.MatchCondition{Field: "cc", Operator: "present"}, false},
		{"not present missing cc", models.MatchCondition{Field: "cc", Operator: "not_present"}, true},
		{"not present html body", models.MatchCondition{Field: "body", Operator: "not_present"}, false},
		{"header present", models.MatchCondition{Field: "header", Header: "x-priority", Operator: "present"}, true},
		{"empty header is present", models.MatchCondition{Field: "header", Header: "X-Empty", Operator: "present"}, true},
		{"header not present", models.MatchCondition{Field: "header", Header: "List-Id", Operator: "not_present"}, true},
		{"header not present miss", models.MatchCondition{Field: "header", Header: "X-Priority", Operator: "not_present"}, false},
		{"missing header not matches", models.MatchCondition{Field: "header", Header: "List-Id", Operator: "not_matches", Pattern: "*"}, true},
		{"header without name never matches", models.MatchCondition{Field: "header", Operator: "not_present"}, false},
		{"unknown field never matches", models.MatchCondition{Field: "nope", Operator: "not_present"}, false},
		{"unknown operator never matches", models.MatchCondition{Field: "from", Operator: "bogus", Pattern: "*"}, false},
		{"text-only body ignores empty html part", models.MatchCondition{Field: "body", Pattern: "/^$/"}, false},
		{"text-only body not matches empty", models.MatchCondition{Field: "body", Operator: "not_matches", Pattern: "/^$/"}, true},
		{"empty pattern: contains never matches", models.MatchCondition{Field: "subject", Operator: "contains", Pattern: " "}, false},
		{"empty pattern: not contains never matches", models.MatchCondition{Field: "subject", Operator: "not_contains"}, false},
		{"empty pattern: equals never matches", models.MatchCondition{Field: "subject", Operator: "equals"}, false},
		{"empty pattern: not matches never matches", models.MatchCondition{Field: "subject", Operator: "not_matches"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchCondition(tt.cond, email); got != tt.want {
				t.Errorf("matchCondition(%+v) = %v, want %v", tt.cond, got, tt.want)
			}
		})
	}
}

// TestOperatorsOnEveryField runs every operator against every field, once with
// the field set and once with it empty, so no field/operator pair goes untested.
func TestOperatorsOnEveryField(t *testing.T) {
	// set fills the field with value; value is what the condition sees.
	// Single-value fields count as empty text when unset, so patterns that
	// match "" (like *) still pass; list fields and headers have no values.
	single := map[string]bool{"from": true, "mail_from": true, "subject": true, "from_domain": true, "mail_from_domain": true, "body": true}
	fields := []struct {
		field, header, value string
		set                  func(e *models.ParsedEmail)
	}{
		{"from", "", "alice@example.org", func(e *models.ParsedEmail) { e.From = "alice@example.org" }},
		{"to", "", "alice@example.org", func(e *models.ParsedEmail) { e.To = []string{"alice@example.org"} }},
		{"cc", "", "alice@example.org", func(e *models.ParsedEmail) { e.CC = []string{"alice@example.org"} }},
		{"mail_from", "", "alice@example.org", func(e *models.ParsedEmail) { e.EnvelopeFrom = "alice@example.org" }},
		{"rcpt_to", "", "alice@example.org", func(e *models.ParsedEmail) { e.EnvelopeTo = []string{"alice@example.org"} }},
		{"subject", "", "weekly report", func(e *models.ParsedEmail) { e.Subject = "weekly report" }},
		{"from_domain", "", "example.org", func(e *models.ParsedEmail) { e.From = "alice@example.org" }},
		{"to_domain", "", "example.org", func(e *models.ParsedEmail) { e.To = []string{"alice@example.org"} }},
		{"mail_from_domain", "", "example.org", func(e *models.ParsedEmail) { e.EnvelopeFrom = "alice@example.org" }},
		{"rcpt_to_domain", "", "example.org", func(e *models.ParsedEmail) { e.EnvelopeTo = []string{"alice@example.org"} }},
		{"header", "X-Test", "weekly report", func(e *models.ParsedEmail) { e.Headers = map[string][]string{"X-Test": {"weekly report"}} }},
		{"body", "", "weekly report", func(e *models.ParsedEmail) { e.TextBody = "weekly report" }},
	}

	for _, f := range fields {
		glob := f.value[:3] + "*"
		part := f.value[2 : len(f.value)-2]
		cases := []struct {
			op, pattern     string
			withValue, none bool // expected result when the field is set / empty
		}{
			{"", f.value, true, false},
			{"matches", f.value, true, false},
			{"matches", glob, true, false},
			{"matches", "zzz*", false, false},
			{"matches", "*", true, single[f.field]},
			{"matches", "/.*/", true, single[f.field]},
			{"not_matches", "*", false, !single[f.field]},
			{"not_matches", "/.*/", false, !single[f.field]},
			{"not_matches", f.value, false, true},
			{"not_matches", glob, false, true},
			{"not_matches", "zzz*", true, true},
			{"equals", strings.ToUpper(f.value), true, false},
			{"equals", glob, false, false},
			{"equals", part, false, false},
			{"not_equals", f.value, false, true},
			{"not_equals", glob, true, true},
			{"contains", strings.ToUpper(part), true, false},
			{"contains", "zzz", false, false},
			{"not_contains", part, false, true},
			{"not_contains", "zzz", true, true},
			{"present", "", true, false},
			{"not_present", "", false, true},
		}
		for _, c := range cases {
			cond := models.MatchCondition{Field: f.field, Header: f.header, Operator: c.op, Pattern: c.pattern}
			with := &models.ParsedEmail{}
			f.set(with)
			if got := matchCondition(cond, with); got != c.withValue {
				t.Errorf("%s %s %q on %q = %v, want %v", f.field, c.op, c.pattern, f.value, got, c.withValue)
			}
			if got := matchCondition(cond, &models.ParsedEmail{}); got != c.none {
				t.Errorf("%s %s %q on empty field = %v, want %v", f.field, c.op, c.pattern, got, c.none)
			}
		}
	}
}

func TestBodyParts(t *testing.T) {
	for _, tt := range []struct {
		name  string
		email *models.ParsedEmail
		cond  models.MatchCondition
		want  bool
	}{
		{"html-only body ignores empty text part", &models.ParsedEmail{HTMLBody: "<p>hi</p>"}, models.MatchCondition{Field: "body", Operator: "not_matches", Pattern: "/^$/"}, true},
		{"both parts are searched", &models.ParsedEmail{TextBody: "plain", HTMLBody: "<b>rich</b>"}, models.MatchCondition{Field: "body", Operator: "contains", Pattern: "rich"}, true},
		{"not contains checks both parts", &models.ParsedEmail{TextBody: "plain", HTMLBody: "<b>rich</b>"}, models.MatchCondition{Field: "body", Operator: "not_contains", Pattern: "rich"}, false},
		{"no body still matches * as before", &models.ParsedEmail{}, models.MatchCondition{Field: "body", Pattern: "*"}, true},
		{"whitespace-only part is skipped", &models.ParsedEmail{TextBody: "hello", HTMLBody: "  \n"}, models.MatchCondition{Field: "body", Pattern: "/^\\s*$/"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchCondition(tt.cond, tt.email); got != tt.want {
				t.Errorf("matchCondition(%+v) = %v, want %v", tt.cond, got, tt.want)
			}
		})
	}
}
