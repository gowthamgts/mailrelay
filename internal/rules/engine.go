package rules

import (
	"net/textproto"
	"path"
	"regexp"
	"strings"
	"sync"

	"github.com/gowthamgts/mailrelay/internal/metrics"
	"github.com/gowthamgts/mailrelay/internal/models"
)

// Engine evaluates emails against rules stored in the database.
type Engine struct {
	mu    sync.RWMutex
	rules []models.Rule
}

// NewEngine creates an empty rule engine. Call SetRules to populate it.
func NewEngine() *Engine {
	return &Engine{}
}

// SetRules replaces the current set of rules.
func (e *Engine) SetRules(rules []models.Rule) {
	e.mu.Lock()
	e.rules = rules
	e.mu.Unlock()
}

// SigningSecret returns the current webhook signing secret of the named rule.
func (e *Engine) SigningSecret(name string) (string, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, r := range e.rules {
		if r.Name == name {
			return r.Webhook.SigningSecret, true
		}
	}
	return "", false
}

// Match returns all rules that match the given email.
func (e *Engine) Match(email *models.ParsedEmail) []models.Rule {
	metrics.RulesEvaluatedTotal.Inc()

	e.mu.RLock()
	snapshot := e.rules
	e.mu.RUnlock()

	var matched []models.Rule
	for _, rule := range snapshot {
		if matchRule(rule.Match, email) {
			matched = append(matched, rule)
			metrics.RulesMatchedTotal.WithLabelValues(rule.Name).Inc()
		}
	}

	if len(matched) == 0 {
		metrics.RulesNoMatchTotal.Inc()
	}

	return matched
}

// Matches reports whether an email satisfies a matcher, without touching the
// loaded rules or the match metrics.
func Matches(m models.MatcherConfig, email *models.ParsedEmail) bool {
	return matchRule(m, email)
}

// Values returns what a condition compares its pattern with in an email.
func Values(c models.MatchCondition, email *models.ParsedEmail) []string {
	values, _, _ := conditionValues(c, email)
	return values
}

func matchRule(m models.MatcherConfig, email *models.ParsedEmail) bool {
	conds := m.Conditions
	if len(conds) == 0 {
		// No conditions = catch-all.
		return true
	}

	mode := m.EffectiveMode()
	for _, cond := range conds {
		hit := matchCondition(cond, email)
		if mode == "any" && hit {
			return true
		}
		if mode == "all" && !hit {
			return false
		}
	}
	// "all" mode: all passed. "any" mode: none matched.
	return mode == "all"
}

// matchCondition evaluates a single condition against the email.
func matchCondition(c models.MatchCondition, email *models.ParsedEmail) bool {
	values, present, ok := conditionValues(c, email)
	if !ok {
		return false
	}
	// Validation requires a pattern for these operators. If one slips through
	// (e.g. a hand-edited database), never match: every string contains "",
	// and the negated operators would otherwise match every email.
	if c.NeedsPattern() && strings.TrimSpace(c.Pattern) == "" {
		return false
	}

	switch c.EffectiveOperator() {
	case models.OperatorMatches:
		return matchAny(c.Pattern, values)
	case models.OperatorNotMatches:
		return !matchAny(c.Pattern, values)
	case models.OperatorEquals:
		return equalsAny(c.Pattern, values)
	case models.OperatorNotEquals:
		return !equalsAny(c.Pattern, values)
	case models.OperatorContains:
		return containsAny(c.Pattern, values)
	case models.OperatorNotContains:
		return !containsAny(c.Pattern, values)
	case models.OperatorPresent:
		return present
	case models.OperatorNotPresent:
		return !present
	default:
		return false
	}
}

// conditionValues returns the email values a condition's field refers to and
// whether the field is present. ok is false for unknown or incomplete fields,
// which never match regardless of operator.
func conditionValues(c models.MatchCondition, email *models.ParsedEmail) (values []string, present, ok bool) {
	switch c.Field {
	case "from":
		values = []string{email.From}
	case "to":
		values = email.To
	case "cc":
		values = email.CC
	case "mail_from":
		values = []string{email.EnvelopeFrom}
	case "rcpt_to":
		values = email.EnvelopeTo
	case "subject":
		values = []string{email.Subject}
	case "from_domain":
		values = []string{email.HeaderFromDomain()}
	case "to_domain":
		values = email.HeaderToDomains()
	case "mail_from_domain":
		values = []string{email.FromDomain()}
	case "rcpt_to_domain":
		values = email.ToDomains()
	case "header":
		if c.Header == "" {
			return nil, false, false
		}
		// mail.Header is a map[string][]string; use textproto canonical form.
		values, present = email.Headers[textproto.CanonicalMIMEHeaderKey(c.Header)]
		return values, present, true
	case "body":
		// A plain-text-only email has an empty HTML part (and vice versa); skip
		// it so negated operators aren't decided by the part that isn't there.
		// An email with no body at all is still treated as empty text.
		values = nil
		for _, part := range []string{email.TextBody, email.HTMLBody} {
			if strings.TrimSpace(part) != "" {
				values = append(values, part)
			}
		}
		if values == nil {
			values = []string{""}
		}
	default:
		return nil, false, false
	}
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return values, true, true
		}
	}
	return values, false, true
}

// matchAny returns true if the pattern matches any value in the list (OR logic).
func matchAny(pattern string, values []string) bool {
	for _, v := range values {
		if matchPattern(pattern, v) {
			return true
		}
	}
	return false
}

// equalsAny returns true if any value equals s, ignoring case and surrounding whitespace.
func equalsAny(s string, values []string) bool {
	s = strings.TrimSpace(s)
	for _, v := range values {
		if strings.EqualFold(strings.TrimSpace(v), s) {
			return true
		}
	}
	return false
}

// containsAny returns true if any value contains the substring (case-insensitive).
func containsAny(substr string, values []string) bool {
	substr = strings.ToLower(strings.TrimSpace(substr))
	for _, v := range values {
		if strings.Contains(strings.ToLower(v), substr) {
			return true
		}
	}
	return false
}

// matchPattern checks a single value against a pattern.
// Patterns wrapped in /…/ are treated as regex; otherwise glob via path.Match.
func matchPattern(pattern, value string) bool {
	pattern = strings.TrimSpace(pattern)
	value = strings.TrimSpace(value)

	// Regex mode: /pattern/
	if len(pattern) >= 2 && pattern[0] == '/' && pattern[len(pattern)-1] == '/' {
		re, err := regexp.Compile(pattern[1 : len(pattern)-1])
		if err != nil {
			return false
		}
		return re.MatchString(value)
	}

	// Glob mode (case-insensitive).
	matched, err := path.Match(strings.ToLower(pattern), strings.ToLower(value))
	if err != nil {
		return false
	}
	return matched
}
