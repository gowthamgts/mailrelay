package mcpserver

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/gowthamgts/mailrelay/internal/models"
	"github.com/gowthamgts/mailrelay/internal/webhook"
)

// hidden replaces anything that may contain a credential in tool results.
const hidden = webhook.Hidden

func hideURL(raw string) string { return webhook.HideURL(raw) }

var urlPattern = regexp.MustCompile(`https?://[^\s"'<>\\]+`)

// hideURLs shortens every URL in an error message; Go's HTTP errors quote them.
func hideURLs(s string) string {
	return urlPattern.ReplaceAllStringFunc(s, hideURL)
}

// ruleSecrets lists the credentials in the rules, longest first. Responses are
// stored without the credentials of their own rule; this also covers those of
// other rules, and responses stored by versions that kept them as received.
func ruleSecrets(records []models.RuleRecord) []string {
	webhooks := make([]models.WebhookConfig, len(records))
	for i, r := range records {
		webhooks[i] = r.Webhook
	}
	return webhook.Secrets(webhooks...)
}

// cleanText prepares text from outside for a tool result: no invisible
// characters, no credentials, and at most limit bytes. Invisible characters go
// first, since removing them could complete a credential.
func cleanText(s string, secrets []string, limit int) (string, bool) {
	return truncate(webhook.HideSecrets(dropInvisible(s), secrets), limit)
}

// truncate cuts s to at most limit bytes without splitting a character.
func truncate(s string, limit int) (string, bool) {
	if len(s) <= limit {
		return s, false
	}
	return strings.ToValidUTF8(s[:limit], ""), true
}

// clipper prepares sender-controlled fields for a tool result and remembers
// whether it left anything out. Without limits, one email with a huge subject
// or recipient list would make every result that includes it unusable.
type clipper struct{ cut bool }

func (c *clipper) text(s string, limit int) string {
	s, cut := truncate(dropInvisible(s), limit)
	if cut {
		c.cut = true
		s += "…"
	}
	return s
}

func (c *clipper) list(values []string, maxItems, limit int) []string {
	if values == nil {
		return nil
	}
	if len(values) > maxItems {
		c.cut = true
		values = values[:maxItems]
	}
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = c.text(v, limit)
	}
	return out
}

// headers keeps the first maxHeaderValues values, in order of header name.
func (c *clipper) headers(all map[string][]string) map[string][]string {
	out := make(map[string][]string, min(len(all), maxHeaderValues))
	left := maxHeaderValues
	for _, name := range slices.Sorted(maps.Keys(all)) {
		if left == 0 {
			c.cut = true
			break
		}
		values := c.list(all[name], left, maxHeaderChars)
		out[c.text(name, maxValueChars)] = values
		left -= len(values)
	}
	return out
}
