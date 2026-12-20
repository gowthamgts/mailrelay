package mcpserver

import (
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/gowthamgts/mailrelay/internal/models"
)

// hidden replaces anything that may contain a credential in tool results.
const hidden = "[hidden]"

// Headers whose values are never credentials.
var plainHeaders = []string{"accept", "content-type", "user-agent"}

func isPlainHeader(name string) bool {
	return slices.Contains(plainHeaders, strings.ToLower(strings.TrimSpace(name)))
}

// hideURL keeps only the scheme and host of a webhook URL. Services such as
// Slack and Discord put the secret in the path, others in the query.
func hideURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return hidden
	}
	base := u.Scheme + "://" + u.Host
	if u.User == nil && u.RawQuery == "" && u.Fragment == "" && (u.Path == "" || u.Path == "/") {
		return base + u.Path
	}
	return base + "/" + hidden
}

// origin is the part of a URL that decides who receives a request.
func origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

var urlPattern = regexp.MustCompile(`https?://[^\s"'<>\\]+`)

// hideURLs shortens every URL in an error message; Go's HTTP errors quote them.
func hideURLs(s string) string {
	return urlPattern.ReplaceAllStringFunc(s, hideURL)
}

// ruleSecrets lists the credentials in the rules, longest first, so they can be
// removed from responses of receivers that echo the request back.
func ruleSecrets(records []models.RuleRecord) []string {
	var secrets []string
	add := func(s string) {
		// Shorter strings would blank out unrelated text.
		if len(s) >= 8 {
			secrets = append(secrets, s)
		}
	}
	for _, r := range records {
		add(r.Webhook.SigningSecret)
		if hideURL(r.Webhook.URL) != r.Webhook.URL {
			add(r.Webhook.URL)
			if u, err := url.Parse(r.Webhook.URL); err == nil {
				add(u.RequestURI())
			}
		}
		for name, value := range r.Webhook.Headers {
			if isPlainHeader(name) {
				continue
			}
			add(value)
			if _, token, ok := strings.Cut(value, " "); ok { // "Bearer <token>"
				add(token)
			}
		}
	}
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	return secrets
}

func hideSecrets(s string, secrets []string) string {
	for _, secret := range secrets {
		s = strings.ReplaceAll(s, secret, hidden)
	}
	return s
}

// truncate cuts s to at most limit bytes without splitting a character.
func truncate(s string, limit int) (string, bool) {
	if len(s) <= limit {
		return s, false
	}
	return strings.ToValidUTF8(s[:limit], ""), true
}
