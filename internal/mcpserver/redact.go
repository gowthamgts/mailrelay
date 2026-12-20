package mcpserver

import (
	"encoding/base64"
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
				addURLParts(u, add)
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

// addURLParts adds the pieces of a webhook URL that can hold a credential.
// Receivers that echo a parsed request return them one by one.
func addURLParts(u *url.URL, add func(string)) {
	add(u.RequestURI())
	add(u.Path)
	add(u.EscapedPath())
	for _, pair := range strings.Split(u.RawQuery, "&") {
		_, value, _ := strings.Cut(pair, "=")
		add(value)
	}
	for _, values := range u.Query() {
		for _, value := range values {
			add(value)
		}
	}
	if u.User == nil {
		return
	}
	name := u.User.Username()
	password, _ := u.User.Password()
	if password == "" {
		add(name) // some services take a token as the username
	}
	add(password)
	// Go sends the user info as basic auth.
	add(base64.StdEncoding.EncodeToString([]byte(name + ":" + password)))
}

// cleanText prepares text from outside for a tool result: no invisible
// characters, no credentials, and at most limit bytes. Invisible characters go
// first, since removing them could complete a credential.
func cleanText(s string, secrets []string, limit int) (string, bool) {
	return truncate(hideSecrets(dropInvisible(s), secrets), limit)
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
