package webhook

import (
	"encoding/base64"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/gowthamgts/mailrelay/internal/models"
)

// Hidden replaces anything that may contain a credential.
const Hidden = "[hidden]"

// Headers whose values are never credentials.
var plainHeaders = []string{"accept", "content-type", "user-agent"}

// IsPlainHeader reports whether a header's value is never a credential.
func IsPlainHeader(name string) bool {
	return slices.Contains(plainHeaders, strings.ToLower(strings.TrimSpace(name)))
}

// HideURL keeps only the scheme and host of a webhook URL. Services such as
// Slack and Discord put the secret in the path, others in the query.
func HideURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return Hidden
	}
	base := u.Scheme + "://" + u.Host
	if u.User == nil && u.RawQuery == "" && u.Fragment == "" && (u.Path == "" || u.Path == "/") {
		return base + u.Path
	}
	return base + "/" + Hidden
}

// Secrets lists the credentials in webhooks, longest first, so they can be
// removed from responses of receivers that echo the request back.
func Secrets(webhooks ...models.WebhookConfig) []string {
	var secrets []string
	add := func(s string) {
		// Shorter strings would blank out unrelated text.
		if len(s) >= 8 {
			secrets = append(secrets, s)
		}
	}
	for _, wh := range webhooks {
		add(wh.SigningSecret)
		if HideURL(wh.URL) != wh.URL {
			add(wh.URL)
			if u, err := url.Parse(wh.URL); err == nil {
				addURLParts(u, add)
			}
		}
		for name, value := range wh.Headers {
			if IsPlainHeader(name) {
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

// HideSecrets replaces every occurrence of the given secrets in s.
func HideSecrets(s string, secrets []string) string {
	for _, secret := range secrets {
		s = strings.ReplaceAll(s, secret, Hidden)
	}
	return s
}
