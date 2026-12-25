package models

import (
	"net/mail"
	"strings"
	"time"
)

// ParsedEmail represents a fully parsed email message.
type ParsedEmail struct {
	From        string       `json:"from"`
	To          []string     `json:"to"`
	CC          []string     `json:"cc,omitempty"`
	Subject     string       `json:"subject"`
	TextBody    string       `json:"text_body,omitempty"`
	HTMLBody    string       `json:"html_body,omitempty"`
	Headers     mail.Header  `json:"headers,omitempty"`
	Attachments []Attachment `json:"attachments,omitempty"`
	AuthResult  *AuthResult  `json:"auth_result,omitempty"`

	// Envelope addresses from SMTP transaction (canonical).
	EnvelopeFrom string   `json:"envelope_from"`
	EnvelopeTo   []string `json:"envelope_to"`
}

// FromDomain extracts the domain part of the envelope From address.
func (e *ParsedEmail) FromDomain() string {
	return addressDomain(e.EnvelopeFrom)
}

// addressDomain returns what follows the last "@", since a quoted local part
// may contain one too. It returns "" if there is none.
func addressDomain(addr string) string {
	i := strings.LastIndexByte(addr, '@')
	if i < 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(addr[i+1:], "."))
}

// HeaderFromDomain extracts the domain part of the header From address.
func (e *ParsedEmail) HeaderFromDomain() string {
	return addressDomain(e.From)
}

// ToDomains returns deduplicated domains from the envelope To addresses.
func (e *ParsedEmail) ToDomains() []string {
	seen := make(map[string]struct{})
	var domains []string
	for _, addr := range e.EnvelopeTo {
		if d := addressDomain(addr); d != "" {
			if _, ok := seen[d]; !ok {
				seen[d] = struct{}{}
				domains = append(domains, d)
			}
		}
	}
	return domains
}

// HeaderToDomains returns deduplicated domains from the header To addresses.
func (e *ParsedEmail) HeaderToDomains() []string {
	seen := make(map[string]struct{})
	var domains []string
	for _, addr := range e.To {
		if d := addressDomain(addr); d != "" {
			if _, ok := seen[d]; !ok {
				seen[d] = struct{}{}
				domains = append(domains, d)
			}
		}
	}
	return domains
}

// Attachment represents an email attachment.
type Attachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Content     string `json:"content"` // base64-encoded
}

// AuthCheckResult represents the outcome of a single auth check.
type AuthCheckResult string

const (
	AuthPass AuthCheckResult = "pass"
	AuthFail AuthCheckResult = "fail"
	AuthNone AuthCheckResult = "none"
)

// AuthResult holds SPF, DKIM, DMARC, and ARC results and SMTP transport security.
type AuthResult struct {
	TLS   bool            `json:"tls"` // Whether the inbound SMTP connection used TLS.
	SPF   AuthCheckResult `json:"spf"`
	DKIM  AuthCheckResult `json:"dkim"`
	DMARC AuthCheckResult `json:"dmarc"`
	ARC   AuthCheckResult `json:"arc"`
	// Details explains each result in a sentence or two. Emails received by
	// older versions have none.
	Details AuthDetails `json:"details,omitzero"`
}

// AuthDetails holds a readable explanation of each auth result.
type AuthDetails struct {
	SPF   string `json:"spf,omitempty"`
	DKIM  string `json:"dkim,omitempty"`
	DMARC string `json:"dmarc,omitempty"`
	ARC   string `json:"arc,omitempty"`
}

// EmailStatus represents the lifecycle state of a processed email.
type EmailStatus string

const (
	EmailStatusReceived       EmailStatus = "received"
	EmailStatusDropped        EmailStatus = "dropped"
	EmailStatusDelivered      EmailStatus = "delivered"
	EmailStatusPartialFailure EmailStatus = "partial_failure"
	EmailStatusFailed         EmailStatus = "failed"
	EmailStatusRejected       EmailStatus = "rejected"
)

// EmailRecord is a persisted email with its processing status.
type EmailRecord struct {
	ID              string       `json:"id"`
	ReceivedAt      time.Time    `json:"received_at"`
	EnvelopeFrom    string       `json:"envelope_from"`
	EnvelopeTo      []string     `json:"envelope_to"`
	HeaderFrom      string       `json:"header_from"`
	HeaderTo        []string     `json:"header_to"`
	Subject         string       `json:"subject"`
	Status          EmailStatus  `json:"status"`
	RejectionReason string       `json:"rejection_reason,omitempty"`
	ParsedEmail     *ParsedEmail `json:"parsed_email,omitempty"`
	AuthResult      *AuthResult  `json:"auth_result,omitempty"`
}

// DisplayFrom returns the header From if available, otherwise the envelope From.
func (r *EmailRecord) DisplayFrom() string {
	if r.HeaderFrom != "" {
		return r.HeaderFrom
	}
	return r.EnvelopeFrom
}

// DisplayTo returns the header To if available, otherwise the envelope To.
func (r *EmailRecord) DisplayTo() []string {
	if len(r.HeaderTo) > 0 {
		return r.HeaderTo
	}
	return r.EnvelopeTo
}

// IsForwarded returns true when the envelope From differs from the header From,
// indicating the email was forwarded by an intermediate mail server.
func (r *EmailRecord) IsForwarded() bool {
	return r.HeaderFrom != "" && r.HeaderFrom != r.EnvelopeFrom
}

// DeliveryRecord tracks a single webhook delivery attempt for an email.
type DeliveryRecord struct {
	ID           string    `json:"id"`
	EmailID      string    `json:"email_id"`
	RuleName     string    `json:"rule_name"`
	Status       string    `json:"status"`
	StatusCode   int       `json:"status_code"`
	ErrorMessage string    `json:"error_message,omitempty"`
	ResponseBody string    `json:"response_body,omitempty"`
	Attempts     int       `json:"attempts"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// DeliveryResult is returned by the dispatcher after attempting a webhook.
type DeliveryResult struct {
	RuleName     string
	Status       string // "success", "failed", "rejected", "error", "cancelled"
	StatusCode   int
	Error        string
	ResponseBody string
	Attempts     int
}

// WebUIConfig controls the web UI and its backing store.
type WebUIConfig struct {
	Enabled       bool   `json:"enabled" koanf:"enabled"`
	DBPath        string `json:"db_path" koanf:"db_path"`
	RetentionDays int    `json:"retention_days" koanf:"retention_days"`
	RawEmailDir   string `json:"raw_email_dir" koanf:"raw_email_dir"`
}

// Condition operators. An empty operator means OperatorMatches, which is how
// rules behaved before operators existed.
const (
	OperatorMatches     = "matches"      // value matches the glob or /regex/ pattern
	OperatorNotMatches  = "not_matches"  // no value matches the glob or /regex/ pattern
	OperatorEquals      = "equals"       // value is exactly the pattern (case-insensitive)
	OperatorNotEquals   = "not_equals"   // no value is exactly the pattern
	OperatorContains    = "contains"     // value contains the pattern as a substring (case-insensitive)
	OperatorNotContains = "not_contains" // no value contains the pattern as a substring
	OperatorPresent     = "present"      // field has a non-empty value (headers: the header exists)
	OperatorNotPresent  = "not_present"  // field is empty or missing
)

// MatchOperators lists every valid condition operator.
var MatchOperators = []string{
	OperatorMatches, OperatorNotMatches, OperatorEquals, OperatorNotEquals, OperatorContains, OperatorNotContains, OperatorPresent, OperatorNotPresent,
}

// MatchCondition is a single condition in a rule's matcher.
type MatchCondition struct {
	Field    string `json:"field"`              // "from", "to", "cc", "mail_from", "rcpt_to", "subject", "header", "body"
	Operator string `json:"operator,omitempty"` // one of MatchOperators; empty means "matches"
	Pattern  string `json:"pattern,omitempty"`  // glob or /regex/ for matches, literal text otherwise; unused for present
	Header   string `json:"header,omitempty"`   // header name, only used when Field is "header"
}

// EffectiveOperator returns "matches" if Operator is empty.
func (c MatchCondition) EffectiveOperator() string {
	if c.Operator == "" {
		return OperatorMatches
	}
	return c.Operator
}

// NeedsPattern reports whether the condition's operator compares against a pattern.
func (c MatchCondition) NeedsPattern() bool {
	op := c.EffectiveOperator()
	return op != OperatorPresent && op != OperatorNotPresent
}

// IsPatternMatch reports whether the condition's pattern is a glob or /regex/
// rather than literal text.
func (c MatchCondition) IsPatternMatch() bool {
	op := c.EffectiveOperator()
	return op == OperatorMatches || op == OperatorNotMatches
}

// MatcherConfig defines the matching criteria for a rule.
type MatcherConfig struct {
	// Mode controls how conditions combine: "all" (AND, default) or "any" (OR).
	Mode       string           `json:"mode,omitempty"`
	Conditions []MatchCondition `json:"conditions,omitempty"`
}

// EffectiveMode returns "all" if Mode is empty.
func (m *MatcherConfig) EffectiveMode() string {
	if m.Mode == "any" {
		return "any"
	}
	return "all"
}

// WebhookConfig defines the webhook target for a rule.
type WebhookConfig struct {
	SigningSecret   string            `json:"signing_secret,omitempty"`
	URL             string            `json:"url"`
	Method          string            `json:"method"`
	Headers         map[string]string `json:"headers,omitempty"`
	PayloadTemplate string            `json:"payload_template,omitempty"`
	// Per-webhook overrides (nil = use global default).
	Timeout        *int  `json:"timeout,omitempty"` // seconds
	MaxRetries     *int  `json:"max_retries,omitempty"`
	InitialWait    *int  `json:"initial_wait,omitempty"` // seconds
	MaxWait        *int  `json:"max_wait,omitempty"`     // seconds
	RetryOnTimeout *bool `json:"retry_on_timeout,omitempty"`
}

// EffectiveTimeout returns the per-webhook timeout or the global default.
func (w *WebhookConfig) EffectiveTimeout(global time.Duration) time.Duration {
	if w.Timeout != nil {
		return time.Duration(*w.Timeout) * time.Second
	}
	return global
}

// EffectiveMaxRetries returns the per-webhook max retries or the global default.
func (w *WebhookConfig) EffectiveMaxRetries(global int) int {
	if w.MaxRetries != nil {
		return *w.MaxRetries
	}
	return global
}

// EffectiveInitialWait returns the per-webhook initial wait or the global default.
func (w *WebhookConfig) EffectiveInitialWait(global time.Duration) time.Duration {
	if w.InitialWait != nil {
		return time.Duration(*w.InitialWait) * time.Second
	}
	return global
}

// EffectiveMaxWait returns the per-webhook max wait or the global default.
func (w *WebhookConfig) EffectiveMaxWait(global time.Duration) time.Duration {
	if w.MaxWait != nil {
		return time.Duration(*w.MaxWait) * time.Second
	}
	return global
}

// EffectiveRetryOnTimeout returns the per-webhook retry_on_timeout or the global default.
func (w *WebhookConfig) EffectiveRetryOnTimeout(global bool) bool {
	if w.RetryOnTimeout != nil {
		return *w.RetryOnTimeout
	}
	return global
}

// Rule pairs a matcher with a webhook action.
type Rule struct {
	Name    string        `json:"name"`
	Match   MatcherConfig `json:"match"`
	Webhook WebhookConfig `json:"webhook"`
}

// RuleRecord is a rule persisted in the database (user-managed via the web UI).
type RuleRecord struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	Enabled   bool          `json:"enabled"`
	Match     MatcherConfig `json:"match"`
	Webhook   WebhookConfig `json:"webhook"`
	Position  int           `json:"position"`
	CreatedAt time.Time     `json:"created_at"`
	UpdatedAt time.Time     `json:"updated_at"`
	// PendingApproval marks a rule whose webhook URL, headers or payload template
	// were set by an agent and not yet approved in the web UI. Such a rule is never
	// enabled.
	PendingApproval bool `json:"pending_approval,omitempty"`
}

// ToRule converts a RuleRecord to a Rule for use in the matching engine.
func (r *RuleRecord) ToRule() Rule {
	return Rule{
		Name:    r.Name,
		Match:   r.Match,
		Webhook: r.Webhook,
	}
}

// WebhookPolicy holds settings that apply to every outgoing webhook request.
type WebhookPolicy struct {
	Workers         int           `json:"workers" koanf:"workers"`
	ShutdownTimeout time.Duration `json:"shutdown_timeout" koanf:"shutdown_timeout"`
	// AllowPrivateNetworks lets webhooks (and the UI's Test button) reach
	// loopback, private, link-local and other internal addresses.
	AllowPrivateNetworks bool `json:"allow_private_networks" koanf:"allow_private_networks"`
}

// RetryConfig controls exponential backoff for webhook delivery.
type RetryConfig struct {
	MaxRetries     int           `json:"max_retries" koanf:"max_retries"`
	InitialWait    time.Duration `json:"initial_wait" koanf:"initial_wait"`
	MaxWait        time.Duration `json:"max_wait" koanf:"max_wait"`
	Timeout        time.Duration `json:"timeout" koanf:"timeout"`
	RetryOnTimeout bool          `json:"retry_on_timeout" koanf:"retry_on_timeout"`
}

// SMTPConfig defines SMTP server settings.
type SMTPConfig struct {
	TLSCert           string        `json:"tls_cert" koanf:"tls_cert"`
	TLSKey            string        `json:"tls_key" koanf:"tls_key"`
	RequireTLS        bool          `json:"require_tls" koanf:"require_tls"`
	Addr              string        `json:"addr" koanf:"addr"`
	Domain            string        `json:"domain" koanf:"domain"`
	MaxMessageBytes   int64         `json:"max_message_bytes" koanf:"max_message_bytes"`
	MaxRecipients     int           `json:"max_recipients" koanf:"max_recipients"`
	ReadTimeout       time.Duration `json:"read_timeout" koanf:"read_timeout"`
	WriteTimeout      time.Duration `json:"write_timeout" koanf:"write_timeout"`
	AllowedRecipients []string      `json:"allowed_recipients,omitempty" koanf:"allowed_recipients"`
}

// AuthMode controls the behavior of a single auth check (SPF, DKIM, or DMARC).
//   - "off"     — skip the check entirely
//   - "log"     — run the check, log the result, but never reject
//   - "enforce" — run the check and reject the email on failure (SMTP 550),
//     except that SPF and DKIM failures are accepted when DMARC passes
type AuthMode string

const (
	AuthModeOff     AuthMode = "off"
	AuthModeLog     AuthMode = "log"
	AuthModeEnforce AuthMode = "enforce"
)

func (m AuthMode) Enabled() bool  { return m != AuthModeOff }
func (m AuthMode) Enforced() bool { return m == AuthModeEnforce }

// AuthConfig controls email authentication verification.
// ARC is always verified to handle forwarded emails (see RFC 8617).
type AuthConfig struct {
	SPF   AuthMode `json:"spf" koanf:"spf"`
	DKIM  AuthMode `json:"dkim" koanf:"dkim"`
	DMARC AuthMode `json:"dmarc" koanf:"dmarc"`
	// ARCTrustedSealers lists the forwarders' ARC signing domains (d= in
	// ARC-Seal). The SPF and DMARC results preserved in an ARC chain are used
	// only when the chain is valid and every sealer is listed here.
	ARCTrustedSealers []string `json:"arc_trusted_sealers,omitempty" koanf:"arc_trusted_sealers"`
}

// HTTPAuthProviderConfig represents a single OIDC/OAuth2 provider used to
// authenticate access to the HTTP server and web UI.
type HTTPAuthProviderConfig struct {
	// Name is a short identifier for the provider (eg. "google", "okta").
	Name string `json:"name" koanf:"name"`
	// IssuerURL is the OIDC issuer URL (eg. https://accounts.google.com),
	// used for discovery. It defaults to Google's when Name is "google".
	IssuerURL string `json:"issuer_url" koanf:"issuer_url"`
	// ClientID is the OAuth2 client ID registered with the provider.
	ClientID string `json:"client_id" koanf:"client_id"`
	// ClientSecret is the OAuth2 client secret registered with the provider.
	ClientSecret string `json:"client_secret" koanf:"client_secret"`
	// Scopes are additional scopes to request. "openid", "email", and "profile"
	// are always included by default.
	Scopes []string `json:"scopes,omitempty" koanf:"scopes"`
}

// HTTPAuthConfig controls OIDC-based authentication for the HTTP server.
type HTTPAuthConfig struct {
	// Enabled toggles HTTP authentication. When false, all HTTP endpoints
	// behave as they do today (no login required).
	Enabled bool `json:"enabled" koanf:"enabled"`
	// Providers is the list of configured OIDC/OAuth2 providers. The first
	// provider is used as the default when a specific provider is not
	// explicitly requested.
	Providers []HTTPAuthProviderConfig `json:"providers,omitempty" koanf:"providers"`
	// AllowedEmailDomains optionally restricts access to users whose primary
	// email domain matches one of the configured domains (case-insensitive).
	AllowedEmailDomains []string `json:"allowed_email_domains,omitempty" koanf:"allowed_email_domains"`
	// CookieName is the name of the session cookie that tracks logged-in users.
	CookieName string `json:"cookie_name" koanf:"cookie_name"`
	// CookieSecure controls the Secure flag on the session cookie. When empty,
	// a safe default is chosen based on the HTTP listen address.
	CookieSecure *bool `json:"cookie_secure,omitempty" koanf:"cookie_secure"`
	// CookieDomain optionally sets the cookie domain.
	CookieDomain string `json:"cookie_domain,omitempty" koanf:"cookie_domain"`
	// CookieSameSite controls SameSite behavior for the cookie. Supported
	// values are "lax", "strict", and "none" (case-insensitive).
	CookieSameSite string `json:"cookie_samesite,omitempty" koanf:"cookie_samesite"`
	// SessionTTL is the maximum lifetime of a session.
	SessionTTL time.Duration `json:"session_ttl" koanf:"session_ttl"`
	// SessionSecret optionally overrides the random per-process session key
	// with a stable secret, allowing multiple instances to share sessions.
	SessionSecret string `json:"session_secret,omitempty" koanf:"session_secret"`
	// RedirectURL optionally pins the OIDC callback URL (eg.
	// https://mail.example.com/auth/callback). When empty it is derived from
	// the request host, using http for localhost and https otherwise.
	RedirectURL string `json:"redirect_url,omitempty" koanf:"redirect_url"`
}

// HTTPConfig defines the HTTP server (serves health checks, metrics, and the web UI).
type HTTPConfig struct {
	Addr           string         `json:"addr" koanf:"addr"`
	Auth           HTTPAuthConfig `json:"auth" koanf:"auth"`
	ProtectMetrics bool           `json:"protect_metrics,omitempty" koanf:"protect_metrics"`
}

// MCPConfig controls the Model Context Protocol endpoint for AI agents. The
// tokens are left out of JSON so saved settings never store them.
type MCPConfig struct {
	Enabled bool `json:"enabled" koanf:"enabled"`
	// ReadToken allows looking at emails, deliveries and rules.
	ReadToken string `json:"-" koanf:"read_token"`
	// WriteToken additionally allows changing rules and replaying emails.
	WriteToken string `json:"-" koanf:"write_token"`
}

// UpdatesConfig controls the check for new releases.
type UpdatesConfig struct {
	Enabled bool `json:"enabled" koanf:"enabled"`
}

// AppConfig is the top-level configuration.
type AppConfig struct {
	LogLevel string        `json:"log_level" koanf:"log_level"`
	SMTP     SMTPConfig    `json:"smtp" koanf:"smtp"`
	Auth     AuthConfig    `json:"auth" koanf:"auth"`
	HTTP     HTTPConfig    `json:"http" koanf:"http"`
	Retry    RetryConfig   `json:"retry" koanf:"retry"`
	Webhook  WebhookPolicy `json:"webhook" koanf:"webhook"`
	WebUI    WebUIConfig   `json:"webui" koanf:"webui"`
	MCP      MCPConfig     `json:"mcp" koanf:"mcp"`
	Updates  UpdatesConfig `json:"updates" koanf:"updates"`
}
