package webui

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"math"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gowthamgts/mailrelay/internal/httpcsrf"
	"github.com/gowthamgts/mailrelay/internal/models"
	"github.com/gowthamgts/mailrelay/internal/rules"
	smtpserver "github.com/gowthamgts/mailrelay/internal/smtp"
	"github.com/gowthamgts/mailrelay/internal/storage"
	"github.com/gowthamgts/mailrelay/internal/updater"
	"github.com/gowthamgts/mailrelay/internal/webhook"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/*
var staticFS embed.FS

// EventBus broadcasts notifications to SSE clients when new emails arrive.
type EventBus struct {
	mu      sync.Mutex
	clients map[chan struct{}]struct{}

	closeOnce sync.Once
	closed    chan struct{}
}

func NewEventBus() *EventBus {
	return &EventBus{clients: make(map[chan struct{}]struct{}), closed: make(chan struct{})}
}

// Close ends all event streams. http.Server.Shutdown waits for open requests,
// so without this every open dashboard would hold up a shutdown or restart.
func (b *EventBus) Close() {
	b.closeOnce.Do(func() { close(b.closed) })
}

func (b *EventBus) Subscribe() chan struct{} {
	ch := make(chan struct{}, 1)
	b.mu.Lock()
	b.clients[ch] = struct{}{}
	b.mu.Unlock()
	return ch
}

func (b *EventBus) Unsubscribe(ch chan struct{}) {
	b.mu.Lock()
	delete(b.clients, ch)
	close(ch)
	b.mu.Unlock()
}

func (b *EventBus) Notify() {
	b.mu.Lock()
	for ch := range b.clients {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	b.mu.Unlock()
}

type Handler struct {
	store       *storage.Store
	engine      *rules.Engine
	dispatcher  *webhook.Dispatcher
	Events      *EventBus
	templates   *template.Template
	rawEmailDir string
	updater     *updater.Updater
	version     string

	// rulesMu is held while changing rules, from reading them until the engine has
	// loaded the result, so edits here and over MCP don't overwrite each other.
	rulesMu sync.Mutex

	cfgMu         sync.RWMutex
	config        *models.AppConfig
	smtpServer    *smtpserver.Server
	logLevel      *slog.LevelVar
	retentionDays *atomic.Int32
}

func NewHandler(store *storage.Store, engine *rules.Engine, dispatcher *webhook.Dispatcher, rawEmailDir string, config *models.AppConfig) (*Handler, error) {
	var h *Handler
	funcMap := template.FuncMap{
		"sub": func(a, b int) int { return a - b },
		"add": func(a, b int) int { return a + b },
		// authEnabled shows the logout link; HTTP auth can't change at runtime.
		"authEnabled": func() bool { return config.HTTP.Auth.Enabled },
		// updateStatus feeds the update banner that the nav shows on every page.
		"updateStatus": func() updater.Status {
			if h.updater == nil {
				return updater.Status{}
			}
			return h.updater.Status()
		},
		"appVersion": func() string {
			return formatVersion(h.version)
		},
		"timeAgo": func(t time.Time) string {
			d := time.Since(t)
			switch {
			case d < time.Minute:
				return "just now"
			case d < time.Hour:
				m := int(d.Minutes())
				if m == 1 {
					return "1 minute ago"
				}
				return strconv.Itoa(m) + " minutes ago"
			case d < 24*time.Hour:
				h := int(d.Hours())
				if h == 1 {
					return "1 hour ago"
				}
				return strconv.Itoa(h) + " hours ago"
			default:
				days := int(d.Hours() / 24)
				if days == 1 {
					return "1 day ago"
				}
				return strconv.Itoa(days) + " days ago"
			}
		},
		"timeAgoShort": func(t time.Time) string {
			d := time.Since(t)
			switch {
			case d < time.Minute:
				return "now"
			case d < time.Hour:
				return strconv.Itoa(int(d.Minutes())) + "m"
			case d < 24*time.Hour:
				return strconv.Itoa(int(d.Hours())) + "h"
			default:
				return strconv.Itoa(int(d.Hours()/24)) + "d"
			}
		},
		"formatTime": func(t time.Time) string {
			return t.Format("Jan 02, 2006 15:04:05 UTC")
		},
		"statusColor": func(s models.EmailStatus) string {
			switch s {
			case models.EmailStatusDelivered:
				return "green"
			case models.EmailStatusDropped:
				return "amber"
			case models.EmailStatusFailed:
				return "red"
			case models.EmailStatusPartialFailure:
				return "orange"
			case models.EmailStatusRejected:
				return "red"
			case models.EmailStatusReceived:
				return "blue"
			default:
				return "gray"
			}
		},
		"deliveryStatusColor": func(s string) string {
			switch s {
			case "success":
				return "green"
			case "failed":
				return "red"
			case "rejected":
				return "orange"
			case "error":
				return "red"
			case "cancelled":
				return "gray"
			default:
				return "gray"
			}
		},
		"joinStrings": func(s []string) string {
			return strings.Join(s, ", ")
		},
		"pageNumbers": func(current, total int) []int {
			var pages []int
			for i := max(1, current-2); i <= min(total, current+2); i++ {
				pages = append(pages, i)
			}
			return pages
		},
		"statusLabel": func(s models.EmailStatus) string {
			switch s {
			case models.EmailStatusPartialFailure:
				return "Partial"
			default:
				str := string(s)
				if len(str) > 0 {
					return strings.ToUpper(str[:1]) + str[1:]
				}
				return str
			}
		},
		"statusFilters": func(st *storage.Stats) []statusFilter {
			return []statusFilter{
				{"", "All", "", st.Total},
				{"delivered", "Delivered", "bg-emerald-500", st.Delivered},
				{"failed", "Failed", "bg-red-500", st.Failed},
				{"partial_failure", "Partial", "bg-amber-500", st.PartialFailure},
				{"dropped", "Dropped", "bg-zinc-400", st.Dropped},
				{"rejected", "Rejected", "bg-red-500", st.Rejected},
			}
		},
		"deliveryStatusLabel": func(s string) string {
			if len(s) > 0 {
				return strings.ToUpper(s[:1]) + s[1:]
			}
			return s
		},
		"attachmentIndex": func(i int) string {
			return strconv.Itoa(i)
		},
		"headersToText": func(h map[string]string) string {
			if len(h) == 0 {
				return ""
			}
			var lines []string
			for k, v := range h {
				lines = append(lines, k+": "+v)
			}
			slices.Sort(lines)
			return strings.Join(lines, "\n")
		},
		"formatBytes": func(b int64) string {
			const (
				kb = 1024
				mb = 1024 * kb
				gb = 1024 * mb
			)
			switch {
			case b >= gb:
				return fmt.Sprintf("%.1f GB", float64(b)/float64(gb))
			case b >= mb:
				return fmt.Sprintf("%.1f MB", float64(b)/float64(mb))
			case b >= kb:
				return fmt.Sprintf("%.1f KB", float64(b)/float64(kb))
			default:
				return fmt.Sprintf("%d B", b)
			}
		},
		"formatDuration": func(d time.Duration) string {
			if d >= time.Minute {
				return fmt.Sprintf("%.0fm", d.Minutes())
			}
			return fmt.Sprintf("%.0fs", d.Seconds())
		},
		"durationSeconds": func(d time.Duration) int {
			return int(d.Seconds())
		},
		"icon":        icon,
		"ruleVersion": ruleVersion,
		"urlHost":     urlHost,
		"derefBool": func(b *bool) bool {
			if b == nil {
				return false
			}
			return *b
		},
		"derefInt": func(p *int) int {
			if p == nil {
				return 0
			}
			return *p
		},
		"dict": func(pairs ...any) map[string]any {
			m := make(map[string]any, len(pairs)/2)
			for i := 0; i+1 < len(pairs); i += 2 {
				key, _ := pairs[i].(string)
				m[key] = pairs[i+1]
			}
			return m
		},
		"matchConfigJSON": func(m models.MatcherConfig) template.JS {
			b, _ := json.Marshal(m)
			return template.JS(b)
		},
		"conditionOperator": func(c models.MatchCondition) string {
			if label, ok := conditionOperatorLabels[c.EffectiveOperator()]; ok {
				return label
			}
			return c.Operator
		},
		"conditionField": func(c models.MatchCondition) string {
			if c.Field == "header" && c.Header != "" {
				return c.Header
			}
			if label, ok := conditionFieldLabels[c.Field]; ok {
				return label
			}
			return c.Field
		},
	}

	tmpl, err := template.New("").Funcs(funcMap).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}

	h = &Handler{
		store:       store,
		engine:      engine,
		dispatcher:  dispatcher,
		Events:      NewEventBus(),
		templates:   tmpl,
		rawEmailDir: rawEmailDir,
		config:      config,
	}
	return h, nil
}

// LoadRules loads enabled rules from the database into the engine. Call this at
// startup after the handler is created, and after changing rules, with RulesLock
// held.
func (h *Handler) LoadRules(ctx context.Context) error {
	return h.reloadRules(ctx)
}

// RulesLock returns the lock to hold while changing rules, until LoadRules has
// returned.
func (h *Handler) RulesLock() sync.Locker { return &h.rulesMu }

// lockRules locks the rules and returns the unlock function, which is safe to
// call more than once. Handlers release the lock before writing a response, so a
// slow client can't hold up other changes.
func (h *Handler) lockRules() (unlock func()) {
	h.rulesMu.Lock()
	return sync.OnceFunc(h.rulesMu.Unlock)
}

// Config returns a copy of the current configuration, including changes made on
// the Settings page.
func (h *Handler) Config() models.AppConfig {
	h.cfgMu.RLock()
	defer h.cfgMu.RUnlock()
	return *h.config
}

// SetSMTPServer sets the SMTP server reference for hot-reloading auth config.
func (h *Handler) SetSMTPServer(srv *smtpserver.Server) {
	h.smtpServer = srv
}

// SetLogLevel sets the log level variable for runtime changes.
func (h *Handler) SetLogLevel(lv *slog.LevelVar) {
	h.logLevel = lv
}

// SetRetentionDays sets the shared retention days atomic for the cleanup goroutine.
func (h *Handler) SetRetentionDays(days *atomic.Int32) {
	h.retentionDays = days
}

// SetUpdater enables the update banner and API. Without it neither is active.
func (h *Handler) SetUpdater(u *updater.Updater) {
	h.updater = u
}

// SetVersion sets the running mailrelay version shown in the footer.
func (h *Handler) SetVersion(version string) {
	h.version = version
}

func formatVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if v[0] >= '0' && v[0] <= '9' {
		return "v" + v
	}
	return v
}

// cacheControl wraps an http.Handler and sets Cache-Control headers for static assets.
func cacheControl(h http.Handler, maxAge int) http.Handler {
	val := fmt.Sprintf("public, max-age=%d", maxAge)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", val)
		h.ServeHTTP(w, r)
	})
}

func (h *Handler) Register(mux *http.ServeMux) {
	// Cache static assets for 7 days — they're embedded at build time and only change on redeploy.
	mux.Handle("GET /static/", cacheControl(http.StripPrefix("/", http.FileServerFS(staticFS)), 604800))
	mux.HandleFunc("GET /{$}", h.handleList)
	mux.HandleFunc("GET /emails/{id}", h.handleDetail)
	mux.HandleFunc("POST /emails/{id}/replay", h.handleReplay)
	mux.HandleFunc("DELETE /emails/{id}", h.handleDelete)
	mux.HandleFunc("GET /emails/{id}/raw", h.handleRaw)
	mux.HandleFunc("GET /emails/{id}/attachments/{index}", h.handleAttachment)
	mux.HandleFunc("POST /emails/delete-all", h.handleDeleteAll)
	mux.HandleFunc("GET /api/stats", h.handleStats)
	mux.HandleFunc("GET /api/stats-html", h.handleStatsHTML)
	mux.HandleFunc("GET /api/events", h.handleSSE)
	mux.HandleFunc("GET /api/update", h.handleUpdateStatus)
	mux.HandleFunc("POST /api/update", h.handleUpdateStart)
	mux.HandleFunc("GET /settings", h.handleSettings)
	mux.HandleFunc("POST /settings", h.handleSettingsSave)
	mux.HandleFunc("GET /rules", h.handleRulesList)
	mux.HandleFunc("GET /rules/export", h.handleRulesExport)
	mux.HandleFunc("POST /rules/import", h.handleRulesImport)
	mux.HandleFunc("POST /rules", h.handleRuleCreate)
	mux.HandleFunc("GET /rules/{id}/edit", h.handleRuleEditForm)
	mux.HandleFunc("POST /rules/{id}", h.handleRuleUpdate)
	mux.HandleFunc("DELETE /rules/{id}", h.handleRuleDelete)
	mux.HandleFunc("POST /rules/{id}/toggle", h.handleRuleToggle)
	mux.HandleFunc("POST /rules/{id}/duplicate", h.handleRuleDuplicate)
	mux.HandleFunc("POST /rules/{id}/approve", h.handleRuleApprove)
	mux.HandleFunc("POST /rules/test-webhook", h.handleTestWebhook)
	mux.HandleFunc("POST /rules/preview-payload", h.handlePreviewPayload)
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	perPage := 20

	filter := storage.EmailFilter{
		Status: r.URL.Query().Get("status"),
		Search: r.URL.Query().Get("q"),
		Limit:  perPage,
		Offset: (page - 1) * perPage,
	}

	result, err := h.store.ListEmails(r.Context(), filter)
	if err != nil {
		slog.Error("failed to list emails", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	stats, err := h.store.Stats(r.Context())
	if err != nil {
		slog.Error("failed to get stats", "error", err)
		stats = &storage.Stats{}
	}

	totalPages := int(math.Ceil(float64(result.Total) / float64(perPage)))
	if totalPages < 1 {
		totalPages = 1
	}

	data := map[string]any{
		"Emails":     result.Emails,
		"Total":      result.Total,
		"Page":       page,
		"TotalPages": totalPages,
		"PerPage":    perPage,
		"Filter":     filter,
		"Stats":      stats,
		"CSRFToken":  h.csrfToken(w, r),
	}

	isHTMX := r.Header.Get("HX-Request") == "true"
	if isHTMX {
		h.render(w, "list_partial", data)
	} else {
		h.render(w, "list", data)
	}
}

func (h *Handler) handleDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	email, err := h.store.GetEmail(r.Context(), id)
	if err != nil {
		slog.Error("failed to get email", "id", id, "error", err)
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	deliveries, err := h.store.GetDeliveriesForEmail(r.Context(), id)
	if err != nil {
		slog.Error("failed to get deliveries", "id", id, "error", err)
		deliveries = nil
	}

	data := map[string]any{
		"Email":       email,
		"Deliveries":  deliveries,
		"HasRawEmail": h.hasRawEmail(id),
		"CSRFToken":   h.csrfToken(w, r),
	}

	if r.Header.Get("HX-Request") == "true" {
		h.render(w, "detail_modal", data)
	} else {
		http.Redirect(w, r, "/", http.StatusFound)
	}
}

func (h *Handler) handleReplay(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	if _, err := h.Replay(r.Context(), id); err != nil {
		slog.Error("failed to replay email", "id", id, "error", err)
		if errors.Is(err, ErrEmailNotFound) {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		http.Error(w, "Failed to enqueue replay", http.StatusInternalServerError)
		return
	}

	w.Header().Set("HX-Trigger", "refreshList")
	h.handleDetail(w, r)
}

// ErrEmailNotFound is returned by Replay when the email doesn't exist or has
// no stored content to replay.
var ErrEmailNotFound = errors.New("email not found")

// Replay runs a stored email through the current rules again, queueing a
// delivery for each match, and returns the names of the matching rules.
func (h *Handler) Replay(ctx context.Context, id string) ([]string, error) {
	email, err := h.store.GetEmail(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEmailNotFound
	}
	if err != nil {
		return nil, err
	}
	if email.ParsedEmail == nil {
		return nil, ErrEmailNotFound
	}

	h.reparseRawEmail(ctx, id, email)

	matched := h.engine.Match(email.ParsedEmail)
	if len(matched) == 0 {
		if err := h.store.UpdateEmailStatus(ctx, id, models.EmailStatusDropped); err != nil {
			slog.Error("failed to update email status", "id", id, "error", err)
		}
	} else if err := h.dispatcher.Enqueue(ctx, h.store, id, email.ParsedEmail, matched); err != nil {
		return nil, fmt.Errorf("enqueueing replay: %w", err)
	}

	h.Events.Notify()
	names := make([]string, len(matched))
	for i, rule := range matched {
		names[i] = rule.Name
	}
	return names, nil
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	if err := h.store.DeleteEmail(r.Context(), id); err != nil {
		slog.Error("failed to delete email", "id", id, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	h.removeRawEmail(id)

	h.Events.Notify()
	w.Header().Set("HX-Trigger", "emailDeleted")
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handleDeleteAll(w http.ResponseWriter, r *http.Request) {
	if h.rawEmailDir != "" {
		ids, err := h.store.AllEmailIDs(r.Context())
		if err != nil {
			slog.Error("failed to list email IDs for delete-all", "error", err)
		} else {
			for _, id := range ids {
				h.removeRawEmail(id)
			}
		}
	}

	deleted, err := h.store.DeleteAllEmails(r.Context())
	if err != nil {
		slog.Error("failed to delete all emails", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	slog.Info("deleted all emails", "count", deleted)
	h.Events.Notify()
	w.Header().Set("HX-Trigger", "emailDeleted")
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handleRaw(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" || h.rawEmailDir == "" {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	emlPath, ok := h.rawEmailPath(id)
	if !ok {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	data, err := os.ReadFile(emlPath)
	if err != nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Type", "message/rfc822")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": id + ".eml"}))
	} else {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	w.Write(data)
}

func (h *Handler) handleAttachment(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	indexStr := r.PathValue("index")
	if id == "" || indexStr == "" {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	idx, err := strconv.Atoi(indexStr)
	if err != nil || idx < 0 {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	email, err := h.store.GetEmail(r.Context(), id)
	if err != nil || email.ParsedEmail == nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	if idx >= len(email.ParsedEmail.Attachments) {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	att := email.ParsedEmail.Attachments[idx]
	decoded, err := base64.StdEncoding.DecodeString(att.Content)
	if err != nil {
		slog.Error("failed to decode attachment", "id", id, "index", idx, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	filename := att.Filename
	if filename == "" {
		filename = fmt.Sprintf("attachment-%d", idx)
	}

	w.Header().Set("Content-Type", att.ContentType)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	w.Write(decoded)
}

// reparseRawEmail re-parses the stored raw message, if any, so replays pick up
// parser fixes made since the email was received. Envelope and auth data come
// from the SMTP transaction and are carried over unchanged.
func (h *Handler) reparseRawEmail(ctx context.Context, id string, email *models.EmailRecord) {
	if h.rawEmailDir == "" {
		return
	}
	emlPath, ok := h.rawEmailPath(id)
	if !ok {
		return
	}
	raw, err := os.ReadFile(emlPath)
	if err != nil {
		return
	}
	parsed, err := smtpserver.ParseEmail(bytes.NewReader(raw))
	if err != nil {
		slog.Warn("failed to re-parse raw email for replay", "id", id, "error", err)
		return
	}
	parsed.EnvelopeFrom = email.ParsedEmail.EnvelopeFrom
	parsed.EnvelopeTo = email.ParsedEmail.EnvelopeTo
	parsed.AuthResult = email.ParsedEmail.AuthResult
	if err := h.store.UpdateParsedEmail(ctx, id, parsed); err != nil {
		slog.Error("failed to save re-parsed email", "id", id, "error", err)
	}
	email.ParsedEmail = parsed
}

// rawEmailPath returns the .eml path for an email ID. IDs come from the URL,
// so anything that could escape rawEmailDir is rejected.
func (h *Handler) rawEmailPath(id string) (string, bool) {
	if h.rawEmailDir == "" || id == "" || id == "." || id == ".." || strings.ContainsAny(id, `/\`) {
		return "", false
	}
	return filepath.Join(h.rawEmailDir, id+".eml"), true
}

func (h *Handler) hasRawEmail(id string) bool {
	emlPath, ok := h.rawEmailPath(id)
	if !ok {
		return false
	}
	_, err := os.Stat(emlPath)
	return err == nil
}

func (h *Handler) removeRawEmail(id string) {
	emlPath, ok := h.rawEmailPath(id)
	if !ok {
		return
	}
	if err := os.Remove(emlPath); err != nil && !os.IsNotExist(err) {
		slog.Error("failed to remove raw email file", "path", emlPath, "error", err)
	}
}

func (h *Handler) handleStats(w http.ResponseWriter, r *http.Request) {
	stats, err := h.store.Stats(r.Context())
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(stats)
}

func (h *Handler) handleStatsHTML(w http.ResponseWriter, r *http.Request) {
	stats, err := h.store.Stats(r.Context())
	if err != nil {
		slog.Error("failed to get stats", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	h.render(w, "stats_cards", map[string]any{
		"Stats":  stats,
		"Status": r.URL.Query().Get("status"),
	})
}

// conditionFieldLabels are the display names for rule condition fields.
var conditionFieldLabels = map[string]string{
	"from":             "From",
	"to":               "To",
	"cc":               "CC",
	"mail_from":        "Mail From",
	"rcpt_to":          "Rcpt To",
	"subject":          "Subject",
	"from_domain":      "From domain",
	"to_domain":        "To domain",
	"mail_from_domain": "Mail From domain",
	"rcpt_to_domain":   "Rcpt To domain",
	"body":             "Body",
}

// conditionOperatorLabels are the display names for rule condition operators.
var conditionOperatorLabels = map[string]string{
	models.OperatorMatches:     "matches",
	models.OperatorNotMatches:  "not matches",
	models.OperatorEquals:      "equals",
	models.OperatorNotEquals:   "not equals",
	models.OperatorContains:    "contains",
	models.OperatorNotContains: "not contains",
	models.OperatorPresent:     "is present",
	models.OperatorNotPresent:  "is not present",
}

// statusFilter is one segment of the status filter bar on the emails page.
type statusFilter struct {
	Key   string
	Label string
	Dot   string
	Count int
}

func (h *Handler) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := h.Events.Subscribe()
	defer h.Events.Unsubscribe(ch)

	fmt.Fprintf(w, ": connected\n\n")
	flusher.Flush()

	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()

	for {
		select {
		case <-ch:
			fmt.Fprintf(w, "event: refresh\ndata: {}\n\n")
			flusher.Flush()
		case <-ping.C:
			fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		case <-h.Events.closed:
			return
		case <-r.Context().Done():
			return
		}
	}
}

// reloadRules fetches enabled rules from the DB and updates the engine. The
// caller holds rulesMu; otherwise an older list could be loaded last.
func (h *Handler) reloadRules(ctx context.Context) error {
	records, err := h.store.ListEnabledRules(ctx)
	if err != nil {
		return err
	}
	rules := make([]models.Rule, len(records))
	for i, r := range records {
		rules[i] = r.ToRule()
	}
	h.engine.SetRules(rules)
	return nil
}

func (h *Handler) handleSettings(w http.ResponseWriter, r *http.Request) {
	h.cfgMu.RLock()
	cfg := *h.config
	h.cfgMu.RUnlock()

	data := map[string]any{
		"Config":    &cfg,
		"Saved":     r.URL.Query().Get("saved") == "1",
		"CSRFToken": h.csrfToken(w, r),
	}
	h.render(w, "settings", data)
}

func (h *Handler) handleSettingsSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	// Validate log level
	logLevel := r.FormValue("log_level")
	switch logLevel {
	case "debug", "info", "warn", "error":
	default:
		h.renderSettingsWithError(w, r, "Invalid log level.")
		return
	}

	// Validate auth modes
	authFields := map[string]*models.AuthMode{
		"auth_spf":   new(models.AuthMode),
		"auth_dkim":  new(models.AuthMode),
		"auth_dmarc": new(models.AuthMode),
	}
	for field, mode := range authFields {
		val := models.AuthMode(r.FormValue(field))
		switch val {
		case models.AuthModeOff, models.AuthModeLog, models.AuthModeEnforce:
			*mode = val
		default:
			h.renderSettingsWithError(w, r, fmt.Sprintf("Invalid auth mode for %s.", field))
			return
		}
	}

	// Validate retry config
	maxRetries, err := strconv.Atoi(r.FormValue("retry_max_retries"))
	if err != nil || maxRetries < 0 {
		h.renderSettingsWithError(w, r, "Max retries must be a non-negative number.")
		return
	}
	initialWaitSec, err := strconv.Atoi(r.FormValue("retry_initial_wait_seconds"))
	if err != nil || initialWaitSec < 1 {
		h.renderSettingsWithError(w, r, "Initial wait must be at least 1 second.")
		return
	}
	maxWaitSec, err := strconv.Atoi(r.FormValue("retry_max_wait_seconds"))
	if err != nil || maxWaitSec < 1 {
		h.renderSettingsWithError(w, r, "Max wait must be at least 1 second.")
		return
	}
	if initialWaitSec > maxWaitSec {
		h.renderSettingsWithError(w, r, "Initial wait cannot exceed max wait.")
		return
	}
	timeoutSec, err := strconv.Atoi(r.FormValue("retry_timeout_seconds"))
	if err != nil || timeoutSec < 0 {
		h.renderSettingsWithError(w, r, "Request timeout must be 0 (no timeout) or a positive number of seconds.")
		return
	}
	retryOnTimeout := r.FormValue("retry_on_timeout") == "1"

	// Validate retention days
	retentionDays, err := strconv.Atoi(r.FormValue("retention_days"))
	if err != nil || retentionDays < 0 {
		h.renderSettingsWithError(w, r, "Retention days must be a non-negative number.")
		return
	}

	// Build updated config (only hot-reloadable fields)
	h.cfgMu.Lock()
	h.config.LogLevel = logLevel
	h.config.Auth.SPF = *authFields["auth_spf"]
	h.config.Auth.DKIM = *authFields["auth_dkim"]
	h.config.Auth.DMARC = *authFields["auth_dmarc"]
	h.config.Retry.MaxRetries = maxRetries
	h.config.Retry.InitialWait = time.Duration(initialWaitSec) * time.Second
	h.config.Retry.MaxWait = time.Duration(maxWaitSec) * time.Second
	h.config.Retry.Timeout = time.Duration(timeoutSec) * time.Second
	h.config.Retry.RetryOnTimeout = retryOnTimeout
	h.config.WebUI.RetentionDays = retentionDays

	// Snapshot for persistence
	cfgCopy := *h.config
	h.cfgMu.Unlock()

	// Persist to database
	if err := h.store.SaveSettings(r.Context(), &cfgCopy); err != nil {
		slog.Error("failed to save settings", "error", err)
		h.renderSettingsWithError(w, r, "Failed to save settings.")
		return
	}

	// Apply runtime changes
	if h.logLevel != nil {
		switch logLevel {
		case "debug":
			h.logLevel.Set(slog.LevelDebug)
		case "warn":
			h.logLevel.Set(slog.LevelWarn)
		case "error":
			h.logLevel.Set(slog.LevelError)
		default:
			h.logLevel.Set(slog.LevelInfo)
		}
	}

	if h.smtpServer != nil {
		h.smtpServer.SetAuthConfig(cfgCopy.Auth)
	}

	h.dispatcher.SetRetryConfig(cfgCopy.Retry)

	if h.retentionDays != nil {
		h.retentionDays.Store(int32(retentionDays))
	}

	slog.Info("settings updated via web UI")
	http.Redirect(w, r, "/settings?saved=1", http.StatusSeeOther)
}

func (h *Handler) renderSettingsWithError(w http.ResponseWriter, r *http.Request, errMsg string) {
	h.cfgMu.RLock()
	cfg := *h.config
	h.cfgMu.RUnlock()

	data := map[string]any{
		"Config":    &cfg,
		"Error":     errMsg,
		"CSRFToken": h.csrfToken(w, r),
	}
	w.WriteHeader(http.StatusUnprocessableEntity)
	h.render(w, "settings", data)
}

func (h *Handler) handleRulesList(w http.ResponseWriter, r *http.Request) {
	dbRules, err := h.store.ListRules(r.Context())
	if err != nil {
		slog.Error("failed to list rules", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	h.cfgMu.RLock()
	retry := h.config.Retry
	h.cfgMu.RUnlock()

	data := map[string]any{
		"Rules":       dbRules,
		"CSRFToken":   h.csrfToken(w, r),
		"GlobalRetry": retry,
	}
	h.render(w, "rules", data)
}

func (h *Handler) handleRuleCreate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	rule, errMsg := parseRuleForm(r)
	if errMsg != "" {
		h.renderRulesWithError(w, r, errMsg, rule, false)
		return
	}

	unlock := h.lockRules()
	defer unlock()
	pos, _ := h.store.NextRulePosition(r.Context())
	rule.Position = pos
	rule.Enabled = true

	if err := h.store.SaveRule(r.Context(), rule); err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			unlock()
			h.renderRulesWithError(w, r, "A rule with this name already exists.", rule, false)
			return
		}
		slog.Error("failed to save rule", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if err := h.reloadRules(r.Context()); err != nil {
		slog.Error("failed to reload rules", "error", err)
	}

	http.Redirect(w, r, "/rules", http.StatusSeeOther)
}

func (h *Handler) handleRuleEditForm(w http.ResponseWriter, r *http.Request) {
	// Edit is now handled client-side via modals; redirect to the rules list.
	http.Redirect(w, r, "/rules", http.StatusSeeOther)
}

func (h *Handler) handleRuleUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	unlock := h.lockRules()
	defer unlock()
	existing, err := h.store.GetRule(r.Context(), id)
	if err != nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	// Saving a form that was opened before someone else's change would undo that
	// change, and could bring back a URL that an agent set and nobody approved.
	if !sameRuleVersion(r, existing) {
		unlock()
		h.renderRulesWithError(w, r, "This rule changed since you opened it, so your edits weren't saved. Check its current settings and make them again.", existing, true)
		return
	}

	rule, errMsg := parseRuleForm(r)
	if errMsg != "" {
		// parseRuleForm returns no rule on error; reopen the edit modal with the stored one.
		unlock()
		h.renderRulesWithError(w, r, errMsg, existing, true)
		return
	}

	opened := existing.UpdatedAt // UpdateRule changes it, even when it fails
	existing.Name = rule.Name
	existing.Match = rule.Match
	rule.Webhook.SigningSecret = ruleSigningSecret(r, existing.Webhook.SigningSecret)
	// Someone who replaces the agent's URL, headers and payload template has
	// chosen the destination, so there is nothing left to approve; the rule
	// stays paused. Keeping any of them leaves the approval pending.
	if existing.PendingApproval && !keepsAgentDestination(existing.Webhook, rule.Webhook) {
		existing.PendingApproval = false
	}
	existing.Webhook = rule.Webhook

	if err := h.store.UpdateRule(r.Context(), existing); err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			unlock()
			rule.ID = id
			// Keep the version the form was opened with; see sameRuleVersion.
			rule.UpdatedAt = opened
			h.renderRulesWithError(w, r, "A rule with this name already exists.", rule, true)
			return
		}
		slog.Error("failed to update rule", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if err := h.reloadRules(r.Context()); err != nil {
		slog.Error("failed to reload rules", "error", err)
	}

	http.Redirect(w, r, "/rules", http.StatusSeeOther)
}

func (h *Handler) handleRuleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	unlock := h.lockRules()
	defer unlock()
	if err := h.store.DeleteRule(r.Context(), id); err != nil {
		slog.Error("failed to delete rule", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if err := h.reloadRules(r.Context()); err != nil {
		slog.Error("failed to reload rules", "error", err)
	}

	w.Header().Set("HX-Redirect", "/rules")
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handleRuleToggle(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	unlock := h.lockRules()
	defer unlock()
	rule, err := h.store.GetRule(r.Context(), id)
	if err != nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	if rule.PendingApproval {
		unlock()
		h.renderRulesWithError(w, r, "Approve this rule's webhook before turning it on.", nil, false)
		return
	}

	rule.Enabled = !rule.Enabled
	if err := h.store.UpdateRule(r.Context(), rule); err != nil {
		slog.Error("failed to toggle rule", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if err := h.reloadRules(r.Context()); err != nil {
		slog.Error("failed to reload rules", "error", err)
	}

	http.Redirect(w, r, "/rules", http.StatusSeeOther)
}

// handleRuleDuplicate saves a copy of a rule under a new name. The copy is paused,
// so that emails aren't sent twice before it's edited, and one of a rule waiting
// for approval waits too.
func (h *Handler) handleRuleDuplicate(w http.ResponseWriter, r *http.Request) {
	unlock := h.lockRules()
	defer unlock()
	records, err := h.store.ListRules(r.Context())
	if err != nil {
		slog.Error("failed to list rules", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	i := slices.IndexFunc(records, func(rule models.RuleRecord) bool { return rule.ID == r.PathValue("id") })
	if i < 0 {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	rule := records[i]

	// The engine only holds enabled rules, so it doesn't need reloading.
	if err := h.store.SaveRule(r.Context(), &models.RuleRecord{
		Name:            copyName(rule.Name, records),
		Match:           rule.Match,
		Webhook:         rule.Webhook,
		Position:        records[0].Position + 1, // the highest is listed first
		PendingApproval: rule.PendingApproval,
	}); err != nil {
		slog.Error("failed to duplicate rule", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, "/rules", http.StatusSeeOther)
}

var copySuffix = regexp.MustCompile(` \(copy(?: \d+)?\)$`)

// copyName returns the first of "name (copy)", "name (copy 2)" and so on that no
// rule has. Copies of a copy continue its numbering.
func copyName(name string, existing []models.RuleRecord) string {
	base := copySuffix.ReplaceAllString(name, "")
	candidate := base + " (copy)"
	for n := 2; slices.ContainsFunc(existing, func(r models.RuleRecord) bool { return r.Name == candidate }); n++ {
		candidate = fmt.Sprintf("%s (copy %d)", base, n)
	}
	return candidate
}

// handleRuleApprove accepts the webhook an agent gave a rule and turns the rule
// on.
func (h *Handler) handleRuleApprove(w http.ResponseWriter, r *http.Request) {
	version := r.FormValue("updated_at") // reads the body before taking the lock
	unlock := h.lockRules()
	defer unlock()
	rule, err := h.store.GetRule(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	if !rule.PendingApproval {
		http.Redirect(w, r, "/rules", http.StatusSeeOther)
		return
	}
	// The agent may have changed the rule since the page was loaded.
	approved := false
	if version == ruleVersion(rule.UpdatedAt) {
		approved, err = h.store.ApproveRule(r.Context(), rule.ID, rule.UpdatedAt)
		if err != nil {
			slog.Error("failed to approve rule", "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
	}
	if !approved {
		unlock()
		h.renderRulesWithError(w, r, "This rule changed since you opened the page. Check it again before approving.", nil, false)
		return
	}
	slog.Info("rule approved in the web UI", "rule", rule.Name, "id", rule.ID)

	if err := h.reloadRules(r.Context()); err != nil {
		slog.Error("failed to reload rules", "error", err)
	}

	http.Redirect(w, r, "/rules", http.StatusSeeOther)
}

// keepsAgentDestination reports whether updated still carries the URL, payload
// template or any header value from an unapproved webhook set by an agent.
func keepsAgentDestination(existing, updated models.WebhookConfig) bool {
	if updated.URL == existing.URL {
		return true
	}
	if tmpl := formText(existing.PayloadTemplate); tmpl != "" && formText(updated.PayloadTemplate) == tmpl {
		return true
	}
	for k, v := range existing.Headers {
		for uk, uv := range updated.Headers {
			if strings.EqualFold(uk, k) && formText(uv) == formText(v) {
				return true
			}
		}
	}
	return false
}

// formText removes the differences that submitting a form makes to unchanged
// text: browsers send line breaks as CRLF, and parseRuleForm trims header values.
func formText(s string) string {
	return strings.TrimSpace(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(s))
}

// sameRuleVersion reports whether a form was rendered from the rule as it is now.
func sameRuleVersion(r *http.Request, rule *models.RuleRecord) bool {
	return r.FormValue("updated_at") == ruleVersion(rule.UpdatedAt)
}

// ruleVersion identifies a saved state of a rule in forms.
func ruleVersion(updatedAt time.Time) string {
	return updatedAt.UTC().Format(time.RFC3339Nano)
}

// urlHost returns the host a webhook URL points at, for people to check. It
// leaves out any user info, which can pose as the host, and spells out
// characters that can pass for others.
func urlHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "unknown"
	}
	return strings.Trim(strconv.QuoteToASCII(u.Host), `"`)
}

func (h *Handler) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	webhookURL := strings.TrimSpace(r.FormValue("webhook_url"))
	method := strings.TrimSpace(r.FormValue("webhook_method"))
	if webhookURL == "" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "URL is required"})
		return
	}

	secret := ruleSigningSecret(r, "")
	if id := r.FormValue("rule_id"); id != "" {
		existing, err := h.store.GetRule(r.Context(), id)
		if err != nil {
			http.Error(w, "Rule not found", http.StatusNotFound)
			return
		}
		secret = ruleSigningSecret(r, existing.Webhook.SigningSecret)
	}
	res, err := h.dispatcher.TestConnectivity(r.Context(), webhookURL, method, secret)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error(), "status_code": 0})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"success":      true,
		"status_code":  res.StatusCode,
		"content_type": res.ContentType,
		"body":         res.Body,
		"truncated":    res.Truncated,
		"error":        "",
	})
}

// maxPayloadPreview caps how much of a previewed payload is returned.
const maxPayloadPreview = 64 << 10

// handlePreviewPayload renders the template in the rule form with a sample
// email. Nothing is sent to the webhook. The form may hold a template written by
// an agent that nobody has approved yet, so it only gets the restricted renderer.
func (h *Handler) handlePreviewPayload(w http.ResponseWriter, r *http.Request) {
	var (
		payload   []byte
		truncated bool
		err       error
	)
	// Only an empty template means the default payload, as in deliveries.
	if text := r.FormValue("payload_template"); text == "" {
		payload, err = webhook.RenderPayload(webhook.SampleEmail(), models.WebhookConfig{})
	} else {
		payload, truncated, err = webhook.RenderPreview(r.Context(), webhook.SampleEmail(), text, maxPayloadPreview)
	}
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"success":   true,
		"payload":   string(payload),
		"truncated": truncated,
	})
}

func parseRuleForm(r *http.Request) (*models.RuleRecord, string) {
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		return nil, "Rule name is required."
	}

	webhookURL := strings.TrimSpace(r.FormValue("webhook_url"))
	if webhookURL == "" {
		return nil, "Webhook URL is required."
	}

	method := strings.TrimSpace(r.FormValue("webhook_method"))
	if method == "" {
		method = "POST"
	}

	payloadTemplate := r.FormValue("payload_template")
	if strings.TrimSpace(payloadTemplate) != "" {
		if _, err := webhook.ParseTemplate(payloadTemplate); err != nil {
			return nil, fmt.Sprintf("Invalid payload template: %v", err)
		}
	}

	headersRaw := strings.TrimSpace(r.FormValue("webhook_headers"))
	var headers map[string]string
	if headersRaw != "" {
		headers = make(map[string]string)
		for _, line := range strings.Split(headersRaw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			parts := strings.SplitN(line, ":", 2)
			if len(parts) != 2 {
				return nil, fmt.Sprintf("Invalid header format: %q (expected Key: Value)", line)
			}
			headers[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}

	wh := models.WebhookConfig{
		URL:             webhookURL,
		Method:          method,
		Headers:         headers,
		PayloadTemplate: payloadTemplate,
		SigningSecret:   ruleSigningSecret(r, ""),
	}

	// Parse optional per-webhook overrides.
	if v := strings.TrimSpace(r.FormValue("wh_timeout")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, "Webhook timeout must be 0 (no timeout) or a positive number of seconds."
		}
		wh.Timeout = &n
	}
	if v := strings.TrimSpace(r.FormValue("wh_max_retries")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, "Webhook max retries must be a non-negative number."
		}
		wh.MaxRetries = &n
	}
	if v := strings.TrimSpace(r.FormValue("wh_initial_wait")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, "Webhook initial wait must be at least 1 second."
		}
		wh.InitialWait = &n
	}
	if v := strings.TrimSpace(r.FormValue("wh_max_wait")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, "Webhook max wait must be at least 1 second."
		}
		wh.MaxWait = &n
	}
	if wh.InitialWait != nil && wh.MaxWait != nil && *wh.InitialWait > *wh.MaxWait {
		return nil, "Webhook initial wait cannot exceed max wait."
	}
	if v := strings.TrimSpace(r.FormValue("wh_retry_on_timeout")); v != "" {
		b := v == "yes"
		wh.RetryOnTimeout = &b
	}

	// Parse condition-based matcher.
	fields := r.Form["cond_field"]
	operators := r.Form["cond_operator"]
	patterns := r.Form["cond_pattern"]
	headerKeys := r.Form["cond_header"]
	mode := strings.TrimSpace(r.FormValue("match_mode"))
	if mode != "any" {
		mode = "all"
	}

	var conditions []models.MatchCondition
	for i := 0; i < len(fields); i++ {
		field := strings.TrimSpace(fields[i])
		pattern := ""
		if i < len(patterns) {
			pattern = strings.TrimSpace(patterns[i])
		}
		headerKey := ""
		if i < len(headerKeys) {
			headerKey = strings.TrimSpace(headerKeys[i])
		}
		operator := ""
		if i < len(operators) {
			operator = strings.TrimSpace(operators[i])
		}
		if operator == models.OperatorMatches {
			operator = "" // the default; keeps stored rules and exports unchanged
		}
		cond := models.MatchCondition{Field: field, Operator: operator, Pattern: pattern}
		if !cond.NeedsPattern() {
			cond.Pattern = ""
		} else if pattern == "" {
			continue
		}
		if field == "" {
			continue
		}
		if field == "header" {
			if headerKey == "" {
				return nil, "Header conditions require a header name."
			}
			cond.Header = headerKey
		}
		conditions = append(conditions, cond)
	}

	rule := &models.RuleRecord{
		Name: name,
		Match: models.MatcherConfig{
			Mode:       mode,
			Conditions: conditions,
		},
		Webhook: wh,
	}

	if err := rules.Validate(rule); err != nil {
		return rule, err.Error()
	}
	return rule, ""
}

func (h *Handler) renderRulesWithError(w http.ResponseWriter, r *http.Request, errMsg string, rule *models.RuleRecord, isEdit bool) {
	dbRules, _ := h.store.ListRules(r.Context())

	h.cfgMu.RLock()
	retry := h.config.Retry
	h.cfgMu.RUnlock()

	data := map[string]any{
		"Rules":       dbRules,
		"Error":       errMsg,
		"FormRule":    rule,
		"CSRFToken":   h.csrfToken(w, r),
		"GlobalRetry": retry,
	}
	if isEdit {
		data["EditRule"] = rule
	}

	w.WriteHeader(http.StatusUnprocessableEntity)
	h.render(w, "rules", data)
}

func (h *Handler) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.templates.ExecuteTemplate(w, name, data); err != nil {
		slog.Error("failed to render template", "name", name, "error", err)
	}
}

func (h *Handler) csrfToken(w http.ResponseWriter, r *http.Request) string {
	return httpcsrf.EnsureToken(w, r, httpcsrf.IsSecure(r))
}

// ComputeStatus determines the aggregate email status from delivery results.
func ComputeStatus(results []models.DeliveryResult) models.EmailStatus {
	return computeStatus(results)
}

func computeStatus(results []models.DeliveryResult) models.EmailStatus {
	if len(results) == 0 {
		return models.EmailStatusDropped
	}
	successes := 0
	for _, r := range results {
		if r.Status == "success" {
			successes++
		}
	}
	switch {
	case successes == len(results):
		return models.EmailStatusDelivered
	case successes > 0:
		return models.EmailStatusPartialFailure
	default:
		return models.EmailStatusFailed
	}
}

// Blank edits preserve the stored secret; clearing is always explicit.
func ruleSigningSecret(r *http.Request, existing string) string {
	if r.FormValue("clear_signing_secret") == "on" {
		return ""
	}
	if secret := r.FormValue("signing_secret"); secret != "" {
		return secret
	}
	return existing
}
