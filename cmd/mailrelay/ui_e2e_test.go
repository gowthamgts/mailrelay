package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gowthamgts/mailrelay/internal/models"
	"github.com/gowthamgts/mailrelay/internal/rules"
	"github.com/gowthamgts/mailrelay/internal/storage"
	"github.com/gowthamgts/mailrelay/internal/webhook"
	"github.com/gowthamgts/mailrelay/internal/webui"
	playwright "github.com/mxschmitt/playwright-go"
)

// uiHarness holds a running HTTP server with the web UI and a seeded database.
type uiHarness struct {
	server  *httptest.Server
	store   *storage.Store
	dbPath  string
	handler *webui.Handler
}

func newUIHarness(t *testing.T) *uiHarness {
	t.Helper()

	// Temp SQLite database.
	dir := t.TempDir()
	dbPath := dir + "/test.db"

	store, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	engine := rules.NewEngine()
	dispatcher := webhook.NewDispatcher(models.RetryConfig{
		MaxRetries:     1,
		InitialWait:    10 * time.Millisecond,
		MaxWait:        50 * time.Millisecond,
		Timeout:        5 * time.Second,
		RetryOnTimeout: true,
	}, "test")

	cfg := &models.AppConfig{
		HTTP: models.HTTPConfig{Addr: "127.0.0.1:0"},
	}

	handler, err := webui.NewHandler(store, engine, dispatcher, "", cfg)
	if err != nil {
		t.Fatalf("new handler: %v", err)
	}

	mux := http.NewServeMux()
	handler.Register(mux)

	// Wrap with CSRF middleware (uses localhost so secure=false).
	wrapped := csrfMiddleware(mux)
	wrapped = withSecurityHeaders(wrapped)

	if err := dispatcher.StartQueue(store, 2, handler.Events.Notify); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(wrapped)
	t.Cleanup(func() {
		srv.Close()
		dispatcher.Shutdown(context.Background())
		store.Close()
		os.Remove(dbPath)
	})

	return &uiHarness{
		server:  srv,
		store:   store,
		dbPath:  dbPath,
		handler: handler,
	}
}

func (h *uiHarness) url(path string) string {
	return h.server.URL + path
}

// seedEmail inserts an email record into the test database.
func (h *uiHarness) seedEmail(ctx context.Context, t *testing.T, subject, from string, status models.EmailStatus) string {
	t.Helper()
	record := &models.EmailRecord{
		ReceivedAt:   time.Now().UTC(),
		EnvelopeFrom: from,
		EnvelopeTo:   []string{"relay@example.com"},
		Subject:      subject,
		Status:       status,
		ParsedEmail: &models.ParsedEmail{
			EnvelopeFrom: from,
			EnvelopeTo:   []string{"relay@example.com"},
			Subject:      subject,
			TextBody:     "Hello from " + from,
		},
	}
	if err := h.store.SaveEmail(ctx, record); err != nil {
		t.Fatalf("seed email: %v", err)
	}
	return record.ID
}

// seedRule inserts a rule into the test database.
func (h *uiHarness) seedRule(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	rule := &models.RuleRecord{
		Name:    name,
		Enabled: true,
		Match:   models.MatcherConfig{},
		Webhook: models.WebhookConfig{
			URL:    "https://example.com/hook",
			Method: "POST",
		},
	}
	if err := h.store.SaveRule(ctx, rule); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	return rule.ID
}

// pwSetup installs Playwright browsers and returns a browser + cleanup function.
// Tests are skipped if PLAYWRIGHT_SKIP is set or if installation fails.
func pwSetup(t *testing.T) playwright.Browser {
	t.Helper()

	if os.Getenv("PLAYWRIGHT_SKIP") != "" {
		t.Skip("PLAYWRIGHT_SKIP is set")
	}

	runOptions := &playwright.RunOptions{
		Browsers:         []string{"chromium"},
		OnlyInstallShell: true,
		Verbose:          false,
	}
	if err := playwright.Install(runOptions); err != nil {
		// In CI a failed install must fail loudly, or the UI tests silently stop running.
		if os.Getenv("CI") != "" {
			t.Fatalf("playwright install: %v", err)
		}
		t.Skipf("playwright install: %v", err)
	}

	pw, err := playwright.Run()
	if err != nil {
		t.Fatalf("playwright run: %v", err)
	}
	t.Cleanup(func() { pw.Stop() })

	browser, err := pw.Chromium.Launch(playwright.BrowserTypeLaunchOptions{
		Headless: playwright.Bool(true),
	})
	if err != nil {
		t.Fatalf("launch browser: %v", err)
	}
	t.Cleanup(func() { browser.Close() })

	return browser
}

// newPage creates a browser page that automatically handles confirm dialogs by
// accepting them. This is needed for hx-confirm buttons.
func newPage(t *testing.T, browser playwright.Browser) playwright.Page {
	t.Helper()
	page, err := browser.NewPage()
	if err != nil {
		t.Fatalf("new page: %v", err)
	}
	t.Cleanup(func() { page.Close() })

	// Accept all browser confirm/alert dialogs (used by hx-confirm in HTMX).
	page.On("dialog", func(dialog playwright.Dialog) {
		if err := dialog.Accept(); err != nil {
			t.Logf("dialog accept: %v", err)
		}
	})

	return page
}

// waitForSelector waits up to 5 seconds for a selector to appear and returns
// a locator for its first match.
func waitForSelector(t *testing.T, page playwright.Page, selector string) playwright.Locator {
	t.Helper()
	el := page.Locator(selector).First()
	if err := el.WaitFor(playwright.LocatorWaitForOptions{Timeout: playwright.Float(5000)}); err != nil {
		t.Fatalf("wait for %q: %v", selector, err)
	}
	return el
}

// waitForDetached waits for a selector to be removed from the page.
func waitForDetached(page playwright.Page, selector string, timeout float64) error {
	return page.Locator(selector).WaitFor(playwright.LocatorWaitForOptions{
		State:   playwright.WaitForSelectorStateDetached,
		Timeout: playwright.Float(timeout),
	})
}

// countRows returns the number of rows in the email table.
func countRows(t *testing.T, page playwright.Page) int {
	t.Helper()
	n, err := page.Locator("table tbody tr").Count()
	if err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return n
}

// ── Tests ────────────────────────────────────────────────────────────────────

// TestUI_EmailListLoads verifies the home page renders email rows.
func TestUI_EmailListLoads(t *testing.T) {
	ctx := context.Background()
	h := newUIHarness(t)
	h.seedEmail(ctx, t, "Hello World", "sender@example.com", models.EmailStatusDelivered)
	h.seedEmail(ctx, t, "Another Email", "other@example.com", models.EmailStatusFailed)

	browser := pwSetup(t)
	page := newPage(t, browser)

	if _, err := page.Goto(h.url("/")); err != nil {
		t.Fatalf("goto: %v", err)
	}

	waitForSelector(t, page, "table tbody tr")

	if n := countRows(t, page); n < 2 {
		t.Errorf("expected ≥2 email rows, got %d", n)
	}
}

// TestUI_EmailDetailModalOpens clicks on an email row and verifies the detail
// modal appears with the correct subject.
func TestUI_EmailDetailModalOpens(t *testing.T) {
	ctx := context.Background()
	h := newUIHarness(t)
	subject := "Test Modal Subject"
	h.seedEmail(ctx, t, subject, "sender@example.com", models.EmailStatusDelivered)

	browser := pwSetup(t)
	page := newPage(t, browser)

	if _, err := page.Goto(h.url("/")); err != nil {
		t.Fatalf("goto: %v", err)
	}

	// Click the first email row.
	row := waitForSelector(t, page, "table tbody tr")
	if err := row.Click(); err != nil {
		t.Fatalf("click row: %v", err)
	}

	// Modal panel should appear.
	waitForSelector(t, page, "#modal-panel")

	// Subject should be visible inside the modal.
	content, err := page.Locator("#modal-panel").InnerText()
	if err != nil {
		t.Fatalf("modal inner text: %v", err)
	}
	if !containsStr(content, subject) {
		t.Errorf("modal content %q does not contain subject %q", content, subject)
	}
}

// TestUI_DeleteSingleEmail opens the detail modal for an email and deletes it,
// verifying the list updates and the modal closes.
func TestUI_DeleteSingleEmail(t *testing.T) {
	ctx := context.Background()
	h := newUIHarness(t)
	h.seedEmail(ctx, t, "Delete Me", "victim@example.com", models.EmailStatusDelivered)
	h.seedEmail(ctx, t, "Keep Me", "keeper@example.com", models.EmailStatusDelivered)

	browser := pwSetup(t)
	page := newPage(t, browser)

	if _, err := page.Goto(h.url("/")); err != nil {
		t.Fatalf("goto: %v", err)
	}

	// Count rows before.
	firstRow := waitForSelector(t, page, "table tbody tr")
	before := countRows(t, page)

	// Open the first email's detail modal.
	if err := firstRow.Click(); err != nil {
		t.Fatalf("click row: %v", err)
	}
	waitForSelector(t, page, "#modal-panel")

	// Click the Delete button inside the modal.
	// The button has hx-delete and hx-confirm — the dialog listener will accept.
	if err := page.Locator("#modal-panel button[hx-delete]").Click(); err != nil {
		t.Fatalf("click delete: %v", err)
	}

	// Wait for modal to close (emailDeleted event fires → closeModal()).
	if err := waitForDetached(page, "#modal-panel", 5000); err != nil {
		t.Fatalf("modal did not close: %v", err)
	}

	// Wait for list to refresh.
	time.Sleep(500 * time.Millisecond)

	after := countRows(t, page)
	if after != before-1 {
		t.Errorf("expected %d rows after delete, got %d", before-1, after)
	}

	// Verify email is gone from database.
	result, err := h.store.ListEmails(ctx, storage.EmailFilter{Limit: 100})
	if err != nil {
		t.Fatalf("list emails: %v", err)
	}
	if result.Total != 1 {
		t.Errorf("expected 1 email in db after delete, got %d", result.Total)
	}
}

// TestUI_DeleteAllEmails clicks "Clear All" and verifies all emails are removed.
func TestUI_DeleteAllEmails(t *testing.T) {
	ctx := context.Background()
	h := newUIHarness(t)
	h.seedEmail(ctx, t, "Email One", "a@example.com", models.EmailStatusDelivered)
	h.seedEmail(ctx, t, "Email Two", "b@example.com", models.EmailStatusFailed)
	h.seedEmail(ctx, t, "Email Three", "c@example.com", models.EmailStatusDropped)

	browser := pwSetup(t)
	page := newPage(t, browser)

	if _, err := page.Goto(h.url("/")); err != nil {
		t.Fatalf("goto: %v", err)
	}

	// Confirm there are rows.
	waitForSelector(t, page, "table tbody tr")

	// Find and click the "Clear All" button (hx-post="/emails/delete-all").
	if err := page.Locator("button[hx-post='/emails/delete-all']").Click(); err != nil {
		t.Fatalf("click clear all: %v", err)
	}

	// Wait for the empty-state message to appear.
	if err := page.Locator("text=No emails found").WaitFor(playwright.LocatorWaitForOptions{
		Timeout: playwright.Float(5000),
	}); err != nil {
		t.Fatalf("empty state not shown after delete-all: %v", err)
	}

	// Verify database is empty.
	result, err := h.store.ListEmails(ctx, storage.EmailFilter{Limit: 100})
	if err != nil {
		t.Fatalf("list emails: %v", err)
	}
	if result.Total != 0 {
		t.Errorf("expected 0 emails in db after delete-all, got %d", result.Total)
	}
}

// TestUI_StatsCardsUpdateAfterDelete verifies stat counts decrease after deleting
// an email.
func TestUI_StatsCardsUpdateAfterDelete(t *testing.T) {
	ctx := context.Background()
	h := newUIHarness(t)
	h.seedEmail(ctx, t, "Delivered Email", "a@example.com", models.EmailStatusDelivered)
	h.seedEmail(ctx, t, "Failed Email", "b@example.com", models.EmailStatusFailed)

	browser := pwSetup(t)
	page := newPage(t, browser)

	if _, err := page.Goto(h.url("/")); err != nil {
		t.Fatalf("goto: %v", err)
	}
	waitForSelector(t, page, "#stats-cards")

	// Delete all.
	if err := page.Locator("button[hx-post='/emails/delete-all']").Click(); err != nil {
		t.Fatalf("click clear all: %v", err)
	}
	if err := page.Locator("text=No emails found").WaitFor(playwright.LocatorWaitForOptions{
		Timeout: playwright.Float(5000),
	}); err != nil {
		t.Fatalf("empty state not shown: %v", err)
	}

	// Verify stats API shows 0 total after delete.
	resp, err := page.Evaluate(`() => fetch('/api/stats').then(r => r.json())`)
	if err != nil {
		t.Fatalf("stats api: %v", err)
	}
	statsMap, ok := resp.(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected stats type: %T", resp)
	}
	if total := statsMap["total"]; fmt.Sprintf("%v", total) != "0" {
		t.Errorf("expected total=0, got %v (type: %T)", total, total)
	}
}

// TestUI_RulesPageLoads verifies the rules page renders existing rules.
func TestUI_RulesPageLoads(t *testing.T) {
	ctx := context.Background()
	h := newUIHarness(t)
	h.seedRule(ctx, t, "Forward Support")
	h.seedRule(ctx, t, "Forward Sales")

	browser := pwSetup(t)
	page := newPage(t, browser)

	if _, err := page.Goto(h.url("/rules")); err != nil {
		t.Fatalf("goto rules: %v", err)
	}

	waitForSelector(t, page, "text=Forward Support")
	waitForSelector(t, page, "text=Forward Sales")
}

// TestUI_CreateRule fills in the new-rule form and verifies the rule appears in
// the list.
func TestUI_CreateRule(t *testing.T) {
	h := newUIHarness(t)

	browser := pwSetup(t)
	page := newPage(t, browser)

	if _, err := page.Goto(h.url("/rules")); err != nil {
		t.Fatalf("goto rules: %v", err)
	}

	// Open the create-rule modal via "Create Rule" button (onclick="openFormModal()").
	if err := page.Locator("button[onclick='openFormModal()']").First().Click(); err != nil {
		t.Fatalf("click create rule: %v", err)
	}

	// Wait for the modal to be visible — the form-modal div becomes not-hidden.
	waitForSelector(t, page, "#form-modal:not(.hidden)")

	ruleName := fmt.Sprintf("E2E Rule %d", time.Now().UnixMilli())

	if err := page.Locator("#name").Fill(ruleName); err != nil {
		t.Fatalf("fill name: %v", err)
	}
	if err := page.Locator("#webhook_url").Fill("https://example.com/webhook"); err != nil {
		t.Fatalf("fill webhook url: %v", err)
	}

	// Submit the form via the submit button.
	if err := page.Locator("#form-submit-btn").Click(); err != nil {
		t.Fatalf("click submit: %v", err)
	}

	// After server redirect (303) back to /rules, the rule should appear.
	if err := page.Locator(fmt.Sprintf("[data-rule-name='%s']", ruleName)).WaitFor(playwright.LocatorWaitForOptions{
		Timeout: playwright.Float(5000),
	}); err != nil {
		t.Fatalf("created rule not visible: %v", err)
	}
}

// TestUI_DeleteRule seeds a rule, opens its detail modal, deletes it, and verifies it's gone.
func TestUI_DeleteRule(t *testing.T) {
	ctx := context.Background()
	h := newUIHarness(t)
	ruleName := fmt.Sprintf("DeleteMe Rule %d", time.Now().UnixMilli())
	h.seedRule(ctx, t, ruleName)

	browser := pwSetup(t)
	page := newPage(t, browser)

	if _, err := page.Goto(h.url("/rules")); err != nil {
		t.Fatalf("goto rules: %v", err)
	}

	// Wait for the rule card to appear.
	ruleCard := fmt.Sprintf("[data-rule-name='%s']", ruleName)
	waitForSelector(t, page, ruleCard)

	// Click the delete button on the rule card (dialog auto-accepted by newPage).
	deleteBtn := fmt.Sprintf("[data-rule-name='%s'] button[hx-delete]", ruleName)
	if err := page.Locator(deleteBtn).Click(); err != nil {
		t.Fatalf("click delete rule: %v", err)
	}

	// Wait for HTMX to process the delete and refresh the page.
	time.Sleep(1500 * time.Millisecond)

	// Verify rule is gone from database.
	dbRules, err := h.store.ListRules(ctx)
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	for _, r := range dbRules {
		if r.Name == ruleName {
			t.Errorf("rule %q still in database after delete", ruleName)
		}
	}
}

// TestUI_SearchFiltersEmails types a search query and checks that only matching
// rows are shown.
func TestUI_SearchFiltersEmails(t *testing.T) {
	ctx := context.Background()
	h := newUIHarness(t)
	h.seedEmail(ctx, t, "Invoice #1234", "billing@corp.com", models.EmailStatusDelivered)
	h.seedEmail(ctx, t, "Welcome newsletter", "news@daily.com", models.EmailStatusDropped)
	h.seedEmail(ctx, t, "Invoice #5678", "billing@corp.com", models.EmailStatusDelivered)

	browser := pwSetup(t)
	page := newPage(t, browser)

	if _, err := page.Goto(h.url("/")); err != nil {
		t.Fatalf("goto: %v", err)
	}
	waitForSelector(t, page, "table tbody tr")

	// Type "Invoice" into the search field.
	if err := page.Locator("input[name='q']").Fill("Invoice"); err != nil {
		t.Fatalf("fill search: %v", err)
	}

	// Wait for the table to update (HTMX debounce is 300ms).
	time.Sleep(600 * time.Millisecond)
	waitForSelector(t, page, "table tbody tr")

	if n := countRows(t, page); n != 2 {
		t.Errorf("expected 2 invoice rows, got %d", n)
	}
}

// TestUI_ModalClosesOnEscape opens a modal and closes it with the Escape key.
func TestUI_ModalClosesOnEscape(t *testing.T) {
	ctx := context.Background()
	h := newUIHarness(t)
	h.seedEmail(ctx, t, "Escape Test", "esc@example.com", models.EmailStatusDelivered)

	browser := pwSetup(t)
	page := newPage(t, browser)

	if _, err := page.Goto(h.url("/")); err != nil {
		t.Fatalf("goto: %v", err)
	}

	row := waitForSelector(t, page, "table tbody tr")
	if err := row.Click(); err != nil {
		t.Fatalf("click row: %v", err)
	}
	waitForSelector(t, page, "#modal-panel")

	// Press Escape.
	if err := page.Keyboard().Press("Escape"); err != nil {
		t.Fatalf("press escape: %v", err)
	}

	if err := waitForDetached(page, "#modal-panel", 3000); err != nil {
		t.Fatalf("modal did not close on Escape: %v", err)
	}
}

// TestUI_StatusFilterWorks selects a status filter and verifies only matching rows appear.
func TestUI_StatusFilterWorks(t *testing.T) {
	ctx := context.Background()
	h := newUIHarness(t)
	h.seedEmail(ctx, t, "Delivered One", "a@x.com", models.EmailStatusDelivered)
	h.seedEmail(ctx, t, "Delivered Two", "b@x.com", models.EmailStatusDelivered)
	h.seedEmail(ctx, t, "Failed One", "c@x.com", models.EmailStatusFailed)

	browser := pwSetup(t)
	page := newPage(t, browser)

	if _, err := page.Goto(h.url("/")); err != nil {
		t.Fatalf("goto: %v", err)
	}
	waitForSelector(t, page, "table tbody tr")

	// Click the "Failed" tab in the status filter bar.
	if err := page.Locator("#stats-cards button:has-text('Failed')").Click(); err != nil {
		t.Fatalf("click status filter: %v", err)
	}

	time.Sleep(500 * time.Millisecond)
	waitForSelector(t, page, "table tbody tr")

	if n := countRows(t, page); n != 1 {
		t.Errorf("expected 1 failed row, got %d", n)
	}
}

// containsStr is a nil-safe string contains check.
func containsStr(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && func() bool {
		for i := 0; i <= len(s)-len(sub); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	}())
}

func TestUI_EmailTransport(t *testing.T) {
	h := newUIHarness(t)
	for _, encrypted := range []bool{false, true} {
		ar := &models.AuthResult{TLS: encrypted, SPF: models.AuthPass, DKIM: models.AuthNone, DMARC: models.AuthNone, ARC: models.AuthNone}
		record := &models.EmailRecord{
			Subject: fmt.Sprintf("TLS=%v", encrypted), EnvelopeFrom: "sender@example.com", EnvelopeTo: []string{"relay@example.com"},
			Status: models.EmailStatusDropped, AuthResult: ar,
			ParsedEmail: &models.ParsedEmail{Subject: fmt.Sprintf("TLS=%v", encrypted), TextBody: "Transport test", AuthResult: ar},
		}
		if err := h.store.SaveEmail(context.Background(), record); err != nil {
			t.Fatal(err)
		}
	}
	browser := pwSetup(t)
	for _, width := range []int{1280, 375} {
		for _, encrypted := range []bool{false, true} {
			t.Run(fmt.Sprintf("width=%d/tls=%v", width, encrypted), func(t *testing.T) {
				page := newPage(t, browser)
				if err := page.SetViewportSize(width, 900); err != nil {
					t.Fatal(err)
				}
				if _, err := page.Goto(h.url("/")); err != nil {
					t.Fatal(err)
				}
				row := waitForSelector(t, page, fmt.Sprintf("tr:has-text('TLS=%v')", encrypted))
				if err := row.Click(); err != nil {
					t.Fatal(err)
				}
				panel := waitForSelector(t, page, "#modal-panel")
				if _, err := panel.Evaluate("el => Promise.all(el.getAnimations().map(a => a.finished))", nil); err != nil {
					t.Fatal(err)
				}
				badge := panel.Locator("div").Filter(playwright.LocatorFilterOptions{Has: page.Locator("span:text-is('Transport')")}).Last()
				expected := "Plaintext"
				if encrypted {
					expected = "TLS"
				}
				text, err := badge.InnerText()
				if err != nil || !containsStr(text, expected) {
					t.Fatalf("transport badge = %q, %v, want %s", text, err, expected)
				}
				visible, err := badge.IsVisible()
				if err != nil || !visible {
					t.Fatalf("badge visible = %v, %v", visible, err)
				}
				bounds, err := badge.BoundingBox()
				if err != nil || bounds == nil || bounds.X < 0 || bounds.X+bounds.Width > float64(width) {
					t.Fatalf("badge outside viewport: %+v, %v", bounds, err)
				}
			})
		}
	}
}

// Replay returns a queued delivery immediately and the list updates on completion.
func TestUI_PersistentQueueReplay(t *testing.T) {
	ctx := context.Background()
	h := newUIHarness(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		w.Write([]byte("queued response"))
	}))
	defer hook.Close()
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	rule := &models.RuleRecord{Name: "queued replay", Enabled: true, Webhook: models.WebhookConfig{URL: hook.URL}}
	if err := h.store.SaveRule(ctx, rule); err != nil {
		t.Fatal(err)
	}
	if err := h.handler.LoadRules(ctx); err != nil {
		t.Fatal(err)
	}
	id := h.seedEmail(ctx, t, "Durable replay", "sender@example.com", models.EmailStatusFailed)
	browser := pwSetup(t)
	page := newPage(t, browser)
	if _, err := page.Goto(h.url("/")); err != nil {
		t.Fatal(err)
	}
	if err := waitForSelector(t, page, "table tbody tr").Click(); err != nil {
		t.Fatal(err)
	}
	waitForSelector(t, page, "#modal-panel")
	if err := page.Locator("#modal-panel button[type=submit]").Click(); err != nil {
		t.Fatal(err)
	}
	waitForSelector(t, page, "#modal-panel >> text=queued replay")
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("replay not delivered to worker")
	}
	deliveries, err := h.store.GetDeliveriesForEmail(ctx, id)
	if err != nil || len(deliveries) != 1 {
		t.Fatalf("deliveries=%+v,%v", deliveries, err)
	}
	if deliveries[0].Status != "in_progress" {
		t.Fatalf("status=%s", deliveries[0].Status)
	}
	// The modal rendered while the receiver was still blocked.
	close(release)
	released = true
	waitForSelector(t, page, "table tbody tr >> text=Delivered")
	if err := page.Keyboard().Press("Escape"); err != nil {
		t.Fatal(err)
	}
	if err := waitForSelector(t, page, "table tbody tr").Click(); err != nil {
		t.Fatal(err)
	}
	waitForSelector(t, page, "#modal-panel >> text=queued response")
	waitForSelector(t, page, "#modal-panel >> text=Success")
}

// TestUI_RuleConditionOperators drives the operator dropdown: the pattern box
// hides for presence checks, the "none of" hint shows for negated operators on
// multi-value fields, and operators survive saving and reopening the rule.
func TestUI_RuleConditionOperators(t *testing.T) {
	ctx := context.Background()
	h := newUIHarness(t)
	page := newPage(t, pwSetup(t))

	must := func(err error, what string) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	visible := func(l playwright.Locator) bool {
		t.Helper()
		v, err := l.IsVisible()
		must(err, "visibility")
		return v
	}
	selectValue := func(l playwright.Locator, v string) {
		t.Helper()
		_, err := l.SelectOption(playwright.SelectOptionValues{Values: &[]string{v}})
		must(err, "select "+v)
	}

	_, err := page.Goto(h.url("/rules"))
	must(err, "goto rules")
	must(page.Locator("button[onclick='openFormModal()']").First().Click(), "open form")
	waitForSelector(t, page, "#form-modal:not(.hidden)")
	addBtn := page.Locator("button[onclick='addCondition()']")

	// Row 1: To + negated operator shows the hint; presence hides pattern and hint.
	must(addBtn.Click(), "add condition")
	row := page.Locator(".condition-row").Nth(0)
	pattern := row.Locator("input[name=cond_pattern]")
	nudge := row.Locator(".cond-nudge")
	selectValue(row.Locator("select[name=cond_field]"), "to")
	if visible(nudge) {
		t.Error("hint shown for the default operator")
	}
	selectValue(row.Locator("select[name=cond_operator]"), "not_equals")
	if !visible(nudge) {
		t.Fatal("hint hidden for To not equals")
	}
	text, err := nudge.TextContent()
	must(err, "hint text")
	if !strings.Contains(text, "none of the To addresses") {
		t.Errorf("hint = %q", text)
	}
	if ph, _ := pattern.GetAttribute("placeholder"); ph != "support@example.com" {
		t.Errorf("equals placeholder = %q, want a literal address", ph)
	}
	selectValue(row.Locator("select[name=cond_operator]"), "present")
	if visible(pattern) || visible(nudge) {
		t.Error("pattern or hint visible for is present")
	}
	selectValue(row.Locator("select[name=cond_operator]"), "not_contains")
	must(pattern.Fill("spam@"), "fill pattern")

	// Single-value fields never show the hint.
	selectValue(row.Locator("select[name=cond_field]"), "subject")
	if visible(nudge) {
		t.Error("hint shown for Subject")
	}
	selectValue(row.Locator("select[name=cond_field]"), "cc")
	if !visible(nudge) {
		t.Error("hint hidden for CC not contains")
	}

	// Row 2: header names appear in the hint.
	must(addBtn.Click(), "add condition")
	row2 := page.Locator(".condition-row").Nth(1)
	selectValue(row2.Locator("select[name=cond_field]"), "header")
	must(row2.Locator(".cond-header-input").Fill("Precedence"), "fill header")
	selectValue(row2.Locator("select[name=cond_operator]"), "not_matches")
	must(row2.Locator("input[name=cond_pattern]").Fill("bulk"), "fill pattern")
	text, _ = row2.Locator(".cond-nudge").TextContent()
	if !strings.Contains(text, "none of the Precedence values") {
		t.Errorf("header hint = %q", text)
	}

	// Row 3: presence check with no pattern.
	must(addBtn.Click(), "add condition")
	row3 := page.Locator(".condition-row").Nth(2)
	selectValue(row3.Locator("select[name=cond_field]"), "header")
	must(row3.Locator(".cond-header-input").Fill("List-Id"), "fill header")
	selectValue(row3.Locator("select[name=cond_operator]"), "not_present")

	must(page.Locator("#name").Fill("operators"), "fill name")
	must(page.Locator("#webhook_url").Fill("https://example.com/webhook"), "fill url")
	must(page.Locator("#form-submit-btn").Click(), "submit")
	card := page.Locator("[data-rule-name='operators']")
	must(card.WaitFor(playwright.LocatorWaitForOptions{Timeout: playwright.Float(5000)}), "rule card")

	list, err := h.store.ListRules(ctx)
	must(err, "list rules")
	want := []models.MatchCondition{
		{Field: "cc", Operator: "not_contains", Pattern: "spam@"},
		{Field: "header", Header: "Precedence", Operator: "not_matches", Pattern: "bulk"},
		{Field: "header", Header: "List-Id", Operator: "not_present"},
	}
	if len(list) != 1 || !reflect.DeepEqual(list[0].Match.Conditions, want) {
		t.Fatalf("stored rules = %+v", list)
	}
	cardText, _ := card.TextContent()
	for _, s := range []string{"not contains", "not matches", "is not present"} {
		if !strings.Contains(cardText, s) {
			t.Errorf("rule card missing %q: %q", s, cardText)
		}
	}

	// Reopening the rule restores every operator, the hidden pattern and the hint.
	must(card.Locator("button[aria-label='Edit rule']").Click(), "edit rule")
	waitForSelector(t, page, "#form-modal:not(.hidden)")
	for i, w := range want {
		r := page.Locator(".condition-row").Nth(i)
		if v, _ := r.Locator("select[name=cond_operator]").InputValue(); v != w.Operator {
			t.Errorf("row %d operator = %q, want %q", i, v, w.Operator)
		}
	}
	if !visible(page.Locator(".condition-row").Nth(0).Locator(".cond-nudge")) {
		t.Error("hint missing after reopening")
	}
	if visible(page.Locator(".condition-row").Nth(2).Locator("input[name=cond_pattern]")) {
		t.Error("pattern visible for is not present after reopening")
	}
}

// TestUI_RuleConditionQuotesAndLayout reopens a rule whose patterns contain
// quotes (including an attribute-injection attempt) and checks the condition
// rows fit the form at every width.
func TestUI_RuleConditionQuotesAndLayout(t *testing.T) {
	ctx := context.Background()
	h := newUIHarness(t)
	page := newPage(t, pwSetup(t))

	injection := `" autofocus onfocus="window.__pwned=1`
	conds := []models.MatchCondition{
		{Field: "subject", Operator: "contains", Pattern: `say "hi" it's <b>`},
		{Field: "header", Header: `X-"Q'`, Operator: "equals", Pattern: injection},
		{Field: "header", Header: "List-Id", Operator: "present"},
	}
	rule := &models.RuleRecord{Name: "quotes", Enabled: true, Match: models.MatcherConfig{Mode: "all", Conditions: conds},
		Webhook: models.WebhookConfig{URL: "https://example.com/hook", Method: "POST"}}
	if err := h.store.SaveRule(ctx, rule); err != nil {
		t.Fatal(err)
	}

	if _, err := page.Goto(h.url("/rules")); err != nil {
		t.Fatal(err)
	}
	if err := page.Locator("[data-rule-name='quotes'] button[aria-label='Edit rule']").Click(); err != nil {
		t.Fatal(err)
	}
	waitForSelector(t, page, "#form-modal:not(.hidden)")

	rows := page.Locator(".condition-row")
	for i, c := range conds[:2] {
		if v, _ := rows.Nth(i).Locator("input[name=cond_pattern]").InputValue(); v != c.Pattern {
			t.Errorf("row %d pattern = %q, want %q", i, v, c.Pattern)
		}
	}
	if v, _ := rows.Nth(1).Locator(".cond-header-input").InputValue(); v != conds[1].Header {
		t.Errorf("header name = %q, want %q", v, conds[1].Header)
	}
	if n, _ := page.Locator("#conditions-list [onfocus], #conditions-list [autofocus]").Count(); n != 0 {
		t.Errorf("pattern injected %d attributes into the form", n)
	}
	if pwned, _ := page.Evaluate("() => window.__pwned === 1"); pwned == true {
		t.Error("injected handler ran")
	}

	// The header row is the widest: field, header name, operator, pattern, remove.
	for _, width := range []int{390, 640, 660, 686, 768, 1280} {
		if err := page.SetViewportSize(width, 900); err != nil {
			t.Fatal(err)
		}
		fits, err := page.Evaluate(`() => {
			const row = document.querySelectorAll('.condition-row')[1].firstElementChild;
			const btn = row.querySelector('button[aria-label="Remove condition"]').getBoundingClientRect();
			const panel = document.getElementById('form-panel').getBoundingClientRect();
			return row.scrollWidth <= row.clientWidth && btn.right <= panel.right;
		}`)
		if err != nil {
			t.Fatal(err)
		}
		if fits != true {
			t.Errorf("header condition row overflows the form at %dpx", width)
		}
		// The × never wraps onto a line of its own: it sits beside the pattern,
		// or beside the operator when there is no pattern.
		alone, err := page.Evaluate(`() => [...document.querySelectorAll('.condition-row')].some(r => {
			const x = r.querySelector('button[aria-label="Remove condition"]').getBoundingClientRect().top;
			const p = r.querySelector('input[name=cond_pattern]');
			const anchor = p.offsetParent ? p : r.querySelector('select[name=cond_operator]');
			return anchor.getBoundingClientRect().top !== x;
		})`)
		if err != nil {
			t.Fatal(err)
		}
		if alone == true {
			t.Errorf("remove button wraps onto its own line at %dpx", width)
		}
	}
	// With room to spare, the row stays on one line.
	oneLine, _ := page.Evaluate(`() => {
		const kids = [...document.querySelectorAll('.condition-row')[1].firstElementChild.children].filter(el => el.offsetParent);
		return kids.every(el => el.getBoundingClientRect().top === kids[0].getBoundingClientRect().top);
	}`)
	if oneLine != true {
		t.Error("header condition row wraps at 1280px")
	}
}
