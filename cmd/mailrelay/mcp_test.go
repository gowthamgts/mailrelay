package main

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/smtp"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearerTransport string

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

// An agent receives an email no rule matches, adds a rule and replays it.
func TestRun_MCP(t *testing.T) {
	received := make(chan string, 4)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- string(body)
	}))
	defer hook.Close()

	token := strings.Repeat("t", 40)
	httpAddr, smtpAddr := freePort(t), freePort(t)
	base, _ := startRun(t, httpAddr, fmt.Sprintf(`
smtp: {addr: %q, domain: localhost}
http: {addr: %q}
webhook: {allow_private_networks: true}
webui: {db_path: %q}
mcp: {enabled: true, write_token: %q}
`, smtpAddr, httpAddr, filepath.Join(t.TempDir(), "test.db"), token))

	// The token opens /mcp only; the web UI keeps its own CSRF protection.
	for path, want := range map[string]int{"/mcp": 401, "/mcp/": 403, "/rules": 403} {
		req, _ := http.NewRequest("POST", base+path, strings.NewReader("{}"))
		if path != "/mcp" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("POST %s = %d, want %d", path, resp.StatusCode, want)
		}
	}

	msg := "From: a@example.com\r\nTo: b@example.com\r\nSubject: Invoice 12/2026\r\n\r\nhi\r\n"
	if err := smtp.SendMail(smtpAddr, nil, "a@example.com", []string{"b@example.com"}, []byte(msg)); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: base + "/mcp", HTTPClient: &http.Client{Transport: bearerTransport(token)}, DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	call := func(tool string, args map[string]any) map[string]any {
		t.Helper()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		if res.IsError {
			t.Fatalf("%s: %+v", tool, res.Content[0])
		}
		return res.StructuredContent.(map[string]any)
	}

	if settings := call("get_settings", nil); settings["allow_private_networks"] != true || fmt.Sprint(settings["retention_days"]) != "7" {
		t.Errorf("settings = %v", settings)
	}

	emails := call("search_emails", map[string]any{"status": "dropped"})["emails"].([]any)
	if len(emails) != 1 {
		t.Fatalf("emails = %v", emails)
	}
	id := emails[0].(map[string]any)["id"].(string)
	call("create_rule", map[string]any{
		"name": "invoices", "url": hook.URL + "/secret-path", "payload_template": `{"s": {{ .Subject }}}`,
		"match": map[string]any{"conditions": []map[string]any{{"field": "subject", "operator": "contains", "pattern": "invoice"}}},
	})

	// The agent chose the URL, so nothing is sent there yet, whatever it tries.
	call("update_rule", map[string]any{"rule": "invoices", "enabled": true})
	if matched := call("replay_email", map[string]any{"id": id})["matched_rules"].([]any); len(matched) != 0 {
		t.Fatalf("unapproved rule fired: %v", matched)
	}

	// A person approves it on the Rules page.
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	resp, err := browser.Get(base + "/rules")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	action := regexp.MustCompile(`/rules/[^/"]+/approve`).FindString(string(page))
	if action == "" || !strings.Contains(string(page), hook.URL+"/secret-path") {
		t.Fatal("rules page has no approval with the full URL")
	}
	version := regexp.MustCompile(`name="updated_at" value="([^"]+)"`).FindStringSubmatch(string(page))
	if version == nil {
		t.Fatal("approval form has no rule version")
	}
	resp, err = browser.PostForm(base+action, url.Values{
		"csrf_token": {jar.Cookies(resp.Request.URL)[0].Value}, "updated_at": {html.UnescapeString(version[1])},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve = %d", resp.StatusCode)
	}

	call("replay_email", map[string]any{"id": id})
	select {
	case body := <-received:
		if body != `{"s": "Invoice 12/2026"}` {
			t.Errorf("webhook got %s", body)
		}
	case <-ctx.Done():
		t.Fatal("webhook never called")
	}
	for call("get_email", map[string]any{"id": id})["status"] != "delivered" {
		if ctx.Err() != nil {
			t.Fatal("email never delivered")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestRun_MCPDisabledByDefault(t *testing.T) {
	httpAddr := freePort(t)
	base, _ := startRun(t, httpAddr, fmt.Sprintf("smtp: {addr: %q}\nhttp: {addr: %q}\nwebui: {db_path: %q}\n",
		freePort(t), httpAddr, filepath.Join(t.TempDir(), "test.db")))
	resp, err := http.Get(base + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /mcp = %d", resp.StatusCode)
	}
}
