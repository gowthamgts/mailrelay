package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gowthamgts/mailrelay/internal/updater"
)

func TestUpdate_Off(t *testing.T) {
	env := newTestEnv(t)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		if rec := env.do(t, method, "/api/update", nil, false); rec.Code != http.StatusNotFound {
			t.Errorf("%s /api/update = %d, want 404", method, rec.Code)
		}
	}
	if body := env.do(t, http.MethodGet, "/", nil, false).Body.String(); strings.Contains(body, "update-banner") {
		t.Error("banner shown without an updater")
	}
}

func TestUpdate_Banner(t *testing.T) {
	// Without assets the update is manual.
	tag := "v1.0.0"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"tag_name": tag, "html_url": "https://example.com/release"})
	}))
	defer srv.Close()

	start := func(t *testing.T) *testEnv {
		t.Helper()
		env := newTestEnv(t)
		u := updater.New("1.0.0", srv.URL, filepath.Join(t.TempDir(), "mailrelay"))
		env.h.SetUpdater(u)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go u.Run(ctx)
		for deadline := time.Now().Add(5 * time.Second); u.Status().Latest == ""; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("no update check")
			}
		}
		return env
	}

	env := start(t)
	if body := env.do(t, http.MethodGet, "/", nil, false).Body.String(); strings.Contains(body, "update-banner") {
		t.Error("banner shown when up to date")
	}
	if rec := env.do(t, http.MethodPost, "/api/update", nil, false); rec.Code != http.StatusConflict {
		t.Errorf("update when up to date = %d, want 409", rec.Code)
	}

	tag = "v1.1.0"
	env = start(t)
	for _, page := range []string{"/", "/rules", "/settings"} {
		body := env.do(t, http.MethodGet, page, nil, false).Body.String()
		for _, want := range []string{"mailrelay 1.1.0 is available", "https://example.com/release", "manually"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s doesn't contain %q", page, want)
			}
		}
		if strings.Contains(body, "Update now") {
			t.Errorf("%s offers a one-click update that can't work", page)
		}
	}
	var status updater.Status
	rec := env.do(t, http.MethodGet, "/api/update", nil, false)
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil || !status.Available || status.CanUpdate {
		t.Errorf("status = %+v, %v", status, err)
	}
	if rec := env.do(t, http.MethodPost, "/api/update", nil, false); rec.Code != http.StatusConflict {
		t.Errorf("manual update = %d, want 409", rec.Code)
	}

	noURL := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"tag_name": "v1.1.0"})
	}))
	defer noURL.Close()
	env = newTestEnv(t)
	u := updater.New("1.0.0", noURL.URL, filepath.Join(t.TempDir(), "mailrelay"))
	env.h.SetUpdater(u)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go u.Run(ctx)
	for deadline := time.Now().Add(5 * time.Second); u.Status().Latest == ""; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no update check")
		}
	}
	if body := env.do(t, http.MethodGet, "/", nil, false).Body.String(); strings.Contains(body, "Release notes") {
		t.Error("banner rendered Release notes link without a URL")
	}
}

func TestUpdate_FailedBannerWithoutAvailable(t *testing.T) {
	env := newTestEnv(t)
	execPath := filepath.Join(t.TempDir(), "mailrelay")
	const record = `{"from":"1.0.0","to":"2.0.0","state":"failed","error":"2.0.0 couldn't start, so mailrelay went back to 1.0.0 (boom)"}`
	if err := os.WriteFile(execPath+".update.json", []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	env.h.SetUpdater(updater.New("1.0.0", "http://127.0.0.1:0", execPath))

	body := env.do(t, http.MethodGet, "/", nil, false).Body.String()
	for _, want := range []string{"update-banner", "Update failed:", "2.0.0 couldn&#39;t start"} {
		if !strings.Contains(body, want) {
			t.Errorf("page doesn't contain %q", want)
		}
	}
	for _, unwanted := range []string{"is available", "Update now"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("page unexpectedly contains %q", unwanted)
		}
	}
}

func TestFooterVersion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		want    string
	}{
		{"semver", "1.3.1", "mailrelay v1.3.1 - Made by"},
		{"prefixed semver", "v1.3.1", "mailrelay v1.3.1 - Made by"},
		{"dev", "dev", "mailrelay dev - Made by"},
		{"empty", "", "mailrelay - Made by"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			env.h.SetVersion(tc.version)
			pages := []string{"/"}
			if tc.name == "semver" {
				pages = []string{"/", "/rules", "/settings"}
			}
			for _, page := range pages {
				body := env.do(t, http.MethodGet, page, nil, false).Body.String()
				if !strings.Contains(body, tc.want) {
					t.Errorf("%s doesn't contain %q", page, tc.want)
				}
				for _, wantLink := range []string{
					`Made by <a href="https://gowtham.dev/?ref=mailrelay"`,
					` - <a href="https://github.com/gowthamgts/mailrelay"`,
				} {
					if !strings.Contains(body, wantLink) {
						t.Errorf("%s doesn't contain %q", page, wantLink)
					}
				}
			}
		})
	}
}

func TestSSE_EndsWhenEventBusCloses(t *testing.T) {
	env := newTestEnv(t)
	done := make(chan struct{})
	go func() {
		env.do(t, http.MethodGet, "/api/events", nil, false)
		close(done)
	}()
	env.h.Events.Close()
	env.h.Events.Close() // safe to repeat
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("event stream still open")
	}
}
