package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	// Without assets the update is manual, so nothing here can touch the test binary.
	tag := "v1.0.0"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"tag_name": tag, "html_url": "https://example.com/release"})
	}))
	defer srv.Close()

	start := func(t *testing.T) *testEnv {
		t.Helper()
		env := newTestEnv(t)
		u, err := updater.New("1.0.0", srv.URL)
		if err != nil {
			t.Fatal(err)
		}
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
