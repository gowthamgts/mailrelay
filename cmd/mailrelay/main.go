package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/gowthamgts/mailrelay/internal/config"
	"github.com/gowthamgts/mailrelay/internal/httpauth"
	"github.com/gowthamgts/mailrelay/internal/httpcsrf"
	"github.com/gowthamgts/mailrelay/internal/mcpserver"
	"github.com/gowthamgts/mailrelay/internal/models"
	"github.com/gowthamgts/mailrelay/internal/rules"
	smtpserver "github.com/gowthamgts/mailrelay/internal/smtp"
	"github.com/gowthamgts/mailrelay/internal/storage"
	"github.com/gowthamgts/mailrelay/internal/updater"
	"github.com/gowthamgts/mailrelay/internal/webhook"
	"github.com/gowthamgts/mailrelay/internal/webui"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Set at build time via -ldflags (see .goreleaser.yaml).
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"

	// releaseURL is overridden by scripts/test-update.sh to test updates locally.
	releaseURL = updater.DefaultReleaseURL
)

// Replaced in tests, which can't swap or restart their own binary.
var (
	executable = updater.Executable
	execve     = syscall.Exec
)

// restartError is returned by run to replace the process with the binary at
// execPath, after an update or its rollback, once everything has shut down.
type restartError struct {
	execPath string
	trial    *updater.Trial // set if execPath is a new version
}

func (e *restartError) Error() string { return "restarting after an update" }

// rollBack undoes an update whose new version failed to start because of cause.
// The returned *restartError starts the previous version.
func rollBack(trial *updater.Trial, cause error) error {
	slog.Error("the new version failed to start, going back to the previous one", "error", cause)
	if err := trial.Rollback(cause); err != nil {
		return errors.Join(cause, fmt.Errorf("rolling back the update: %w", err))
	}
	return &restartError{execPath: trial.ExecPath()}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := restartIfAsked(run(ctx, os.Args[1:], os.Stdout)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		stop()
		os.Exit(1)
	}
}

// restartIfAsked replaces the process if err is a *restartError, and returns
// any other error. A new version that can't be executed is rolled back.
func restartIfAsked(err error) error {
	var restart *restartError
	for errors.As(err, &restart) {
		// Replacing the process keeps the PID, so service managers and terminals
		// don't notice. Exec only returns on failure.
		err = fmt.Errorf("restarting after an update: %w", execve(restart.execPath, os.Args, os.Environ()))
		if restart.trial != nil {
			err = rollBack(restart.trial, err)
		}
	}
	return err
}

// run handles the command line and starts mailrelay. If it is the first start
// after an update and fails, run rolls the update back.
func run(ctx context.Context, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("mailrelay", flag.ContinueOnError)
	configPath := flags.String("config", "config.yaml", "path to config file")
	exportPath := flags.String("export-rules", "", "export rules to a file, or - for stdout, and exit (JSON for .json files)")
	importPath := flags.String("import-rules", "", "import rules from a YAML or JSON file and exit")
	replace := flags.Bool("replace", false, "replace all rules when importing (default: merge by name)")
	showVersion := flags.Bool("version", false, "print version and exit")
	parseErr := flags.Parse(args)
	if errors.Is(parseErr, flag.ErrHelp) {
		return parseErr
	}

	if *showVersion {
		fmt.Fprintf(stdout, "mailrelay %s (commit %s, built %s)\n", version, commit, date)
		return nil
	}

	if *exportPath != "" || *importPath != "" || *replace {
		if parseErr != nil {
			return parseErr
		}
		cfg, err := config.Load(*configPath)
		if err != nil {
			return fmt.Errorf("failed to load config: %w", err)
		}
		return transferRules(ctx, cfg, *exportPath, *importPath, *replace, stdout)
	}

	// Resolved now, because after an update the OS may report the replaced file.
	execPath, err := executable()
	if err != nil {
		slog.Warn("updates are unavailable", "error", err)
	}
	trial, err := updater.StartTrial(version, execPath)
	if err != nil {
		return fmt.Errorf("checking for a finished update: %w", err)
	}
	if trial == nil {
		if parseErr != nil {
			return parseErr
		}
		return serve(ctx, *configPath, execPath, stdout, nil)
	}

	if trial.Crashed {
		return rollBack(trial, errors.New("it crashed while starting"))
	}
	if parseErr != nil {
		return rollBack(trial, parseErr)
	}
	err = serve(ctx, *configPath, execPath, stdout, trial)
	switch {
	case trial.Confirmed():
		return err
	case ctx.Err() != nil:
		// Stopped while starting, which says nothing about the new version.
		return errors.Join(err, trial.Pause())
	default:
		return rollBack(trial, err)
	}
}

// serve runs the servers until ctx is cancelled, the SMTP server fails or an
// update is ready, in which case it returns a *restartError. A trial, if any, is
// confirmed once startup has succeeded, before any connection is accepted.
func serve(ctx context.Context, configPath, execPath string, stdout io.Writer, trial *updater.Trial) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	logLevel := setupLogger(cfg.LogLevel, stdout)

	ctx, stop := context.WithCancel(ctx)
	defer stop()

	slog.Info("mailrelay starting",
		"version", version,
		"config", configPath,
		"smtp_addr", cfg.SMTP.Addr,
		"webui", cfg.WebUI.Enabled,
	)

	// Warn if running as a potential open relay.
	if len(cfg.SMTP.AllowedRecipients) == 0 &&
		!strings.HasPrefix(cfg.SMTP.Addr, "127.0.0.1:") &&
		!strings.HasPrefix(cfg.SMTP.Addr, "localhost:") {
		slog.Warn("smtp.allowed_recipients is empty and SMTP is listening on a non-localhost address; the server may behave as an open relay. Configure smtp.allowed_recipients for production use.")
	}

	// Rules are stored in the web UI's database, so without it nothing can match.
	if !cfg.WebUI.Enabled {
		slog.Warn("webui.enabled is false, so no rules are loaded and every email will be dropped. Rules live in the web UI's database; enable webui to create them.")
	}

	// Warn if the web UI is reachable from other hosts without authentication.
	if cfg.WebUI.Enabled && !cfg.HTTP.Auth.Enabled &&
		!strings.HasPrefix(cfg.HTTP.Addr, "127.0.0.1:") &&
		!strings.HasPrefix(cfg.HTTP.Addr, "localhost:") {
		slog.Warn("the web UI is listening on a non-localhost address without authentication; anyone who can reach it can read emails and edit rules. Publish the port on 127.0.0.1 only, put it behind a reverse proxy with auth, or enable http.auth.")
	}

	engine := rules.NewEngine()
	dispatcher := webhook.NewDispatcher(cfg.Retry, version)
	dispatcher.SetAllowPrivateNetworks(cfg.Webhook.AllowPrivateNetworks)
	dispatcher.SetSecretLookup(engine.SigningSecret)
	if cfg.Webhook.AllowPrivateNetworks {
		slog.Info("webhooks may reach private and internal addresses (webhook.allow_private_networks)")
	}

	var store *storage.Store
	var uiHandler *webui.Handler

	if cfg.WebUI.Enabled {
		store, err = storage.Open(cfg.WebUI.DBPath)
		if err != nil {
			return fmt.Errorf("failed to open database: %w", err)
		}
		defer store.Close()
		slog.Info("web UI enabled", "db", cfg.WebUI.DBPath, "retention_days", cfg.WebUI.RetentionDays)

		// Load saved settings from DB and apply on top of file/env config.
		if saved, err := store.LoadSettings(ctx); err != nil {
			slog.Warn("failed to load saved settings", "error", err)
		} else if saved != nil {
			applySettings(cfg, saved)
			setLogLevel(logLevel, cfg.LogLevel)
			dispatcher.SetRetryConfig(cfg.Retry)
			slog.Info("applied saved settings from database")
		}

		uiHandler, err = webui.NewHandler(store, engine, dispatcher, cfg.WebUI.RawEmailDir, cfg)
		if err != nil {
			return fmt.Errorf("failed to initialize web UI: %w", err)
		}

		if err := uiHandler.LoadRules(ctx); err != nil {
			slog.Warn("failed to load rules from database", "error", err)
		}
	}

	var events *webui.EventBus
	if uiHandler != nil {
		events = uiHandler.Events
	}

	handler := buildHandler(engine, dispatcher, store, events, cfg.WebUI.RawEmailDir)
	srv := smtpserver.NewServer(ctx, cfg.SMTP, cfg.Auth, handler)

	if store != nil {
		srv.SetRejectionHandler(buildRejectionHandler(store, events, cfg.WebUI.RawEmailDir))
	}

	if uiHandler != nil {
		uiHandler.SetSMTPServer(srv)
		uiHandler.SetLogLevel(logLevel)
		uiHandler.SetVersion(version)
	}

	httpMux := http.NewServeMux()
	httpMux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})
	httpMux.Handle("/metrics", promhttp.Handler())

	var authManager *httpauth.Manager
	if cfg.HTTP.Auth.Enabled {
		discoveryCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		mgr, err := httpauth.NewManager(discoveryCtx, cfg.HTTP.Auth, cfg.HTTP)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to initialize HTTP auth: %w", err)
		}
		authManager = mgr

		httpMux.Handle("/auth/login", authManager.LoginHandler())
		httpMux.Handle("/auth/callback", authManager.CallbackHandler())
		httpMux.Handle("/auth/logout", authManager.LogoutHandler())
	}

	// updated stays nil, and never fires, unless updates are on.
	var upd *updater.Updater
	var updated <-chan struct{}
	if uiHandler != nil {
		if cfg.Updates.Enabled && updater.IsRelease(version) && execPath != "" {
			upd = updater.New(version, releaseURL, execPath)
			uiHandler.SetUpdater(upd)
			updated = upd.Restart()
		}

		uiHandler.Register(httpMux)
		slog.Info("web UI registered", "url", fmt.Sprintf("http://%s/", cfg.HTTP.Addr))
	}

	var rootHandler http.Handler = httpMux
	// Security headers are applied to all HTTP responses.
	rootHandler = withSecurityHeaders(rootHandler)

	if authManager != nil {
		allow := func(r *http.Request) bool {
			// Health check is always public.
			if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
				return true
			}
			// Metrics can be optionally protected.
			if r.Method == http.MethodGet && r.URL.Path == "/metrics" && !cfg.HTTP.ProtectMetrics {
				return true
			}
			// Login / callback / logout remain public entrypoints.
			if strings.HasPrefix(r.URL.Path, "/auth/") {
				return true
			}
			// Static assets are always behind whatever auth is applied to HTML.
			if strings.HasPrefix(r.URL.Path, "/static/") {
				return false
			}
			return false
		}
		rootHandler = authManager.AuthMiddleware(rootHandler, allow)
	}

	// CSRF protection for state-changing requests to the web UI and APIs.
	rootHandler = csrfMiddleware(rootHandler)

	// Agents authenticate to /mcp with a bearer token, so it sits outside the
	// browser login and CSRF checks and never looks at cookies.
	if cfg.MCP.Enabled && uiHandler != nil {
		rootHandler = routeMCP(withSecurityHeaders(mcpserver.NewHandler(cfg.MCP, version, store, uiHandler)), rootHandler)
		slog.Info("MCP server enabled", "url", fmt.Sprintf("http://%s%s", cfg.HTTP.Addr, mcpserver.Path),
			"read_token", cfg.MCP.ReadToken != "", "write_token", cfg.MCP.WriteToken != "")
	}

	httpSrv := &http.Server{
		Addr:    cfg.HTTP.Addr,
		Handler: rootHandler,
		// Without these, idle or very slow clients could hold connections open
		// forever. No WriteTimeout: it would cut off the /api/events stream.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	if events != nil {
		httpSrv.RegisterOnShutdown(events.Close)
	}

	// Open both ports before accepting anything on either.
	httpListener, err := net.Listen("tcp", cfg.HTTP.Addr)
	switch {
	case err == nil:
		defer httpListener.Close()
	case trial != nil:
		return fmt.Errorf("HTTP server: %w", err)
	default:
		// Keep receiving mail without the web UI.
		slog.Error("HTTP server error", "error", err)
	}
	smtpListener, err := srv.Listen()
	if err != nil {
		return fmt.Errorf("SMTP server: %w", err)
	}
	defer smtpListener.Close()

	if store != nil {
		var notify func()
		if events != nil {
			notify = events.Notify
		}
		if err := dispatcher.StartQueue(store, cfg.Webhook.Workers, notify); err != nil {
			return fmt.Errorf("starting delivery queue: %w", err)
		}
		defer func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.Webhook.ShutdownTimeout)
			defer cancel()
			if err := dispatcher.Shutdown(shutdownCtx); err != nil {
				slog.Warn("delivery queue shutdown", "error", err)
			}
		}()
	}

	if trial != nil {
		if err := trial.Confirm(); err != nil {
			return err
		}
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(smtpListener)
	}()
	if httpListener != nil {
		go func() {
			slog.Info("HTTP server starting", "addr", cfg.HTTP.Addr)
			if err := httpSrv.Serve(httpListener); err != nil && err != http.ErrServerClosed {
				slog.Error("HTTP server error", "error", err)
			}
		}()
	}
	if upd != nil {
		go upd.Run(ctx)
	}

	var retentionDays atomic.Int32
	retentionDays.Store(int32(cfg.WebUI.RetentionDays))
	if uiHandler != nil {
		uiHandler.SetRetentionDays(&retentionDays)
	}

	cleanupCtx, stopCleanup := context.WithCancel(ctx)
	defer stopCleanup()
	cleanupDone := make(chan struct{})
	if cfg.WebUI.Enabled && store != nil && cfg.WebUI.RetentionDays > 0 {
		go func() {
			defer close(cleanupDone)
			runCleanup(cleanupCtx, store, &retentionDays, cfg.WebUI.RawEmailDir)
		}()
	} else {
		close(cleanupDone)
	}

	restarting := false
	var smtpErr error
	select {
	case <-ctx.Done():
		slog.Info("shutdown signal received")
	case <-updated:
		restarting = true
	case smtpErr = <-errCh:
		slog.Error("SMTP server error", "error", smtpErr)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	slog.Info("shutting down...")
	stopCleanup()
	dispatcher.StopQueue()
	queueCtx, queueCancel := context.WithTimeout(context.Background(), cfg.Webhook.ShutdownTimeout)
	defer queueCancel()
	queueDone := make(chan error, 1)
	go func() { queueDone <- dispatcher.Shutdown(queueCtx) }()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("SMTP server shutdown error", "error", err)
	}
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		slog.Error("HTTP server shutdown error", "error", err)
	}
	if err := <-queueDone; err != nil {
		slog.Warn("delivery queue shutdown", "error", err)
	}
	<-cleanupDone
	slog.Info("mailrelay stopped")
	// A stop signal that arrives while shutting down wins over the restart.
	if restarting && ctx.Err() == nil {
		newTrial, err := upd.Apply(cfg.WebUI.DBPath, func(path string) error { return store.Snapshot(ctx, path) })
		if ctx.Err() != nil {
			return nil // told to stop meanwhile; the next start carries on from here
		}
		if err != nil {
			// The current binary is still in place, and shows the error in the UI.
			slog.Error("update failed, restarting the current version", "error", err)
		}
		return &restartError{execPath: execPath, trial: newTrial}
	}
	if smtpErr != nil {
		return fmt.Errorf("SMTP server: %w", smtpErr)
	}
	return nil
}

func buildHandler(engine *rules.Engine, dispatcher *webhook.Dispatcher, store *storage.Store, events *webui.EventBus, rawEmailDir string) smtpserver.EmailHandler {
	return func(ctx context.Context, email *models.ParsedEmail, rawData []byte) error {
		var emailID string

		if store != nil {
			emailID = uuid.New().String()
			record := &models.EmailRecord{
				ID:           emailID,
				ReceivedAt:   time.Now().UTC(),
				EnvelopeFrom: email.EnvelopeFrom,
				EnvelopeTo:   email.EnvelopeTo,
				HeaderFrom:   email.From,
				HeaderTo:     email.To,
				Subject:      email.Subject,
				Status:       models.EmailStatusReceived,
				ParsedEmail:  email,
				AuthResult:   email.AuthResult,
			}
			if err := store.SaveEmail(ctx, record); err != nil {
				return fmt.Errorf("saving email: %w", err)
			}

			if rawEmailDir != "" && len(rawData) > 0 {
				emlPath := filepath.Join(rawEmailDir, emailID+".eml")
				if err := os.WriteFile(emlPath, rawData, 0o640); err != nil {
					slog.Error("failed to save raw email", "path", emlPath, "error", err)
				}
			}
		}

		matched := engine.Match(email)
		if len(matched) == 0 {
			slog.Info("no rules matched", "from", email.EnvelopeFrom, "subject", email.Subject)
			if store != nil {
				if err := store.UpdateEmailStatus(ctx, emailID, models.EmailStatusDropped); err != nil {
					slog.Error("failed to update email status", "id", emailID, "error", err)
				}
			}
			if events != nil {
				events.Notify()
			}
			return nil
		}

		slog.Info("rules matched",
			"count", len(matched),
			"from", email.EnvelopeFrom,
			"subject", email.Subject,
		)

		if store != nil {
			if err := dispatcher.Enqueue(ctx, store, emailID, email, matched); err != nil {
				return fmt.Errorf("enqueueing deliveries: %w", err)
			}
		} else {
			go dispatcher.Dispatch(ctx, email, matched)
		}

		if events != nil {
			events.Notify()
		}
		return nil
	}
}

func buildRejectionHandler(store *storage.Store, events *webui.EventBus, rawEmailDir string) smtpserver.RejectionHandler {
	return func(ctx context.Context, from string, to []string, authResult *models.AuthResult, rawData []byte, reason string) {
		emailID := uuid.New().String()

		// Best-effort parse to extract subject and headers.
		var parsedEmail *models.ParsedEmail
		if email, err := smtpserver.ParseEmail(bytes.NewReader(rawData)); err == nil {
			email.EnvelopeFrom = from
			email.EnvelopeTo = to
			email.AuthResult = authResult
			parsedEmail = email
		} else {
			parsedEmail = &models.ParsedEmail{
				EnvelopeFrom: from,
				EnvelopeTo:   to,
				AuthResult:   authResult,
			}
		}

		record := &models.EmailRecord{
			ID:              emailID,
			ReceivedAt:      time.Now().UTC(),
			EnvelopeFrom:    from,
			EnvelopeTo:      to,
			HeaderFrom:      parsedEmail.From,
			HeaderTo:        parsedEmail.To,
			Subject:         parsedEmail.Subject,
			Status:          models.EmailStatusRejected,
			RejectionReason: reason,
			ParsedEmail:     parsedEmail,
			AuthResult:      authResult,
		}
		if err := store.SaveEmail(ctx, record); err != nil {
			slog.Error("failed to save rejected email record", "error", err)
		}

		if rawEmailDir != "" && len(rawData) > 0 {
			emlPath := filepath.Join(rawEmailDir, emailID+".eml")
			if err := os.WriteFile(emlPath, rawData, 0o640); err != nil {
				slog.Error("failed to save raw email", "path", emlPath, "error", err)
			}
		}

		if events != nil {
			events.Notify()
		}
	}
}

func runCleanup(ctx context.Context, store *storage.Store, retentionDays *atomic.Int32, rawEmailDir string) {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			cleanupOnce(ctx, store, int(retentionDays.Load()), rawEmailDir)
		case <-ctx.Done():
			return
		}
	}
}

// cleanupOnce deletes emails older than days, along with their raw .eml files.
func cleanupOnce(ctx context.Context, store *storage.Store, days int, rawEmailDir string) {
	if days <= 0 {
		return
	}

	expiredIDs, err := store.CleanupExpired(ctx, days)
	if err != nil {
		slog.Error("cleanup failed", "error", err)
		return
	}
	if len(expiredIDs) > 0 {
		slog.Info("cleaned up old emails", "deleted", len(expiredIDs))
	}
	if rawEmailDir == "" {
		return
	}

	for _, id := range expiredIDs {
		emlPath := filepath.Join(rawEmailDir, id+".eml")
		if err := os.Remove(emlPath); err != nil && !os.IsNotExist(err) {
			slog.Error("failed to remove raw email file", "path", emlPath, "error", err)
		}
	}
}

func setupLogger(level string, out io.Writer) *slog.LevelVar {
	lv := &slog.LevelVar{}
	setLogLevel(lv, level)
	handler := slog.NewJSONHandler(out, &slog.HandlerOptions{Level: lv})
	slog.SetDefault(slog.New(handler))
	return lv
}

func setLogLevel(lv *slog.LevelVar, level string) {
	switch level {
	case "debug":
		lv.Set(slog.LevelDebug)
	case "warn":
		lv.Set(slog.LevelWarn)
	case "error":
		lv.Set(slog.LevelError)
	default:
		lv.Set(slog.LevelInfo)
	}
}

// withSecurityHeaders wraps an HTTP handler to add common security headers.
func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		// CSP is kept intentionally permissive to avoid breaking the existing UI
		// while still constraining script/style origins.
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

// routeMCP sends requests for exactly the MCP path to mcp and the rest to next.
func routeMCP(mcp, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == mcpserver.Path {
			mcp.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// maxRequestBytes is more than any form or rules import needs.
const maxRequestBytes = 10 << 20

// csrfMiddleware enforces CSRF protection on unsafe HTTP methods for the web UI.
func csrfMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secure := httpcsrf.IsSecure(r)
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			// This runs before the login check, and reading the token from a form
			// can spool the whole body to disk.
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
			// Exempt auth endpoints from CSRF checks; they already employ OAuth state.
			if strings.HasPrefix(r.URL.Path, "/auth/") {
				next.ServeHTTP(w, r)
				return
			}
			// Ensure a token exists for this client and validate it.
			httpcsrf.EnsureToken(w, r, secure)
			if !httpcsrf.Validate(r) {
				http.Error(w, "CSRF token invalid or missing", http.StatusForbidden)
				return
			}
		default:
			// For safe methods, just make sure a token is present so templates can use it.
			httpcsrf.EnsureToken(w, r, secure)
		}

		next.ServeHTTP(w, r)
	})
}

// applySettings merges saved settings into the running config.
// Only hot-reloadable fields are applied.
func applySettings(dst *models.AppConfig, src *models.AppConfig) {
	dst.LogLevel = src.LogLevel
	// arc_trusted_sealers can only be set in the config file, so keep it.
	dst.Auth.SPF = src.Auth.SPF
	dst.Auth.DKIM = src.Auth.DKIM
	dst.Auth.DMARC = src.Auth.DMARC
	dst.Retry = src.Retry
	dst.WebUI.RetentionDays = src.WebUI.RetentionDays
}
