package smtp

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path"
	"strings"
	"sync"
	"time"

	gosmtp "github.com/emersion/go-smtp"
	"github.com/gowthamgts/mailrelay/internal/metrics"
	"github.com/gowthamgts/mailrelay/internal/models"
)

// EmailHandler is called for each successfully received email.
// rawData contains the original RFC 5322 message bytes. It must persist work
// without waiting for network deliveries; an error returns a temporary SMTP failure.
type EmailHandler func(ctx context.Context, email *models.ParsedEmail, rawData []byte) error

// RejectionHandler is called when an email is rejected at the SMTP level
// (e.g. SPF/DKIM/DMARC enforcement failure). It allows the rejection to be
// recorded before the 550 error is returned to the sender.
type RejectionHandler func(ctx context.Context, from string, to []string, authResult *models.AuthResult, rawData []byte, reason string)

// Server wraps go-smtp to accept inbound email.
type Server struct {
	smtp             *gosmtp.Server
	cfg              models.SMTPConfig
	authMu           sync.RWMutex
	authCfg          models.AuthConfig
	handler          EmailHandler
	rejectionHandler RejectionHandler

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewServer creates a new SMTP server with a base context for handler lifecycle.
func NewServer(ctx context.Context, cfg models.SMTPConfig, authCfg models.AuthConfig, handler EmailHandler) *Server {
	handlerCtx, cancel := context.WithCancel(ctx)
	s := &Server{
		cfg:     cfg,
		authCfg: authCfg,
		handler: handler,
		ctx:     handlerCtx,
		cancel:  cancel,
	}

	srv := gosmtp.NewServer(s)
	srv.Addr = cfg.Addr
	srv.Domain = cfg.Domain
	srv.MaxMessageBytes = cfg.MaxMessageBytes
	srv.MaxRecipients = cfg.MaxRecipients
	srv.ReadTimeout = cfg.ReadTimeout
	srv.WriteTimeout = cfg.WriteTimeout
	srv.AllowInsecureAuth = true

	s.smtp = srv
	return s
}

// ListenAndServe starts the SMTP server.
func (s *Server) ListenAndServe() error {
	l, err := s.Listen()
	if err != nil {
		return err
	}
	return s.Serve(l)
}

// Listen loads the TLS configuration and opens the port, so that startup
// problems show before any mail is accepted. Pass the listener to Serve.
func (s *Server) Listen() (net.Listener, error) {
	if err := s.configureTLS(); err != nil {
		return nil, err
	}
	return net.Listen("tcp", s.cfg.Addr)
}

// Serve accepts connections on l until the server is shut down.
func (s *Server) Serve(l net.Listener) error {
	slog.Info("SMTP server starting", "addr", s.cfg.Addr, "domain", s.cfg.Domain)
	return s.smtp.Serve(l)
}

// Shutdown gracefully shuts down the SMTP server: stops accepting new
// connections, cancels the handler context, waits for in-flight handlers
// to finish, then closes the underlying server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.cancel()

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		slog.Info("all in-flight email handlers finished")
	case <-ctx.Done():
		slog.Warn("timed out waiting for in-flight email handlers")
	}

	return s.smtp.Shutdown(ctx)
}

// NewSession implements the go-smtp Backend interface.
func (s *Server) NewSession(c *gosmtp.Conn) (gosmtp.Session, error) {
	_, encrypted := c.TLSConnectionState()
	// STARTTLS replaces the backend session on the same TCP connection.
	if !encrypted {
		metrics.SMTPConnectionsTotal.Inc()
	}
	transport := "plaintext"
	if encrypted {
		transport = "tls"
	}
	metrics.SMTPSessionsTotal.WithLabelValues(transport).Inc()
	return &session{
		server:     s,
		tls:        encrypted,
		remoteAddr: c.Conn().RemoteAddr(),
		conn:       c,
	}, nil
}

type session struct {
	tls        bool
	server     *Server
	remoteAddr net.Addr
	conn       *gosmtp.Conn
	from       string
	to         []string
}

func (s *session) Reset() {
	s.from = ""
	s.to = nil
}

func (s *session) Logout() error {
	return nil
}

func (s *session) Mail(from string, opts *gosmtp.MailOptions) error {
	if s.server.cfg.RequireTLS && !s.tls {
		return &gosmtp.SMTPError{
			Code:         530,
			EnhancedCode: gosmtp.EnhancedCode{5, 7, 0},
			Message:      "Must issue STARTTLS first",
		}
	}
	s.from = from
	return nil
}

func (s *session) Rcpt(to string, opts *gosmtp.RcptOptions) error {
	if len(s.server.cfg.AllowedRecipients) > 0 {
		if !matchRecipient(to, s.server.cfg.AllowedRecipients) {
			slog.Warn("rejected recipient", "to", to)
			metrics.SMTPRecipientsRejectedTotal.Inc()
			return &gosmtp.SMTPError{
				Code:         550,
				EnhancedCode: gosmtp.EnhancedCode{5, 7, 1},
				Message:      "Recipient not allowed",
			}
		}
	}
	s.to = append(s.to, to)
	return nil
}

const (
	maxHeaderBytes  = 512 << 10
	maxHeaderFields = 2000
)

// checkHeaderSize limits the header, separately from the message, because
// checking signatures takes time that grows with both its size and field count.
func checkHeaderSize(raw []byte) error {
	size, fields := 0, 0
	for rest := raw; len(rest) > 0; {
		line, next := cutLine(rest)
		if len(line) == 0 {
			break
		}
		if line[0] != ' ' && line[0] != '\t' {
			fields++
		}
		size += len(rest) - len(next)
		if size > maxHeaderBytes || fields > maxHeaderFields {
			return errors.New("headers too large")
		}
		rest = next
	}
	return nil
}

func (s *session) Data(r io.Reader) error {
	start := time.Now()

	rawData, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("reading email data: %w", err)
	}

	metrics.SMTPEmailSizeBytes.Observe(float64(len(rawData)))

	if err := checkHeaderSize(rawData); err != nil {
		slog.Warn("rejected email", "error", err, "from", s.from)
		metrics.SMTPEmailErrors.WithLabelValues("header_size").Inc()
		return &gosmtp.SMTPError{Code: 552, EnhancedCode: gosmtp.EnhancedCode{5, 3, 4}, Message: "Message headers too large"}
	}

	authResult, err := VerifyAuth(context.Background(), s.server.getAuthConfig(), s.remoteAddr, s.conn.Hostname(), s.from, rawData)
	authResult.TLS = s.tls
	if errors.Is(err, errAuthUndecided) {
		// Not recorded as rejected: the sender will try again.
		slog.Warn("auth check undecided, asking the sender to retry", "error", err, "from", s.from)
		metrics.SMTPEmailErrors.WithLabelValues("auth_dns").Inc()
		return &gosmtp.SMTPError{
			Code:         451,
			EnhancedCode: gosmtp.EnhancedCode{4, 4, 3},
			Message:      "Temporary DNS failure while authenticating the sender, try again later",
		}
	}
	if err != nil {
		slog.Error("auth check enforcement failure", "error", err, "from", s.from)
		metrics.SMTPEmailErrors.WithLabelValues("auth").Inc()
		if s.server.rejectionHandler != nil {
			reason := err.Error()
			var rejected *rejection
			if errors.As(err, &rejected) {
				reason = rejected.reason
			}
			s.server.rejectionHandler(s.server.ctx, s.from, s.to, authResult, rawData, reason)
		}
		return &gosmtp.SMTPError{
			Code:         550,
			EnhancedCode: gosmtp.EnhancedCode{5, 7, 1},
			Message:      err.Error(),
		}
	}

	email, err := ParseEmail(bytes.NewReader(rawData))
	if err != nil {
		slog.Error("failed to parse email", "error", err)
		metrics.SMTPEmailErrors.WithLabelValues("parse").Inc()
		return &gosmtp.SMTPError{
			Code:         550,
			EnhancedCode: gosmtp.EnhancedCode{5, 6, 0},
			Message:      "Failed to parse email",
		}
	}

	email.EnvelopeFrom = s.from
	email.EnvelopeTo = s.to
	email.AuthResult = authResult

	slog.Info("email received",
		"from", s.from,
		"to", s.to,
		"subject", email.Subject,
		"spf", authResult.SPF,
		"dkim", authResult.DKIM,
		"dmarc", authResult.DMARC,
	)

	// Persist acceptance before replying 250; handlers enqueue network work.
	s.server.wg.Add(1)
	defer s.server.wg.Done()
	if err := s.server.handler(s.server.ctx, email, rawData); err != nil {
		slog.Error("failed to persist accepted email", "error", err)
		return &gosmtp.SMTPError{Code: 451, EnhancedCode: gosmtp.EnhancedCode{4, 3, 0}, Message: "Unable to queue email; try again later"}
	}

	metrics.SMTPEmailsReceivedTotal.Inc()
	metrics.SMTPEmailProcessingDuration.Observe(time.Since(start).Seconds())

	return nil
}

// SetRejectionHandler sets a callback invoked when an email is rejected at
// the SMTP level (auth failure). The handler runs synchronously before the
// 550 error is returned to the sender.
func (s *Server) SetRejectionHandler(h RejectionHandler) {
	s.rejectionHandler = h
}

// SetAuthConfig hot-reloads the authentication configuration.
func (s *Server) SetAuthConfig(cfg models.AuthConfig) {
	s.authMu.Lock()
	s.authCfg = cfg
	s.authMu.Unlock()
}

func (s *Server) getAuthConfig() models.AuthConfig {
	s.authMu.RLock()
	defer s.authMu.RUnlock()
	return s.authCfg
}

// matchRecipient checks if a recipient matches any allowed pattern.
func matchRecipient(recipient string, patterns []string) bool {
	recipient = strings.ToLower(recipient)
	for _, pattern := range patterns {
		matched, err := path.Match(strings.ToLower(pattern), recipient)
		if err == nil && matched {
			return true
		}
	}
	return false
}

// configureTLS validates the initial pair before listening. Reading the pair for
// every handshake also follows renewed certificates through ACME symlinks.
func (s *Server) configureTLS() error {
	if (s.cfg.TLSCert == "") != (s.cfg.TLSKey == "") {
		return fmt.Errorf("smtp.tls_cert and smtp.tls_key must be set together")
	}
	if s.cfg.TLSCert == "" {
		if s.cfg.RequireTLS {
			return fmt.Errorf("smtp.require_tls requires a TLS certificate and key")
		}
		return nil
	}
	load := func() (*tls.Certificate, error) {
		cert, err := tls.LoadX509KeyPair(s.cfg.TLSCert, s.cfg.TLSKey)
		if err != nil {
			return nil, fmt.Errorf("loading SMTP TLS certificate: %w", err)
		}
		return &cert, nil
	}
	if _, err := load(); err != nil {
		return err
	}
	s.smtp.TLSConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return load()
		},
	}
	return nil
}
