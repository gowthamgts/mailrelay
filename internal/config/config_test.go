package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gowthamgts/mailrelay/internal/models"
)

func TestParserForFile(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{"yaml", "config.yaml", false},
		{"yml", "config.yml", false},
		{"json", "config.json", false},
		{"toml", "config.toml", false},
		{"unsupported", "config.xml", true},
		{"no extension", "config", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := parserForFile(tt.path)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if p == nil {
				t.Fatal("expected non-nil parser")
			}
		})
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     *models.AppConfig
		wantErr string
	}{
		{
			"empty config is valid",
			&models.AppConfig{},
			"",
		},
		{
			"invalid glob pattern",
			&models.AppConfig{
				SMTP: models.SMTPConfig{AllowedRecipients: []string{"[invalid"}},
			},
			"invalid allowed_recipients pattern",
		},
		{
			"valid config with webui",
			&models.AppConfig{
				WebUI: models.WebUIConfig{Enabled: true, DBPath: "test.db"},
			},
			"",
		},
		{
			"webui enabled without db_path",
			&models.AppConfig{
				WebUI: models.WebUIConfig{Enabled: true},
			},
			"webui.db_path is required",
		},
		{
			"invalid auth mode",
			&models.AppConfig{
				Auth: models.AuthConfig{
					SPF:   models.AuthModeLog,
					DKIM:  "invalid",
					DMARC: models.AuthModeOff,
				},
			},
			"invalid mode",
		},
		{
			"arc sealer wildcard",
			&models.AppConfig{Auth: models.AuthConfig{ARCTrustedSealers: []string{"*.google.com"}}},
			"auth.arc_trusted_sealers",
		},
		{
			"arc sealer address",
			&models.AppConfig{Auth: models.AuthConfig{ARCTrustedSealers: []string{"me@google.com"}}},
			"auth.arc_trusted_sealers",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.Webhook.Workers = 4
			tt.cfg.Webhook.ShutdownTimeout = 30 * time.Second
			err := validate(tt.cfg)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if got := err.Error(); !contains(got, tt.wantErr) {
				t.Errorf("error %q does not contain %q", got, tt.wantErr)
			}
		})
	}
}

func TestLoad(t *testing.T) {
	yamlContent := `
log_level: debug
smtp:
  addr: "0.0.0.0:2525"
`
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.LogLevel != "debug" {
		t.Errorf("log_level = %q, want debug", cfg.LogLevel)
	}
	if cfg.SMTP.Addr != "0.0.0.0:2525" {
		t.Errorf("smtp addr = %q, want 0.0.0.0:2525", cfg.SMTP.Addr)
	}
	if cfg.HTTP.Addr != "127.0.0.1:2623" {
		t.Errorf("default http addr = %q, want 127.0.0.1:2623", cfg.HTTP.Addr)
	}
}

func TestLoadUnsupportedExtension(t *testing.T) {
	dir := t.TempDir()
	xmlPath := filepath.Join(dir, "config.xml")
	if err := os.WriteFile(xmlPath, []byte("<config/>"), 0644); err != nil {
		t.Fatal(err)
	}

	_, err := Load(xmlPath)
	if err == nil {
		t.Fatal("expected error for unsupported extension")
	}
}

func TestLoadMissingFileUsesDefaults(t *testing.T) {
	cfg, err := Load("/nonexistent/config.yaml")
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("log_level = %q, want info", cfg.LogLevel)
	}
	if cfg.SMTP.Addr != "0.0.0.0:25" {
		t.Errorf("smtp addr = %q, want 0.0.0.0:25", cfg.SMTP.Addr)
	}
	if !cfg.WebUI.Enabled {
		t.Error("webui.enabled = false, want true")
	}
}

func TestEnvVarsOverrideFile(t *testing.T) {
	yamlContent := `
log_level: info
smtp:
  addr: "0.0.0.0:25"
`
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("MAILRELAY_LOG_LEVEL", "debug")
	t.Setenv("MAILRELAY_SMTP__ADDR", "0.0.0.0:2525")

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("log_level = %q, want debug (env override)", cfg.LogLevel)
	}
	if cfg.SMTP.Addr != "0.0.0.0:2525" {
		t.Errorf("smtp addr = %q, want 0.0.0.0:2525 (env override)", cfg.SMTP.Addr)
	}
}

func TestEnvVarsWithoutConfigFile(t *testing.T) {
	t.Setenv("MAILRELAY_LOG_LEVEL", "warn")
	t.Setenv("MAILRELAY_WEBUI__ENABLED", "true")
	t.Setenv("MAILRELAY_WEBUI__DB_PATH", "/data/mailrelay.db")
	t.Setenv("MAILRELAY_HTTP__ADDR", "0.0.0.0:9090")

	cfg, err := Load("/nonexistent/config.yaml")
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.LogLevel != "warn" {
		t.Errorf("log_level = %q, want warn", cfg.LogLevel)
	}
	if !cfg.WebUI.Enabled {
		t.Error("webui.enabled = false, want true")
	}
	if cfg.WebUI.DBPath != "/data/mailrelay.db" {
		t.Errorf("webui.db_path = %q, want /data/mailrelay.db", cfg.WebUI.DBPath)
	}
	if cfg.HTTP.Addr != "0.0.0.0:9090" {
		t.Errorf("http.addr = %q, want 0.0.0.0:9090", cfg.HTTP.Addr)
	}
}

func TestEnvKeyReplacer(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"MAILRELAY_LOG_LEVEL", "log_level"},
		{"MAILRELAY_SMTP__ADDR", "smtp.addr"},
		{"MAILRELAY_WEBUI__DB_PATH", "webui.db_path"},
		{"MAILRELAY_WEBUI__RAW_EMAIL_DIR", "webui.raw_email_dir"},
		{"MAILRELAY_RETRY__MAX_RETRIES", "retry.max_retries"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := envKeyReplacer(tt.input)
			if got != tt.want {
				t.Errorf("envKeyReplacer(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && containsSubstr(s, substr)
}

func containsSubstr(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestTLSConfigValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		smtp    models.SMTPConfig
		invalid bool
	}{
		{"disabled", models.SMTPConfig{}, false},
		{"cert only", models.SMTPConfig{TLSCert: "cert.pem"}, true},
		{"key only", models.SMTPConfig{TLSKey: "key.pem"}, true},
		{"require without cert", models.SMTPConfig{RequireTLS: true}, true},
		{"opportunistic", models.SMTPConfig{TLSCert: "cert.pem", TLSKey: "key.pem"}, false},
		{"required", models.SMTPConfig{TLSCert: "cert.pem", TLSKey: "key.pem", RequireTLS: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validate(&models.AppConfig{SMTP: tc.smtp, Webhook: models.WebhookPolicy{Workers: 1, ShutdownTimeout: time.Second}}); (err != nil) != tc.invalid {
				t.Fatalf("validate = %v, invalid = %v", err, tc.invalid)
			}
		})
	}
}

func TestQueueConfig(t *testing.T) {
	for _, tc := range []struct {
		name, workers, timeout string
		valid                  bool
	}{
		{"defaults", "4", "30s", true},
		{"overrides", "2", "5s", true},
		{"zero workers", "0", "30s", false},
		{"negative workers", "-1", "30s", false},
		{"zero timeout", "4", "0s", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MAILRELAY_WEBHOOK__WORKERS", tc.workers)
			t.Setenv("MAILRELAY_WEBHOOK__SHUTDOWN_TIMEOUT", tc.timeout)
			cfg, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
			if (err == nil) != tc.valid {
				t.Fatalf("config=%+v, error=%v", cfg, err)
			}
		})
	}
}

func TestLoad_MCP(t *testing.T) {
	long, other := strings.Repeat("a", 32), strings.Repeat("b", 32)
	for name, tc := range map[string]struct{ yaml, wantErr string }{
		"disabled":          {"mcp: {enabled: false}", ""},
		"read only":         {"mcp: {enabled: true, read_token: " + long + "}", ""},
		"both":              {"mcp: {enabled: true, read_token: " + long + ", write_token: " + other + "}", ""},
		"no token":          {"mcp: {enabled: true}", "requires mcp.read_token or mcp.write_token"},
		"short":             {"mcp: {enabled: true, write_token: secret}", "at least 32"},
		"spaces":            {"mcp: {enabled: true, read_token: '" + long + " x'}", "without spaces"},
		"same":              {"mcp: {enabled: true, read_token: " + long + ", write_token: " + long + "}", "must be different"},
		"without the webui": {"webui: {enabled: false}\nmcp: {enabled: true, read_token: " + long + "}", "requires webui.enabled"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// Saved settings are stored as JSON and must not include the tokens.
			data, _ := json.Marshal(cfg)
			if strings.Contains(string(data), long) {
				t.Error("token in JSON")
			}
		})
	}

	t.Run("env", func(t *testing.T) {
		t.Setenv("MAILRELAY_MCP__ENABLED", "true")
		t.Setenv("MAILRELAY_MCP__WRITE_TOKEN", other)
		cfg, err := Load("missing.yaml")
		if err != nil || !cfg.MCP.Enabled || cfg.MCP.WriteToken != other {
			t.Errorf("cfg = %+v, err = %v", cfg, err)
		}
	})
}

func TestLoad_ARCTrustedSealers(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("auth:\n  arc_trusted_sealers: [\" Google.com. \", messagingengine.com]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Auth.ARCTrustedSealers; !slices.Equal(got, []string{"google.com", "messagingengine.com"}) {
		t.Errorf("ARCTrustedSealers = %q", got)
	}
}

func TestLoad_Updates(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	cfg, err := Load(missing)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Updates.Enabled {
		t.Error("updates should be on by default")
	}
	t.Setenv("MAILRELAY_UPDATES__ENABLED", "false")
	if cfg, err = Load(missing); err != nil || cfg.Updates.Enabled {
		t.Errorf("updates not turned off by the environment: %+v, %v", cfg, err)
	}
}
