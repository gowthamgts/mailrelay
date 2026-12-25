package smtp

import (
	"bytes"
	"context"
	"net"
	"testing"

	"github.com/gowthamgts/mailrelay/internal/models"
)

func TestHeaderFromDomain(t *testing.T) {
	tests := []struct {
		name    string
		headers string
		want    string
		wantErr bool
	}{
		{"simple address", "From: user@example.com", "example.com", false},
		{"display name", "From: Alice <alice@alice.example.com>", "alice.example.com", false},
		{"no from header", "Subject: Test", "", false},
		{"uppercase domain", "From: user@EXAMPLE.COM", "example.com", false},
		{"charset unknown to net/mail", "From: =?windows-1252?q?CEO?= <ceo@victim.example>", "victim.example", false},
		{"malformed display name", "From: CEO [x] <ceo@victim.example>", "victim.example", false},
		{"address as display name", "From: a@evil.example <ceo@victim.example>", "victim.example", false},
		{"@ in local part", `From: "a@evil.example"@victim.example`, "victim.example", false},
		{"two addresses, one domain", "From: a@example.com, b@example.com", "example.com", false},
		{"two domains", "From: a@evil.example, ceo@victim.example", "", true},
		{"two headers", "From: ceo@victim.example\r\nFrom: a@evil.example", "", true},
		{"no address", "From: The CEO", "", true},
		{"empty", "From: ", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := []byte(tt.headers + "\r\n\r\nBody")
			got, err := headerFromDomain(raw)
			if got != tt.want || (err != nil) != tt.wantErr {
				t.Errorf("headerFromDomain() = %q, %v, want %q, error %v", got, err, tt.want, tt.wantErr)
			}
			// DMARC must be about the sender that rules and webhooks see.
			email, parseErr := ParseEmail(bytes.NewReader(raw))
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			if err == nil && addressDomain(email.From) != got {
				t.Errorf("checked %q, but the email is from %q", got, email.From)
			}
		})
	}
}

// TestVerifyAuth_DMARCSpoofing sends mail that passes SPF for the attacker's own
// domain, which must never count as a DMARC pass for someone else's.
func TestVerifyAuth_DMARCSpoofing(t *testing.T) {
	const policy = "v=DMARC1; p=reject"
	records := map[string]string{
		"_dmarc.victim.example": policy,
		"_dmarc.victim.co.uk":   policy,
		"_dmarc.evil.example":   policy,
		"_dmarc.attacker.co.uk": policy,
	}
	origDMARC, origARC := dmarcLookupTXT, arcLookupTXT
	t.Cleanup(func() { dmarcLookupTXT, arcLookupTXT = origDMARC, origARC })
	dmarcLookupTXT = func(name string) ([]string, error) {
		if r, ok := records[name]; ok {
			return []string{r}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}

	tests := []struct {
		name     string
		envelope string // the preserved SPF pass is for this address
		from     string
		want     models.AuthCheckResult
	}{
		{"own domain", "a@evil.example", "a@evil.example", models.AuthPass},
		{"own subdomain", "a@mail.evil.example", "a@evil.example", models.AuthPass},
		{"other domain", "a@evil.example", "ceo@victim.example", models.AuthFail},
		{"unparseable display name", "a@evil.example", "CEO [x] <ceo@victim.example>", models.AuthFail},
		{"unknown charset", "a@evil.example", "=?windows-1252?q?CEO?= <ceo@victim.example>", models.AuthFail},
		{"no usable address", "a@evil.example", "ceo at victim.example", models.AuthFail},
		{"shared public suffix", "a@attacker.co.uk", "ceo@victim.co.uk", models.AuthFail},
		{"subdomain without a record", "a@evil.example", "ceo@hr.victim.example", models.AuthFail},
		{"domain without a policy", "a@evil.example", "a@nopolicy.example", models.AuthNone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// A trusted sealer vouches for SPF, which saves a real SPF lookup. It
			// says nothing about DMARC, so that is checked live.
			tb := newARCTestbed(t, "sealer.example")
			arcLookupTXT = tb.lookup
			m := &arcMsg{from: tt.from, subject: "hi", body: "hi\r\n"}
			tb.seal(m, "sealer.example", "spf=pass smtp.mailfrom="+tt.envelope, "")
			cfg := models.AuthConfig{SPF: models.AuthModeEnforce, DMARC: models.AuthModeEnforce, ARCTrustedSealers: []string{"sealer.example"}}
			got, err := VerifyAuth(context.Background(), cfg, &net.TCPAddr{IP: net.IPv4(203, 0, 113, 10)}, tt.envelope, m.bytes())
			if got.SPF != models.AuthPass {
				t.Fatalf("SPF = %q, want pass", got.SPF)
			}
			if got.DMARC != tt.want {
				t.Errorf("DMARC = %q, want %q", got.DMARC, tt.want)
			}
			if rejected := err != nil; rejected != (tt.want == models.AuthFail) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestOrgDomain(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"example.com", "example.com"},
		{"mail.example.com", "example.com"},
		{"sub.mail.example.com", "example.com"},
		{"example.co.uk", "example.co.uk"},
		{"mail.example.co.uk", "example.co.uk"},
		{"co.uk", "co.uk"},
		{"Mail.Example.COM.", "example.com"},
		{"com", "com"},
		{"", ""},
	}
	for _, tt := range tests {
		got := orgDomain(tt.input)
		if got != tt.want {
			t.Errorf("orgDomain(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestDomainAligns(t *testing.T) {
	tests := []struct {
		check   string
		from    string
		relaxed bool
		want    bool
	}{
		// Exact match always passes.
		{"example.com", "example.com", false, true},
		{"example.com", "example.com", true, true},
		// Relaxed: subdomain of from-domain passes.
		{"mail.example.com", "example.com", true, true},
		{"sub.mail.example.com", "example.com", true, true},
		// Strict: subdomain of from-domain fails.
		{"mail.example.com", "example.com", false, false},
		// Different domains always fail.
		{"other.com", "example.com", false, false},
		{"other.com", "example.com", true, false},
		// A shared public suffix is not a shared organization.
		{"attacker.co.uk", "victim.co.uk", true, false},
		{"mail.victim.co.uk", "victim.co.uk", true, true},
		// Case-insensitive.
		{"EXAMPLE.COM", "example.com", false, true},
		{"Mail.Example.COM", "example.com", true, true},
	}
	for _, tt := range tests {
		got := domainAligns(tt.check, tt.from, tt.relaxed)
		if got != tt.want {
			t.Errorf("domainAligns(%q, %q, relaxed=%v) = %v, want %v",
				tt.check, tt.from, tt.relaxed, got, tt.want)
		}
	}
}
