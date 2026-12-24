package smtp

import "testing"

func TestParseHeaderFromDomain(t *testing.T) {
	tests := []struct {
		name string
		raw  []byte
		want string
	}{
		{
			name: "simple address",
			raw:  []byte("From: user@example.com\r\nSubject: Test\r\n\r\nBody"),
			want: "example.com",
		},
		{
			name: "display name",
			raw:  []byte("From: Alice <alice@alice.example.com>\r\nSubject: Test\r\n\r\nBody"),
			want: "alice.example.com",
		},
		{
			name: "no from header",
			raw:  []byte("Subject: Test\r\n\r\nBody"),
			want: "",
		},
		{
			name: "uppercase domain",
			raw:  []byte("From: user@EXAMPLE.COM\r\nSubject: Test\r\n\r\nBody"),
			want: "example.com",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseHeaderFromDomain(tt.raw)
			if got != tt.want {
				t.Errorf("parseHeaderFromDomain() = %q, want %q", got, tt.want)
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
