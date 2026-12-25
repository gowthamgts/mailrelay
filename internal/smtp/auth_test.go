package smtp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/gowthamgts/mailrelay/internal/models"
)

func TestAuthorDomain(t *testing.T) {
	tests := []struct {
		name, header string
		want         string // "" means an error
	}{
		{"simple address", "From: user@example.com\r\n", "example.com"},
		{"display name", "From: Alice <alice@alice.example.com>\r\n", "alice.example.com"},
		{"uppercase", "FROM: user@EXAMPLE.COM\r\n", "example.com"},
		{"folded", "From: Alice\r\n <alice@example.com>\r\n", "example.com"},
		{"unquoted colon in name", "From: Bank: Alerts <a@example.com>\r\n", "example.com"},
		{"unknown charset in name", "From: =?x-foo?Q?a?= <a@example.com>\r\n", "example.com"},
		{"quoted at sign", "From: \"a@evil.example\"@example.com\r\n", "example.com"},
		{"several addresses at one domain", "From: a@example.com, b@example.com\r\n", "example.com"},
		{"underscore", "From: a@my_host.example.com\r\n", "my_host.example.com"},
		{"internationalized", "From: a@b\u00fccher.example\r\n", "xn--bcher-kva.example"},
		{"trailing dot", "From: <a@example.com.>\r\n", "example.com"},
		{"many trailing dots", "From: <a@example.com...>\r\n", ""},
		{"missing", "", ""},
		{"empty", "From:\r\n", ""},
		{"no address", "From: Alice\r\n", ""},
		{"two headers", "From: a@example.com\r\nFrom: b@example.com\r\n", ""},
		{"addresses at different domains", "From: a@example.com, b@example.org\r\n", ""},
		{"different domains, one malformed", "From: Bank: Alerts <a@evil.example>, ceo@example.com\r\n", ""},
		{"address literal", "From: a@[192.0.2.1]\r\n", ""},
		{"invalid character", "From: a@example.com!\r\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := tt.header + "Subject: Test\r\n\r\nBody"
			got, err := authorDomain([]byte(raw))
			if got != tt.want || (err != nil) != (tt.want == "") {
				t.Errorf("authorDomain() = %q, %v, want %q", got, err, tt.want)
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
		{"Sub.Mail.Example.com.", "example.com"},
		{"mail.example.co.uk", "example.co.uk"},
		{"mail.example.co.in", "example.co.in"},
		{"alerts.example.bank.in", "example.bank.in"},
		{"user.github.io", "user.github.io"},
		{"co.uk", "co.uk"},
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
		{"evil.co.uk", "victim.co.uk", true, false},
		{"evil.github.io", "victim.github.io", true, false},
		{"co.uk", "victim.co.uk", true, false},
		{"ban\u212a.example", "bank.example", true, false}, // the Kelvin sign lowercases to k
		{"", "", true, false},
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

func TestLookupDMARC(t *testing.T) {
	temp := &net.DNSError{Err: "server misbehaving", IsTemporary: true}
	records := map[string][]string{
		"_dmarc.example.com":        {"v=DMARC1; p=Reject; aspf=s; rf=bogus; junk"},
		"_dmarc.own.example.com":    {"unrelated", "v = DMARC1 ;p=none;adkim=s"},
		"_dmarc.two.example.com":    {"v=DMARC1; p=none", "v=DMARC1; p=reject"},
		"_dmarc.other.example.com":  {"v=spf1 -all"},
		"_dmarc.newer.example.org":  {"v=DMARC10; p=none"},
		"_dmarc.example.co.uk":      {"v=DMARC1; p=reject"},
		"_dmarc.broken.example.com": nil,
	}
	lookup := func(_ context.Context, name string) ([]string, error) {
		txts, ok := records[name]
		switch {
		case ok && txts == nil:
			return nil, temp
		case ok:
			return txts, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	org := &dmarcRecord{strictSPF: true}
	tests := []struct {
		domain  string
		want    *dmarcRecord
		wantErr bool
	}{
		{"example.com", org, false},
		{"missing.example.com", org, false},
		{"other.example.com", org, false},
		{"own.example.com", &dmarcRecord{strictDKIM: true}, false},
		{"two.example.com", nil, false},
		{"mail.example.co.uk", &dmarcRecord{}, false},
		{"newer.example.org", nil, false},
		{"none.example", nil, false},
		{"broken.example.com", nil, true},
	}
	for _, tt := range tests {
		got, err := lookupDMARC(context.Background(), tt.domain, lookup)
		if (err != nil) != tt.wantErr || (got == nil) != (tt.want == nil) || (got != nil && *got != *tt.want) {
			t.Errorf("lookupDMARC(%q) = %+v, %v, want %+v", tt.domain, got, err, tt.want)
		}
	}
}

// fakeDNS makes the default resolver, which the SPF, DKIM and DMARC libraries
// all use, answer TXT queries from records and nothing else. The value "SERVFAIL"
// makes a lookup fail temporarily.
func fakeDNS(t testing.TB, records map[string]string) {
	t.Helper()
	preferGo, dial := net.DefaultResolver.PreferGo, net.DefaultResolver.Dial
	t.Cleanup(func() { net.DefaultResolver.PreferGo, net.DefaultResolver.Dial = preferGo, dial })
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe() // not a PacketConn, so messages are length-prefixed
		go func() {
			defer server.Close()
			for {
				var size uint16
				if binary.Read(server, binary.BigEndian, &size) != nil {
					return
				}
				query := make([]byte, size)
				if _, err := io.ReadFull(server, query); err != nil {
					return
				}
				reply := dnsReply(query, records)
				if _, err := server.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...)); err != nil {
					return
				}
			}
		}()
		return client, nil
	}
}

func dnsReply(query []byte, records map[string]string) []byte {
	var labels []string
	end := 12
	for query[end] != 0 {
		n := int(query[end])
		labels = append(labels, string(query[end+1:end+1+n]))
		end += n + 1
	}
	end += 5 // root label, type and class
	const typeTXT = 16
	txt, ok := records[strings.ToLower(strings.Join(labels, "."))]
	ok = ok && binary.BigEndian.Uint16(query[end-4:]) == typeTXT

	flags, answers := uint16(0x8183), uint16(0) // NXDOMAIN
	switch {
	case ok && txt == "SERVFAIL":
		flags, ok = 0x8182, false
	case ok:
		flags, answers = 0x8180, 1
	}
	reply := append([]byte{}, query[:2]...)
	for _, v := range []uint16{flags, 1, answers, 0, 0} {
		reply = binary.BigEndian.AppendUint16(reply, v)
	}
	reply = append(reply, query[12:end]...)
	if ok {
		reply = append(reply, 0xc0, 12, 0, typeTXT, 0, 1, 0, 0, 0, 60) // name, type, class, TTL
		reply = binary.BigEndian.AppendUint16(reply, uint16(len(txt)+1))
		reply = append(append(reply, byte(len(txt))), txt...)
	}
	return reply
}

// authTestbed signs messages and publishes DNS records for TestVerifyAuth.
type authTestbed struct {
	t   testing.TB
	key ed25519.PrivateKey
}

const (
	goodSPF = "v=spf1 ip4:203.0.113.10 -all" // the address the tests connect from
	badSPF  = "v=spf1 -all"
	policy  = "v=DMARC1; p=reject"
)

func newAuthTestbed(t testing.TB) *authTestbed {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyRecord := "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)
	fakeDNS(t, map[string]string{
		"sender.example":                     badSPF,
		"_dmarc.sender.example":              policy,
		"sel._domainkey.sender.example":      keyRecord,
		"direct.example":                     goodSPF,
		"_dmarc.direct.example":              policy,
		"macro.example":                      "v=spf1 redirect=_spf.%{h}",
		"_spf.mx.host.example":               goodSPF,
		"_dmarc.macro.example":               policy,
		"nodmarc.example":                    badSPF,
		"sel._domainkey.nodmarc.example":     keyRecord,
		"strict.example":                     goodSPF,
		"mail.strict.example":                goodSPF,
		"sel._domainkey.mail.strict.example": keyRecord,
		"_dmarc.strict.example":              policy + "; aspf=s; adkim=s",
		"xn--bcher-kva.example":              goodSPF,
		"_dmarc.xn--bcher-kva.example":       policy,
		"evil.example":                       goodSPF,
		"sel._domainkey.evil.example":        keyRecord,
		"evil.co.uk":                         goodSPF,
		"sel._domainkey.evil.co.uk":          keyRecord,
		"_dmarc.victim.co.uk":                policy,
		"nokeydns.example":                   badSPF,
		"_dmarc.nokeydns.example":            policy,
		"sel._domainkey.nokeydns.example":    "SERVFAIL",
		"nospfdns.example":                   "SERVFAIL",
		"_dmarc.nospfdns.example":            policy,
		"nopolicydns.example":                badSPF,
		"_dmarc.nopolicydns.example":         "SERVFAIL",
	})
	return &authTestbed{t, key}
}

func plainMessage(from string) []byte {
	return []byte("From: " + from + "\r\nSubject: hello\r\n\r\nbody\r\n")
}

func (tb *authTestbed) signed(from, signer string) []byte {
	tb.t.Helper()
	var b bytes.Buffer
	if err := dkim.Sign(&b, bytes.NewReader(plainMessage(from)), &dkim.SignOptions{Domain: signer, Selector: "sel", Signer: tb.key}); err != nil {
		tb.t.Fatal(err)
	}
	return b.Bytes()
}

func modified(raw []byte) []byte { return append(bytes.Clone(raw), "footer\r\n"...) }

const (
	authOff     = models.AuthModeOff
	authLog     = models.AuthModeLog
	authEnforce = models.AuthModeEnforce
)

type authCase struct {
	name             string
	raw              []byte
	helo, from       string
	spf, dkim, dmarc models.AuthMode
	want             string // SPF, DKIM and DMARC results
	wantErr          string // "" means accepted
}

func runAuthCases(t *testing.T, tests []authCase) {
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := models.AuthConfig{SPF: tt.spf, DKIM: tt.dkim, DMARC: tt.dmarc}
			got, err := VerifyAuth(context.Background(), cfg, &net.TCPAddr{IP: net.IPv4(203, 0, 113, 10)}, tt.helo, tt.from, tt.raw)
			if tt.wantErr == "" && err != nil {
				t.Errorf("err = %v, want none", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %v, want %q", err, tt.wantErr)
			}
			if s := string(got.SPF + " " + got.DKIM + " " + got.DMARC); s != tt.want {
				t.Errorf("got %q, want %q", s, tt.want)
			}
		})
	}
}

// TestVerifyAuth_Enforce checks that DMARC decides: an SPF or DKIM failure
// rejects an email only if DMARC doesn't pass.
func TestVerifyAuth_Enforce(t *testing.T) {
	tb := newAuthTestbed(t)
	intact := tb.signed("a@sender.example", "sender.example")
	changed := modified(intact)
	runAuthCases(t, []authCase{
		{"forwarded with DKIM intact", intact, "", "a@sender.example", authEnforce, authEnforce, authEnforce, "fail pass pass", ""},
		{"DMARC and DKIM only logged", intact, "", "a@sender.example", authEnforce, authLog, authLog, "fail pass pass", ""},
		{"bounce address on another domain", intact, "", "b@nodmarc.example", authEnforce, authEnforce, authEnforce, "fail pass pass", ""},
		{"broken DKIM but SPF aligned", modified(tb.signed("a@direct.example", "sender.example")), "", "a@direct.example", authEnforce, authEnforce, authEnforce, "pass fail pass", ""},
		{"DMARC off", intact, "", "a@sender.example", authEnforce, authLog, authOff, "fail pass none", "SPF check failed"},
		{"DKIM off", intact, "", "a@sender.example", authEnforce, authOff, authLog, "fail none fail", "SPF check failed"},
		{"modified after signing", changed, "", "a@sender.example", authEnforce, authLog, authLog, "fail fail fail", "SPF check failed"},
		{"signed by an unrelated domain", tb.signed("a@sender.example", "evil.example"), "", "a@sender.example", authEnforce, authLog, authLog, "fail pass fail", "SPF check failed"},
		{"no DMARC record", tb.signed("a@nodmarc.example", "nodmarc.example"), "", "a@nodmarc.example", authEnforce, authLog, authLog, "fail pass none", "SPF check failed"},
		{"everything only logged", changed, "", "a@sender.example", authLog, authLog, authLog, "fail fail fail", ""},
		{"DMARC enforced alone", changed, "", "a@sender.example", authLog, authLog, authEnforce, "fail fail fail", "DMARC check failed"},
		{"DKIM enforced alone", changed, "", "a@sender.example", authLog, authEnforce, authLog, "fail fail fail", "DKIM check failed"},
		{"bounce authenticated by HELO", plainMessage("postmaster@direct.example"), "direct.example", "", authEnforce, authEnforce, authEnforce, "pass none pass", ""},
		{"SPF macro for the HELO name", plainMessage("a@macro.example"), "mx.host.example", "a@macro.example", authEnforce, authEnforce, authEnforce, "pass none pass", ""},
		{"bounce with someone else's HELO", plainMessage("postmaster@direct.example"), "sender.example", "", authEnforce, authEnforce, authEnforce, "fail none fail", "SPF check failed"},
		{"bounce with an address literal HELO", plainMessage("postmaster@direct.example"), "[203.0.113.10]", "", authEnforce, authEnforce, authEnforce, "none none fail", "DMARC check failed"},
	})
}

// TestVerifyAuth_Spoofing sends mail from an attacker's own domain, which passes
// SPF and can pass DKIM, with someone else in the From header.
func TestVerifyAuth_Spoofing(t *testing.T) {
	tb := newAuthTestbed(t)
	const sender = "a@evil.example"
	tests := []authCase{
		{name: "plain", raw: plainMessage("ceo@sender.example")},
		{name: "From that only the lenient parser reads", raw: plainMessage("Bank: Alerts <ceo@sender.example>")},
		{name: "unknown charset", raw: plainMessage("=?x-foo?Q?a?= <ceo@sender.example>")},
		{name: "quoted at sign", raw: plainMessage("\"a@evil.example\"@sender.example")},
		{name: "made-up subdomain", raw: plainMessage("ceo@pay.sender.example")},
		{name: "several addresses", raw: plainMessage(sender + ", ceo@sender.example")},
		{name: "two From headers", raw: append([]byte("From: ceo@sender.example\r\n"), tb.signed(sender, "evil.example")...)},
		{name: "no From header", raw: []byte("Subject: hello\r\n\r\nbody\r\n")},
		{name: "same public suffix over SPF", raw: plainMessage("ceo@victim.co.uk"), from: "a@evil.co.uk"},
		{name: "same public suffix over DKIM", raw: tb.signed("ceo@victim.co.uk", "evil.co.uk")},
		{name: "empty envelope sender", raw: plainMessage("ceo@sender.example"), helo: "evil.example", from: "<>"},
		{name: "quoted at sign in the envelope", raw: plainMessage("ceo@evil.example.sender.example"), from: "\"x@sender.example\"@evil.example"},
	}
	for i := range tests {
		tt := &tests[i]
		switch tt.from {
		case "":
			tt.from = sender
		case "<>":
			tt.from = ""
		}
		tt.spf, tt.dkim, tt.dmarc = authEnforce, authEnforce, authEnforce
		tt.want, tt.wantErr = "pass none fail", "DMARC check failed"
		if bytes.Contains(tt.raw, []byte("DKIM-Signature")) {
			tt.want = "pass pass fail"
		}
	}
	runAuthCases(t, tests)
}

// TestVerifyAuth_DNSFailure checks that mail is neither accepted nor
// permanently rejected when DNS failures leave an enforced check open.
func TestVerifyAuth_DNSFailure(t *testing.T) {
	tb := newAuthTestbed(t)
	const undecided = "temporary DNS failure"
	noKey := tb.signed("a@nokeydns.example", "nokeydns.example")
	noPolicy := tb.signed("a@nopolicydns.example", "evil.example")
	runAuthCases(t, []authCase{
		{"DKIM key", noKey, "", "a@nokeydns.example", authEnforce, authEnforce, authEnforce, "fail none none", undecided},
		{"DKIM key, only SPF enforced", noKey, "", "a@nokeydns.example", authEnforce, authLog, authLog, "fail none none", undecided},
		{"DKIM key, only DKIM enforced", noKey, "", "a@nokeydns.example", authOff, authEnforce, authOff, "none none none", undecided},
		{"DKIM key, only logged", noKey, "", "a@nokeydns.example", authLog, authLog, authLog, "fail none none", ""},
		{"DKIM key of an unrelated signer", tb.signed("a@sender.example", "nokeydns.example"), "", "a@sender.example", authEnforce, authLog, authEnforce, "fail none fail", "SPF check failed"},
		{"SPF record", plainMessage("a@nospfdns.example"), "", "a@nospfdns.example", authEnforce, authEnforce, authEnforce, "none none none", undecided},
		{"SPF record, DMARC passes anyway", tb.signed("a@sender.example", "sender.example"), "", "a@nospfdns.example", authEnforce, authEnforce, authEnforce, "none pass pass", ""},
		{"DMARC record", noPolicy, "", "a@nopolicydns.example", authLog, authLog, authEnforce, "fail pass none", undecided},
	})
}

// TestVerifyAuth_FinalFailureWins checks that an attacker can't use their own
// broken DNS to turn a certain rejection into a retry.
func TestVerifyAuth_FinalFailureWins(t *testing.T) {
	tb := newAuthTestbed(t)
	runAuthCases(t, []authCase{
		{"SPF undecided", plainMessage("ceo@sender.example"), "", "a@nospfdns.example", authEnforce, authEnforce, authEnforce, "none none fail", "DMARC check failed"},
		{"DKIM undecided", tb.signed("ceo@sender.example", "nokeydns.example"), "", "a@evil.example", authEnforce, authEnforce, authEnforce, "pass none fail", "DMARC check failed"},
	})
}

// Go doesn't mark every failure to reach a DNS server as temporary.
func TestVerifyAuth_DNSUnreachable(t *testing.T) {
	tb := newAuthTestbed(t)
	raw := tb.signed("a@sender.example", "sender.example")
	net.DefaultResolver.Dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}
	const undecided = "temporary DNS failure"
	runAuthCases(t, []authCase{
		{"SPF", raw, "", "a@sender.example", authEnforce, authOff, authOff, "none none none", undecided},
		{"DKIM", raw, "", "a@sender.example", authOff, authEnforce, authOff, "none none none", undecided},
		{"DMARC", raw, "", "a@sender.example", authOff, authOff, authEnforce, "none none none", undecided},
	})
}

func TestVerifyAuth_StrictAlignment(t *testing.T) {
	tb := newAuthTestbed(t)
	runAuthCases(t, []authCase{
		{"SPF for a subdomain", plainMessage("a@strict.example"), "", "a@mail.strict.example", authEnforce, authEnforce, authEnforce, "pass none fail", "DMARC check failed"},
		{"SPF for the domain", plainMessage("a@strict.example"), "", "a@strict.example", authEnforce, authEnforce, authEnforce, "pass none pass", ""},
		{"DKIM for a subdomain", tb.signed("a@strict.example", "mail.strict.example"), "", "a@evil.example", authEnforce, authEnforce, authEnforce, "pass pass fail", "DMARC check failed"},
	})
}

func TestVerifyAuth_InternationalizedDomain(t *testing.T) {
	newAuthTestbed(t)
	const from = "a@b\u00fccher.example"
	runAuthCases(t, []authCase{{"unencoded", plainMessage(from), "", from, authEnforce, authEnforce, authEnforce, "pass none pass", ""}})
}

func TestVerifyAuth_HugeDKIMKey(t *testing.T) {
	tb := newAuthTestbed(t)
	orig := lookupTXT
	t.Cleanup(func() { lookupTXT = orig })
	lookupTXT = func(ctx context.Context, name string) ([]string, error) {
		records, err := orig(ctx, name)
		if err == nil && strings.Contains(name, "_domainkey") {
			records[0] += "; n=" + strings.Repeat("x", maxDKIMKeyRecord)
		}
		return records, err
	}
	runAuthCases(t, []authCase{{"refused", tb.signed("a@sender.example", "sender.example"), "", "a@sender.example", authLog, authLog, authLog, "fail fail fail", ""}})
}

// Several signatures over a large body of blank lines took time that grows with
// the square of its size, as did signatures that list many headers.
func TestVerifyDKIM_CraftedMessages(t *testing.T) {
	tb := newAuthTestbed(t)
	signed := tb.signed("a@sender.example", "sender.example")
	bodyHash := sha256.Sum256([]byte("\r\n"))
	sig := func(headers string) string {
		return "DKIM-Signature: v=1; a=ed25519-sha256; d=sender.example; s=sel; h=" + headers + "; bh=" +
			base64.StdEncoding.EncodeToString(bodyHash[:]) + "; b=AAAA\r\n"
	}
	start := time.Now()
	raw := strings.Repeat(sig("from"), maxDKIMSignatures) + "From: a@sender.example\r\n\r\n" + strings.Repeat("\r\n", 12<<20)
	got := verifyDKIM(context.Background(), []byte(raw))
	if len(got) != maxDKIMSignatures || !strings.Contains(fmt.Sprint(got[0].Err), "signature did not verify") {
		t.Errorf("blank lines: %d results, first %v", len(got), got[0].Err)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("took %s", d)
	}

	got = verifyDKIM(context.Background(), append([]byte(sig("from"+strings.Repeat(":x", maxDKIMSignedHeaders))), signed...))
	if len(got) != 2 || got[0].Err != errTooManySignedHeaders || got[1].Err != nil {
		t.Errorf("many headers: %+v", got)
	}
}

// Checking signatures one at a time must give what the library gives for all of
// them at once.
func FuzzVerifyDKIM(f *testing.F) {
	tb := newAuthTestbed(f)
	signed := string(tb.signed("a@sender.example", "sender.example"))
	broken := "DKIM-Signature: v=1; a=rsa-sha256; d=evil.example; s=x; h=from; bh=AA==; b=AA==\r\n"
	f.Add(signed)
	f.Add(broken + signed + "\r\n\r\n")
	f.Add(" " + broken + "\tx\n" + broken + signed)
	f.Add(broken + "From: a@sender.example")
	f.Add(" DKIM-Signature\n 00\nDKIM-Signature\n\n") // no colon
	f.Fuzz(func(t *testing.T, raw string) {
		all, err := dkim.VerifyWithOptions(strings.NewReader(raw), &dkim.VerifyOptions{
			LookupTXT:        func(name string) ([]string, error) { return lookupTXT(context.Background(), name) },
			MaxVerifications: maxDKIMSignatures,
		})
		if err != nil && !errors.Is(err, dkim.ErrTooManySignatures) {
			all = nil
		}
		got := verifyDKIM(context.Background(), []byte(raw))
		if len(got) != len(all) {
			t.Fatalf("%q: %d results, want %d", raw, len(got), len(all))
		}
		for i := range got {
			if got[i].Err != errTooManySignedHeaders && (fmt.Sprint(got[i].Err) != fmt.Sprint(all[i].Err) || got[i].Domain != all[i].Domain) {
				t.Errorf("%q: result %d = %+v, want %+v", raw, i, got[i], all[i])
			}
		}
	})
}

func TestFindField(t *testing.T) {
	for _, tt := range []struct{ raw, want string }{
		{"A: 1\r\nX: 2\r\n 3\r\n\t4\r\nX: 5\r\n\r\nb", "X: 2\r\n 3\r\n\t4\r\n"},
		{"x : 1\nB: 2\n\n", "x : 1\n"},
		{"A: 1\r\nX: 2", "X: 2"},
		{"A: 1\r\n X: 2\r\n\r\nX: 3\r\n", ""},
		{"X\r\n 1\r\nX\r\n : 2\r\n\r\n", "X\r\n : 2\r\n"},
		{" X: 1\r\nX: 2\r\n\r\n", " X: 1\r\n"},
		{"", ""},
	} {
		start, end := findField([]byte(tt.raw), "X")
		if got := tt.raw[start:end]; got != tt.want {
			t.Errorf("findField(%q) = %q, want %q", tt.raw, got, tt.want)
		}
	}
}

func TestVerifyAuth_ManyDKIMSignatures(t *testing.T) {
	tb := newAuthTestbed(t)
	raw := tb.signed("a@sender.example", "sender.example")
	junk := strings.Repeat("DKIM-Signature: v=1; a=rsa-sha256; d=evil.example; s=x; h=from; bh=AA==; b=AA==\r\n", maxDKIMSignatures)
	runAuthCases(t, []authCase{
		{"within the limit", append([]byte(junk[:len(junk)/maxDKIMSignatures]), raw...), "", "a@sender.example", authLog, authLog, authLog, "fail pass pass", ""},
		{"beyond the limit", append([]byte(junk), raw...), "", "a@sender.example", authLog, authLog, authLog, "fail fail fail", ""},
	})
}
