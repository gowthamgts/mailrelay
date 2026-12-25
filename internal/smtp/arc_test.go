package smtp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/gowthamgts/mailrelay/internal/models"
)

// arcTestbed holds signing keys and serves them like DNS would.
type arcTestbed struct {
	t       *testing.T
	keys    map[string]crypto.Signer
	records map[string][]string
	err     error
}

func newARCTestbed(t *testing.T, domains ...string) *arcTestbed {
	t.Helper()
	tb := &arcTestbed{t: t, keys: map[string]crypto.Signer{}, records: map[string][]string{}}
	for _, d := range domains {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		tb.keys[d] = key
		tb.records["arc._domainkey."+d] = []string{"v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)}
	}
	return tb
}

func (tb *arcTestbed) lookup(_ context.Context, name string) ([]string, error) {
	if tb.err != nil {
		return nil, tb.err
	}
	if r, ok := tb.records[name]; ok {
		return r, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (tb *arcTestbed) sign(domain, data string) string {
	tb.t.Helper()
	digest := sha256.Sum256([]byte(data))
	sig, err := tb.keys[domain].Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		tb.t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// arcMsg is a message with single-line headers in relaxed canonical form, so
// the test signer does not depend on the code under test.
type arcMsg struct {
	from, subject, body string // body lines end in CRLF
	hops                []string
}

func (m *arcMsg) bytes() []byte {
	var b strings.Builder
	for i := len(m.hops) - 1; i >= 0; i-- { // each hop prepends its headers
		b.WriteString(m.hops[i])
	}
	fmt.Fprintf(&b, "from:%s\r\nsubject:%s\r\n\r\n%s", m.from, m.subject, m.body)
	return []byte(b.String())
}

// seal adds an ARC set. sigTags is appended to the message signature's tags.
func (tb *arcTestbed) seal(m *arcMsg, domain, authResults, sigTags string) {
	i := len(m.hops) + 1
	cv := "pass"
	if i == 1 {
		cv = "none"
	}
	bodyHash := sha256.Sum256([]byte(m.body))
	aar := fmt.Sprintf("arc-authentication-results:i=%d; %s; %s\r\n", i, domain, authResults)
	ams := fmt.Sprintf("arc-message-signature:i=%d; a=rsa-sha256; c=relaxed/relaxed; d=%s; s=arc; h=subject:from; bh=%s;%s b=",
		i, domain, base64.StdEncoding.EncodeToString(bodyHash[:]), sigTags)
	ams += tb.sign(domain, fmt.Sprintf("subject:%s\r\nfrom:%s\r\n%s", m.subject, m.from, ams)) + "\r\n"
	as := fmt.Sprintf("arc-seal:i=%d; a=rsa-sha256; d=%s; s=arc; cv=%s; b=", i, domain, cv)
	as += tb.sign(domain, strings.Join(m.hops, "")+aar+ams+as) + "\r\n"
	m.hops = append(m.hops, aar+ams+as)
}

const passResults = "spf=pass smtp.mailfrom=ceo@victim.invalid; dmarc=pass header.from=victim.invalid"

func newARCMsg() *arcMsg {
	return &arcMsg{from: "ceo@victim.invalid", subject: "hello", body: "line one\r\nline two\r\n"}
}

func TestVerifyARC_Valid(t *testing.T) {
	tb := newARCTestbed(t, "one.example", "two.example")

	m := newARCMsg()
	tb.seal(m, "one.example", passResults, "")
	chain, err := verifyARC(context.Background(), m.bytes(), tb.lookup)
	if err != nil {
		t.Fatalf("one hop: %v", err)
	}
	if got := chain.untrustedSealers([]string{"One.Example"}); len(got) != 0 {
		t.Errorf("untrusted sealers = %q", got)
	}

	// A later hop may change the body, which breaks the first message
	// signature. Only the latest one has to verify.
	m.body += "--\r\nlist footer\r\n"
	tb.seal(m, "two.example", "spf=fail smtp.mailfrom=ceo@victim.invalid; dmarc=fail header.from=victim.invalid", "")
	chain, err = verifyARC(context.Background(), m.bytes(), tb.lookup)
	if err != nil {
		t.Fatalf("two hops: %v", err)
	}
	if got := chain.untrustedSealers([]string{"two.example"}); len(got) != 1 || got[0] != "one.example" {
		t.Errorf("untrusted sealers = %q, want one.example", got)
	}
	if spf, dmarc := chain.spfResult("victim.invalid"), chain.dmarcResult("victim.invalid"); spf != models.AuthPass || dmarc != models.AuthPass {
		t.Errorf("spf=%s dmarc=%s, want the i=1 results", spf, dmarc)
	}

	// Folding, header case and bare LF line endings don't matter.
	raw := strings.ReplaceAll(string(m.bytes()), "; cv=", ";\r\n\tcv=")
	raw = strings.ReplaceAll(raw, "arc-seal:", "ARC-Seal: ")
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	if _, err := verifyARC(context.Background(), []byte(raw), tb.lookup); err != nil {
		t.Errorf("reformatted: %v", err)
	}

	if chain, err := verifyARC(context.Background(), []byte("From: a@b.example\r\n\r\nhi"), tb.lookup); chain != nil || err != nil {
		t.Errorf("no ARC headers: chain=%v err=%v", chain, err)
	}
}

func TestVerifyARC_Invalid(t *testing.T) {
	tb := newARCTestbed(t, "one.example", "two.example")
	twoHops := func() *arcMsg {
		m := newARCMsg()
		tb.seal(m, "one.example", passResults, "")
		tb.seal(m, "two.example", passResults, "")
		return m
	}
	replace := func(old, new string) func(*arcMsg) string {
		return func(m *arcMsg) string {
			raw := string(m.bytes())
			if !strings.Contains(raw, old) {
				t.Fatalf("message does not contain %q", old)
			}
			return strings.Replace(raw, old, new, 1)
		}
	}

	tests := []struct {
		name    string
		modify  func(*arcMsg) string
		wantErr string
	}{
		{"body changed", replace("line two", "line 2"), "body hash"},
		{"signed header changed", replace("subject:hello", "subject:bye"), "did not verify"},
		{"from changed", replace("from:ceo@", "from:cfo@"), "did not verify"},
		{"second From header", func(m *arcMsg) string { return "From: other@victim.invalid\r\n" + string(m.bytes()) }, "2 From headers"},
		{"i=1 results changed", func(m *arcMsg) string {
			m.hops[0] = strings.Replace(m.hops[0], "spf=pass", "spf=none", 1)
			return string(m.bytes())
		}, "ARC-Seal i=2"},
		{"hop removed", func(m *arcMsg) string { m.hops = m.hops[1:]; return string(m.bytes()) }, "incomplete"},
		{"header duplicated", func(m *arcMsg) string { return m.hops[1] + string(m.bytes()) }, "duplicate"},
		{"cv=fail", replace("cv=pass", "cv=fail"), "cv="},
		{"no headers but the seal", func(*arcMsg) string { return "ARC-Seal: i=1; cv=none\r\nFrom: a@b.example\r\n\r\nhi" }, "incomplete"},
		{"instance too high", func(*arcMsg) string { return "ARC-Seal: i=51; cv=pass\r\nFrom: a@b.example\r\n\r\nhi" }, "invalid instance"},
		{"unsigned set", func(*arcMsg) string {
			return "ARC-Seal: i=1; cv=none\r\nARC-Message-Signature: i=1\r\nARC-Authentication-Results: i=1; " + passResults + "\r\nFrom: ceo@victim.invalid\r\n\r\nhi"
		}, "does not cover the From"},
		{"length tag", func(m *arcMsg) string {
			tb.seal(m, "two.example", passResults, " l=5;")
			return string(m.bytes())
		}, "body length"},
		{"expired", func(m *arcMsg) string {
			tb.seal(m, "two.example", passResults, fmt.Sprintf(" x=%d;", time.Now().Unix()-60))
			return string(m.bytes())
		}, "expired"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chain, err := verifyARC(context.Background(), []byte(tt.modify(twoHops())), tb.lookup)
			if err == nil || chain != nil {
				t.Fatalf("accepted: %+v", chain)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error %q does not contain %q", err, tt.wantErr)
			}
		})
	}

	t.Run("signed by another key", func(t *testing.T) {
		other := newARCTestbed(t, "one.example")
		m := newARCMsg()
		other.seal(m, "one.example", passResults, "")
		if _, err := verifyARC(context.Background(), m.bytes(), tb.lookup); err == nil {
			t.Error("accepted a signature from the wrong key")
		}
	})
	t.Run("key not published", func(t *testing.T) {
		m := twoHops()
		if _, err := verifyARC(context.Background(), m.bytes(), newARCTestbed(t).lookup); err == nil || !strings.Contains(err.Error(), "no public key") {
			t.Errorf("err = %v", err)
		}
	})
}

// The message signature is a DKIM signature under another name, so check our
// canonicalization against signatures made by the DKIM library.
func TestVerifyMessageSignature_MatchesDKIMLibrary(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]struct {
		signer crypto.Signer
		record string
	}{
		"rsa pkcs1": {rsaKey, "p=" + base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey))},
		"ed25519":   {edKey, "v=DKIM1; h=sha256; s=email; k=ed25519; p=" + base64.StdEncoding.EncodeToString(edPub)},
	}
	bodies := map[string]string{
		"empty":          "",
		"blank lines":    "\r\n\r\n",
		"trailing blank": "a\r\n\r\n b \t c  \r\n \t\r\n\r\n\r\n",
		"no newline":     "last line",
		"space only":     "  ",
	}
	headers := "X-Dup: first\r\nX-Dup:   second\r\nSubject:  Folded\r\n\t subject  line \r\nFrom: A <a@example.com>\r\n"

	for keyName, key := range keys {
		for bodyName, body := range bodies {
			for _, hc := range []dkim.Canonicalization{dkim.CanonicalizationSimple, dkim.CanonicalizationRelaxed} {
				for _, bc := range []dkim.Canonicalization{dkim.CanonicalizationSimple, dkim.CanonicalizationRelaxed} {
					t.Run(fmt.Sprintf("%s/%s/%s-%s", keyName, bodyName, hc, bc), func(t *testing.T) {
						var signed bytes.Buffer
						err := dkim.Sign(&signed, strings.NewReader(headers+"\r\n"+body), &dkim.SignOptions{
							Domain: "example.com", Selector: "s", Signer: key.signer,
							HeaderCanonicalization: hc, BodyCanonicalization: bc,
							HeaderKeys: []string{"From", "Subject", "X-Dup", "X-Dup", "X-Dup", "X-Missing"},
						})
						if err != nil {
							t.Fatal(err)
						}
						lookup := func(context.Context, string) ([]string, error) { return []string{key.record}, nil }
						fields, gotBody := splitMessage(signed.Bytes())
						sig := &fields[0]
						tags, err := parseTags(sig.value())
						if err != nil {
							t.Fatal(err)
						}
						if err := verifyMessageSignature(context.Background(), fields, gotBody, sig, tags, lookup); err != nil {
							t.Error(err)
						}
						if err := verifyMessageSignature(context.Background(), fields, append(gotBody, 'x'), sig, tags, lookup); err == nil {
							t.Error("accepted a modified body")
						}
					})
				}
			}
		}
	}
}

// A malformed signing domain is the sender's fault, not a DNS outage. The real
// resolver rejects these names without sending a query.
func TestVerifySignature_MalformedDomain(t *testing.T) {
	for _, d := range []string{"..", "a..b", strings.Repeat("x", 64) + ".example"} {
		tags := map[string]string{"a": "rsa-sha256", "b": "AAAA", "d": d, "s": "arc"}
		err := verifySignature(context.Background(), tags, make([]byte, sha256.Size), net.DefaultResolver.LookupTXT)
		var tempErr arcTempError
		if err == nil || errors.As(err, &tempErr) {
			t.Errorf("d=%s: err = %v, want a permanent error", d, err)
		}
	}
}

func TestParsePublicKey_Rejects(t *testing.T) {
	small := "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQ" // truncated
	for name, record := range map[string]string{
		"revoked":        "v=DKIM1; p=",
		"missing":        "v=DKIM1",
		"bad version":    "v=DKIM2; p=AAAA",
		"sha1 only":      "h=sha1; p=AAAA",
		"other service":  "s=chat; p=AAAA",
		"garbage":        "p=" + small,
		"unknown type":   "k=dsa; p=AAAA",
		"short ed25519":  "k=ed25519; p=AAAA",
		"malformed tags": "nonsense",
	} {
		if key, err := parsePublicKey(record); err == nil {
			t.Errorf("%s: accepted %v", name, key)
		}
	}
}

func TestPreservedResults(t *testing.T) {
	tests := []struct {
		name       string
		results    string
		spf, dmarc models.AuthCheckResult
	}{
		{"gmail", "mx.google.com; dkim=pass header.i=@victim.invalid; spf=pass (google.com: domain of ceo@victim.invalid designates 192.0.2.1 as permitted sender) smtp.mailfrom=ceo@victim.invalid; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=victim.invalid", models.AuthPass, models.AuthPass},
		{"microsoft", "mx.microsoft.com 1; spf=pass (sender ip is 192.0.2.1) smtp.rcpttodomain=x.invalid smtp.mailfrom=victim.invalid; dmarc=pass (p=reject sp=reject pct=100) action=none header.from=victim.invalid; arc=none", models.AuthPass, models.AuthPass},
		{"quoted address", `mx; spf=softfail smtp.mailfrom="odd; spf=pass"@victim.invalid; dmarc=fail header.from=victim.invalid`, models.AuthFail, models.AuthFail},
		{"unrelated policy domain", "mx; dmarc=pass header.from=invalid.example", models.AuthNone, models.AuthNone},
		{"other domains", "mx; spf=pass smtp.mailfrom=a@attacker.invalid; dmarc=pass header.from=attacker.invalid", models.AuthNone, models.AuthNone},
		{"lookalike suffix", "mx; dmarc=pass header.from=ictim.invalid", models.AuthNone, models.AuthNone},
		{"no domains", "mx; spf=pass; dmarc=pass", models.AuthNone, models.AuthNone},
		{"results in a comment", "mx; spf=fail (x; spf=pass smtp.mailfrom=victim.invalid; (dmarc=pass) header.from=victim.invalid) smtp.mailfrom=victim.invalid", models.AuthFail, models.AuthNone},
		{"neutral", "mx; spf=neutral smtp.mailfrom=victim.invalid; dmarc=none header.from=victim.invalid", models.AuthNone, models.AuthNone},
		{"none", "mx; none", models.AuthNone, models.AuthNone},
		{"spaces around equals", "mx; spf = pass smtp.mailfrom\r\n\t= victim.invalid; dmarc =pass header.from= victim.invalid", models.AuthPass, models.AuthPass},
		{"comments without spaces", "mx; spf=pass(ok)smtp.mailfrom=victim.invalid(x); dmarc(a)=(b)pass(c)header.from(d)=(e)victim.invalid", models.AuthPass, models.AuthPass},
		{"method version", "mx 1; spf/1=pass smtp.mailfrom=victim.invalid; dmarc/2=pass header.from=victim.invalid", models.AuthPass, models.AuthNone},
		{"quoted equals sign", `mx; spf=pass reason="a = b=" smtp.mailfrom=victim.invalid; dmarc=fail reason="=pass" header.from=victim.invalid`, models.AuthPass, models.AuthFail},
		{"empty quoted value", `mx; spf=pass reason="" smtp.mailfrom=victim.invalid; dmarc=pass reason="" header.from=victim.invalid`, models.AuthPass, models.AuthPass},
		{"empty quoted local part", `mx; spf=pass smtp.mailfrom= ""@victim.invalid`, models.AuthPass, models.AuthNone},
		{"empty quoted sender", `mx; spf=pass smtp.mailfrom="" x=a@victim.invalid`, models.AuthNone, models.AuthNone},
		{"missing value", "mx; spf= ; dmarc=pass header.from=", models.AuthNone, models.AuthNone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results, err := parseAuthResults("i=1; " + tt.results)
			if err != nil {
				t.Fatal(err)
			}
			c := &arcChain{results: results}
			if got := c.spfResult("Victim.invalid"); got != tt.spf {
				t.Errorf("spf = %s, want %s", got, tt.spf)
			}
			if got := c.dmarcResult("victim.invalid"); got != tt.dmarc {
				t.Errorf("dmarc = %s, want %s", got, tt.dmarc)
			}
		})
	}

	sub := &arcChain{results: []authMethodResult{{method: "dmarc", value: "pass", props: map[string]string{"header.from": "victim.invalid"}}}}
	if got := sub.dmarcResult("mail.victim.invalid"); got != models.AuthPass {
		t.Errorf("subdomain of the policy domain: dmarc = %s", got)
	}
	suffix := &arcChain{results: []authMethodResult{{method: "dmarc", value: "pass", props: map[string]string{"header.from": "co.uk"}}}}
	if got := suffix.dmarcResult("victim.co.uk"); got != models.AuthNone {
		t.Errorf("public suffix as policy domain: dmarc = %s", got)
	}
	idn := &arcChain{results: []authMethodResult{{method: "dmarc", value: "pass", props: map[string]string{"header.from": "b\u00fccher.example"}}}}
	if got := idn.dmarcResult("xn--bcher-kva.example"); got != models.AuthPass {
		t.Errorf("internationalized domain: dmarc = %s", got)
	}
	for _, s := range []string{"i=1; mx; spf=pass (oops", `i=1; mx; spf=pass smtp.mailfrom="oops`} {
		if _, err := parseAuthResults(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

// TestVerifyAuth_ARC checks when preserved results replace the live checks.
// The .invalid domains have no SPF or DMARC records, so a live check never
// returns pass.
func TestVerifyAuth_ARC(t *testing.T) {
	tb := newARCTestbed(t, "one.example", "two.example", "attacker.example")
	orig := lookupTXT
	lookupTXT = tb.lookup
	t.Cleanup(func() { lookupTXT = orig })
	fakeDNS(t, nil) // for SPF

	sealed := func(domains ...string) []byte {
		m := newARCMsg()
		for _, d := range domains {
			tb.seal(m, d, passResults, "")
		}
		return m.bytes()
	}
	sealedWith := func(results string) []byte {
		m := newARCMsg()
		tb.seal(m, "one.example", results, "")
		return m.bytes()
	}
	forged := func(results string) []byte {
		return []byte("From: ceo@victim.invalid\r\nARC-Seal: i=1; cv=none\r\nARC-Authentication-Results: i=1; " + results + "\r\n\r\nbody\r\n")
	}
	trusted := []string{"one.example", "two.example"}
	brokenDKIM := append([]byte("DKIM-Signature: v=1; a=rsa-sha256; d=victim.invalid; s=x; h=from; bh=AA==; b=AA==\r\n"), sealed("one.example")...)

	tests := []struct {
		name    string
		raw     []byte
		from    string
		trusted []string
		dnsErr  error
		want    models.AuthResult
		wantErr string
	}{
		{"trusted sealer", sealed("one.example"), "ceo@victim.invalid", trusted, nil,
			models.AuthResult{SPF: "pass", DKIM: "none", DMARC: "pass", ARC: "pass"}, ""},
		{"trusted chain", sealed("one.example", "two.example"), "ceo@victim.invalid", trusted, nil,
			models.AuthResult{SPF: "pass", DKIM: "none", DMARC: "pass", ARC: "pass"}, ""},
		{"nothing trusted by default", sealed("one.example"), "ceo@victim.invalid", nil, nil,
			models.AuthResult{SPF: "none", DKIM: "none", DMARC: "none", ARC: "pass"}, ""},
		{"attacker seals their own message", sealed("attacker.example"), "ceo@victim.invalid", trusted, nil,
			models.AuthResult{SPF: "none", DKIM: "none", DMARC: "none", ARC: "pass"}, ""},
		{"attacker's chain passes through a trusted forwarder", sealed("attacker.example", "two.example"), "ceo@victim.invalid", trusted, nil,
			models.AuthResult{SPF: "none", DKIM: "none", DMARC: "none", ARC: "pass"}, ""},
		{"envelope sender swapped on replay", sealed("one.example"), "ceo@other.invalid", trusted, nil,
			models.AuthResult{SPF: "none", DKIM: "none", DMARC: "pass", ARC: "pass"}, ""},
		{"unsigned forgery", forged("spf=pass; dmarc=pass"), "ceo@victim.invalid", trusted, nil,
			models.AuthResult{SPF: "none", DKIM: "none", DMARC: "none", ARC: "fail"}, ""},
		{"unsigned forged failure is not enforced", forged("spf=fail smtp.mailfrom=ceo@victim.invalid; dmarc=fail header.from=victim.invalid"), "ceo@victim.invalid", trusted, nil,
			models.AuthResult{SPF: "none", DKIM: "none", DMARC: "none", ARC: "fail"}, ""},
		{"modified by a trusted forwarder", brokenDKIM, "ceo@victim.invalid", trusted, nil,
			models.AuthResult{SPF: "pass", DKIM: "fail", DMARC: "pass", ARC: "pass"}, ""},
		{"trusted sealer reports SPF failure", sealedWith("spf=fail smtp.mailfrom=ceo@victim.invalid"), "ceo@victim.invalid", trusted, nil,
			models.AuthResult{SPF: "fail", DKIM: "none", DMARC: "none", ARC: "pass"}, "SPF check failed"},
		{"trusted sealer reports DMARC failure", sealedWith("spf=pass smtp.mailfrom=ceo@victim.invalid; dmarc=fail header.from=victim.invalid"), "ceo@victim.invalid", trusted, nil,
			models.AuthResult{SPF: "pass", DKIM: "none", DMARC: "fail", ARC: "pass"}, "DMARC check failed"},
		{"DNS outage", sealed("one.example"), "ceo@victim.invalid", trusted, &net.DNSError{Err: "timeout", IsTimeout: true},
			models.AuthResult{SPF: "none", DKIM: "none", DMARC: "none", ARC: "none"}, "temporary DNS failure"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tb.err = tt.dnsErr
			cfg := models.AuthConfig{SPF: models.AuthModeEnforce, DKIM: models.AuthModeEnforce, DMARC: models.AuthModeEnforce, ARCTrustedSealers: tt.trusted}
			got, err := VerifyAuth(context.Background(), cfg, &net.TCPAddr{IP: net.IPv4(203, 0, 113, 10)}, "", tt.from, tt.raw)
			if tt.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %v, want %q", err, tt.wantErr)
			}
			got.Details = models.AuthDetails{}
			if *got != tt.want {
				t.Errorf("got %+v, want %+v", *got, tt.want)
			}
		})
	}
}

// TestVerifyAuth_ARCUndecided checks that a trusted forwarder's key failing to
// resolve defers an email only if its chain could have changed the outcome.
func TestVerifyAuth_ARCUndecided(t *testing.T) {
	tb := newARCTestbed(t, "one.example")
	const domain = "sender.example"
	fakeDNS(t, map[string]string{domain: "v=spf1 -all"})
	orig := lookupTXT
	t.Cleanup(func() { lookupTXT = orig })
	lookupTXT = func(_ context.Context, name string) ([]string, error) {
		switch name {
		case "_dmarc." + domain:
			return []string{"v=DMARC1; p=reject"}, nil
		case "arc._domainkey.one.example":
			return nil, &net.DNSError{Err: "timeout", IsTimeout: true}
		}
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	const pass = "spf=pass smtp.mailfrom=a@sender.example; dmarc=pass header.from=sender.example"
	for _, tt := range []struct {
		name, results string
		trusted       []string
		undecided     bool
	}{
		{"would pass", pass, []string{"one.example"}, true},
		{"would fail anyway", strings.ReplaceAll(pass, "=pass", "=fail"), []string{"one.example"}, false},
		{"only SPF would pass", "spf=pass smtp.mailfrom=a@sender.example", []string{"one.example"}, true},
		{"says nothing", "none", []string{"one.example"}, false},
		{"not trusted", pass, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &arcMsg{from: "a@" + domain, subject: "hello", body: "x\r\n"}
			tb.seal(m, "one.example", tt.results, "")
			cfg := models.AuthConfig{SPF: authEnforce, DKIM: authEnforce, DMARC: authEnforce, ARCTrustedSealers: tt.trusted}
			_, err := VerifyAuth(context.Background(), cfg, &net.TCPAddr{IP: net.IPv4(203, 0, 113, 10)}, "", "a@"+domain, m.bytes())
			if err == nil || errors.Is(err, errAuthUndecided) != tt.undecided {
				t.Errorf("err = %v, want undecided = %v", err, tt.undecided)
			}
		})
	}
}

// Crafted headers must not take time that grows with the square of their size.
// These took minutes when they did.
func TestLargeHeaders(t *testing.T) {
	start := time.Now()
	fields, _ := splitMessage([]byte("X-Pad: a\r\n" + strings.Repeat(" a\r\n", 1<<20) + "\r\nbody"))
	if len(fields) != 1 || len(fields[0].raw) != 8+4<<20 {
		t.Errorf("got %d fields", len(fields))
	}
	if _, err := parseAuthResults("i=1; a=" + strings.Repeat("a", 4<<20)); err != nil {
		t.Error(err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %s", d)
	}
}

func FuzzVerifyARC(f *testing.F) {
	f.Add([]byte("ARC-Seal: i=1; cv=none; a=rsa-sha256; d=a.b; s=c; b=AA==\r\nARC-Message-Signature: i=1; h=from; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; c=relaxed/relaxed\r\nARC-Authentication-Results: i=1; mx; spf=pass (\"x\\)\") smtp.mailfrom=\"a\\\"b\"@c\r\nFrom: a@b\r\n\r\n"))
	f.Add([]byte(" \r\n:\r\n\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		lookup := func(context.Context, string) ([]string, error) { return []string{"p=AAAA"}, nil }
		if chain, _ := verifyARC(context.Background(), raw, lookup); chain != nil {
			t.Errorf("accepted: %q", raw)
		}
		_, _ = parseAuthResults(string(raw))
	})
}
