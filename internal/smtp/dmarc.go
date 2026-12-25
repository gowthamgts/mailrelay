package smtp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// authorDomain returns the domain DMARC applies to: that of the From header.
// It reads the header exactly as ParseEmail does, so the domain that is checked
// is always the one that rules and the web UI see.
//
// Messages without exactly one From header, or whose From header names no
// valid domain or several, return an error. They have no single author to
// authenticate, and RFC 7489 §6.6.1 suggests rejecting them.
func authorDomain(rawEmail []byte) (string, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(rawEmail))
	if err != nil {
		return "", errors.New("the headers are malformed")
	}
	fields, _ := splitMessage(rawEmail)
	if n := countFields(fields, "From"); n != 1 {
		return "", fmt.Errorf("the email has %d From headers", n)
	}
	addrs := parseAddressList(msg.Header.Get("From"))
	if len(addrs) == 0 {
		return "", errors.New("the From header has no address")
	}
	domain := ""
	for _, addr := range addrs {
		d, err := asciiDomain(addressDomain(addr))
		if err != nil {
			return "", fmt.Errorf("the From header has an %w", err)
		}
		if domain != "" && d != domain {
			return "", errors.New("the From header has addresses at different domains")
		}
		domain = d
	}
	return domain, nil
}

var errInvalidDomain = errors.New("invalid domain")

var idnaLookup = idna.New(idna.MapForLookup(), idna.StrictDomainName(false))

// asciiDomain validates a domain and returns it in lowercase ASCII form. Errors
// don't quote the domain, since they are shown to users.
func asciiDomain(domain string) (string, error) {
	d, err := idnaLookup.ToASCII(domain)
	if err != nil {
		return "", errInvalidDomain
	}
	d = strings.ToLower(strings.TrimSuffix(d, "."))
	if len(d) > 253 {
		return "", errInvalidDomain
	}
	for label := range strings.SplitSeq(d, ".") {
		if label == "" || len(label) > 63 || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return "", errInvalidDomain
		}
	}
	return d, nil
}

// orgDomain returns the organizational domain: one label below the public
// suffix, so mail.example.co.uk gives example.co.uk. A domain that is itself a
// public suffix is returned as is.
func orgDomain(domain string) string {
	domain = normalizeDomain(domain)
	if org, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil {
		return org
	}
	return domain
}

// domainAligns reports whether checkDomain passes DMARC alignment against
// fromDomain. In relaxed mode (default) the organisational domains must match
// (RFC 7489 §3.1). In strict mode the domains must be identical.
func domainAligns(checkDomain, fromDomain string, relaxed bool) bool {
	if !isASCII(checkDomain) || !isASCII(fromDomain) {
		return false // lowercasing can turn other characters into ASCII ones
	}
	a, b := normalizeDomain(checkDomain), normalizeDomain(fromDomain)
	if a == "" || b == "" {
		return false
	}
	return a == b || (relaxed && orgDomain(a) == orgDomain(b))
}

func isASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII })
}

// dmarcRecord holds the parts of a DMARC record that decide pass or fail. The
// requested policy (p=) isn't among them, because enforcement is configured
// locally.
type dmarcRecord struct {
	strictSPF, strictDKIM bool
}

// lookupDMARC finds the record for a From domain, falling back to its
// organizational domain (RFC 7489 §6.6.3). It returns nil if there is none. An
// error means DNS failed, so it isn't known whether there is one.
func lookupDMARC(ctx context.Context, domain string, lookup txtLookupFunc) (*dmarcRecord, error) {
	names := []string{domain}
	if org := orgDomain(domain); org != domain {
		names = append(names, org)
	}
	for _, name := range names {
		txts, err := lookup(ctx, "_dmarc."+name)
		if err != nil {
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				continue
			}
			return nil, fmt.Errorf("looking up DMARC record: %w", err)
		}
		var records []*dmarcRecord
		for _, txt := range txts {
			if r := parseDMARC(txt); r != nil {
				records = append(records, r)
			}
		}
		switch len(records) {
		case 0:
			continue
		case 1:
			return records[0], nil
		default:
			return nil, nil // several records count as none
		}
	}
	return nil, nil
}

// parseDMARC returns nil if txt isn't a DMARC record. Mistakes after the
// version are ignored in favor of the defaults (RFC 7489 §6.3).
func parseDMARC(txt string) *dmarcRecord {
	version, rest, _ := strings.Cut(txt, ";")
	key, value, _ := strings.Cut(version, "=")
	if strings.TrimSpace(key) != "v" || strings.TrimSpace(value) != "DMARC1" {
		return nil
	}
	r := &dmarcRecord{}
	for tag := range strings.SplitSeq(rest, ";") {
		key, value, _ := strings.Cut(tag, "=")
		strict := strings.EqualFold(strings.TrimSpace(value), "s")
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "aspf":
			r.strictSPF = strict
		case "adkim":
			r.strictDKIM = strict
		}
	}
	return r
}
