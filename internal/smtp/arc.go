package smtp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gowthamgts/mailrelay/internal/models"
)

const (
	arcSealHeader        = "ARC-Seal"
	arcMessageSigHeader  = "ARC-Message-Signature"
	arcAuthResultsHeader = "ARC-Authentication-Results"

	// arcMaxInstances is the chain length limit from RFC 8617 §4.2.1.
	arcMaxInstances = 50
	// arcVerifyTimeout bounds all key lookups for one message, since the
	// sender picks both the number of keys and the DNS servers hosting them.
	arcVerifyTimeout = 10 * time.Second
	// maxRSAKeyBits stops a sender publishing huge keys to burn CPU.
	maxRSAKeyBits = 8192
)

// txtLookupFunc returns the TXT records for a DNS name.
type txtLookupFunc func(ctx context.Context, name string) ([]string, error)

// arcTempError marks a transient DNS failure: the chain is neither proven
// valid nor invalid.
type arcTempError struct{ err error }

func (e arcTempError) Error() string { return e.err.Error() }
func (e arcTempError) Unwrap() error { return e.err }

// arcChain is a cryptographically verified ARC chain.
type arcChain struct {
	// sealers lists every domain that signed part of the chain.
	sealers []string
	// results are the i=1 ARC-Authentication-Results: what the first sealer
	// saw before the message was forwarded.
	results []authMethodResult
}

// verifyARC validates the ARC chain as described in RFC 8617 §5.2. It returns
// nil, nil when the message has no ARC headers.
//
// A valid chain only proves who sealed the message. Anyone can seal a message
// with their own domain, so callers must check untrustedSealers before
// believing the results.
//
// With an arcTempError, the returned chain is what the message claims.
func verifyARC(ctx context.Context, rawEmail []byte, lookup txtLookupFunc) (*arcChain, error) {
	fields, body := splitMessage(rawEmail)
	sets, err := collectARCSets(fields)
	if err != nil || len(sets) == 0 {
		return nil, err
	}

	// The From header is what a DMARC result is about. With more than one, the
	// signed header may not be the one that is displayed or checked.
	if n := countFields(fields, "From"); n != 1 {
		return nil, fmt.Errorf("message has %d From headers", n)
	}

	ctx, cancel := context.WithTimeout(ctx, arcVerifyTimeout)
	defer cancel()

	latest := sets[len(sets)-1]
	chain := &arcChain{}
	addSealer := func(d string) {
		if d = normalizeDomain(d); !slices.Contains(chain.sealers, d) {
			chain.sealers = append(chain.sealers, d)
		}
	}
	for _, set := range sets {
		addSealer(set.sealTags["d"])
	}
	addSealer(latest.messageSigTags["d"])

	// A signature that is wrong outweighs one that couldn't be checked.
	var undecided error
	check := func(err error) error {
		var tempErr arcTempError
		if errors.As(err, &tempErr) {
			undecided = err
			return nil
		}
		return err
	}
	if err := check(verifyMessageSignature(ctx, fields, body, latest.messageSig, latest.messageSigTags, lookup)); err != nil {
		return nil, fmt.Errorf("%s i=%d: %w", arcMessageSigHeader, len(sets), err)
	}
	for i := len(sets); i >= 1; i-- {
		if err := check(verifySeal(ctx, sets[:i], lookup)); err != nil {
			return nil, fmt.Errorf("%s i=%d: %w", arcSealHeader, i, err)
		}
	}

	results, err := parseAuthResults(sets[0].authResults.value())
	if err != nil {
		return nil, fmt.Errorf("%s i=1: %w", arcAuthResultsHeader, err)
	}
	chain.results = results
	return chain, undecided
}

// untrustedSealers returns the sealers not in trusted. All of them have to be
// trusted: a trusted forwarder will honestly seal a message whose earlier
// instances were made up by the sender.
func (c *arcChain) untrustedSealers(trusted []string) []string {
	var untrusted []string
	for _, s := range c.sealers {
		if !slices.ContainsFunc(trusted, func(t string) bool { return normalizeDomain(t) == s }) {
			untrusted = append(untrusted, s)
		}
	}
	return untrusted
}

// spfResult returns the preserved SPF result for the envelope domain, or none
// if the first sealer checked a different one.
func (c *arcChain) spfResult(envelopeFromDomain string) models.AuthCheckResult {
	want := reportedDomain(envelopeFromDomain)
	for _, r := range c.results {
		if r.method == "spf" && want != "" && reportedDomain(r.props["smtp.mailfrom"]) == want {
			return r.checkResult()
		}
	}
	return models.AuthNone
}

// dmarcResult returns the preserved DMARC result for the header From domain,
// or none if the first sealer evaluated a different one. Sealers may report
// the organizational domain, if that published the policy.
func (c *arcChain) dmarcResult(headerFromDomain string) models.AuthCheckResult {
	want := reportedDomain(headerFromDomain)
	for _, r := range c.results {
		if r.method != "dmarc" || want == "" {
			continue
		}
		if got := reportedDomain(r.props["header.from"]); got == want || got == orgDomain(want) {
			return r.checkResult()
		}
	}
	return models.AuthNone
}

// arcSet is the three headers added by one ARC hop.
type arcSet struct {
	authResults    *headerField
	messageSig     *headerField
	messageSigTags map[string]string
	seal           *headerField
	sealTags       map[string]string
	// canonicalResults, canonicalSig and canonicalSeal are the headers as the
	// seals sign them.
	canonicalResults, canonicalSig, canonicalSeal string
}

// collectARCSets groups the ARC headers by instance and checks the chain's
// structure: instances 1..N, each with exactly one header of each kind, and
// cv=none on the first seal and cv=pass on the rest.
func collectARCSets(fields []headerField) ([]arcSet, error) {
	byInstance := make(map[int]*arcSet)
	for i := range fields {
		f := &fields[i]
		isSeal, isSig, isResults := f.is(arcSealHeader), f.is(arcMessageSigHeader), f.is(arcAuthResultsHeader)
		if !isSeal && !isSig && !isResults {
			continue
		}

		var tags map[string]string
		var instance string
		if isResults {
			first, _, _ := strings.Cut(f.value(), ";")
			key, val, _ := strings.Cut(first, "=")
			if strings.TrimSpace(key) == "i" {
				instance = strings.TrimSpace(val)
			}
		} else {
			var err error
			if tags, err = parseTags(f.value()); err != nil {
				return nil, fmt.Errorf("%s: %w", f.name(), err)
			}
			instance = tags["i"]
		}
		n, err := strconv.ParseUint(instance, 10, 8)
		if err != nil || n < 1 || n > arcMaxInstances {
			return nil, fmt.Errorf("%s: invalid instance %q", f.name(), instance)
		}

		set := byInstance[int(n)]
		if set == nil {
			set = &arcSet{}
			byInstance[int(n)] = set
		}
		duplicate := false
		switch {
		case isSeal:
			duplicate = set.seal != nil
			set.seal, set.sealTags = f, tags
		case isSig:
			duplicate = set.messageSig != nil
			set.messageSig, set.messageSigTags = f, tags
		case isResults:
			duplicate = set.authResults != nil
			set.authResults = f
		}
		if duplicate {
			return nil, fmt.Errorf("duplicate %s i=%d", f.name(), n)
		}
	}

	sets := make([]arcSet, 0, len(byInstance))
	for i := 1; i <= len(byInstance); i++ {
		set := byInstance[i]
		if set == nil || set.seal == nil || set.messageSig == nil || set.authResults == nil {
			return nil, fmt.Errorf("incomplete ARC set i=%d", i)
		}
		wantCV := "pass"
		if i == 1 {
			wantCV = "none"
		}
		if cv := set.sealTags["cv"]; !strings.EqualFold(cv, wantCV) {
			return nil, fmt.Errorf("%s i=%d: cv=%q, want %q", arcSealHeader, i, cv, wantCV)
		}
		set.canonicalResults = set.authResults.canonical(true) + "\r\n"
		set.canonicalSig = set.messageSig.canonical(true) + "\r\n"
		set.canonicalSeal = set.seal.canonical(true) + "\r\n"
		sets = append(sets, *set)
	}
	return sets, nil
}

// verifySeal checks the ARC-Seal of the last given set, which signs every ARC
// header up to and including itself (RFC 8617 §5.1.1).
func verifySeal(ctx context.Context, sets []arcSet, lookup txtLookupFunc) error {
	last := sets[len(sets)-1]
	if _, ok := last.sealTags["h"]; ok {
		return errors.New("h tag is not allowed")
	}
	h := sha256.New()
	for i, set := range sets {
		h.Write([]byte(set.canonicalResults))
		h.Write([]byte(set.canonicalSig))
		if i < len(sets)-1 {
			h.Write([]byte(set.canonicalSeal))
		}
	}
	unsigned := last.seal.withoutSignature()
	h.Write([]byte(unsigned.canonical(true)))
	return verifySignature(ctx, last.sealTags, h.Sum(nil), lookup)
}

// verifyMessageSignature checks a DKIM-style signature over the message's
// headers and body (RFC 6376 §6.1).
func verifyMessageSignature(ctx context.Context, fields []headerField, body []byte, sig *headerField, tags map[string]string, lookup txtLookupFunc) error {
	if _, ok := tags["l"]; ok {
		return errors.New("body length tag leaves part of the message unsigned")
	}
	if x, ok := tags["x"]; ok {
		expires, err := strconv.ParseInt(x, 10, 64)
		if err != nil {
			return errors.New("malformed expiration")
		}
		if time.Now().Unix() > expires {
			return errors.New("signature has expired")
		}
	}

	signed := strings.Split(tags["h"], ":")
	for i := range signed {
		signed[i] = strings.ToLower(strings.TrimSpace(signed[i]))
	}
	if !slices.Contains(signed, "from") {
		return errors.New("signature does not cover the From header")
	}
	if slices.Contains(signed, strings.ToLower(arcSealHeader)) {
		return errors.New("signature must not cover ARC-Seal")
	}

	headerCanon, bodyCanon, _ := strings.Cut(tags["c"], "/")
	relaxedHeader, err := isRelaxed(headerCanon)
	if err != nil {
		return err
	}
	relaxedBody, err := isRelaxed(bodyCanon)
	if err != nil {
		return err
	}

	wantBody, err := decodeBase64(tags["bh"])
	if err != nil {
		return errors.New("malformed body hash")
	}
	bodyHash := sha256.New()
	writeCanonicalBody(bodyHash, body, relaxedBody)
	if subtle.ConstantTimeCompare(bodyHash.Sum(nil), wantBody) != 1 {
		return errors.New("body hash did not verify")
	}

	// Repeated names in h= refer to instances from the bottom of the header
	// up; names with no header left contribute nothing (RFC 6376 §5.4.2).
	byName := make(map[string][]*headerField)
	for i := range fields {
		name := strings.ToLower(fields[i].name())
		byName[name] = append(byName[name], &fields[i])
	}
	h := sha256.New()
	for _, name := range signed {
		if left := byName[name]; len(left) > 0 {
			h.Write([]byte(left[len(left)-1].canonical(relaxedHeader) + "\r\n"))
			byName[name] = left[:len(left)-1]
		}
	}
	unsigned := sig.withoutSignature()
	h.Write([]byte(unsigned.canonical(relaxedHeader)))
	return verifySignature(ctx, tags, h.Sum(nil), lookup)
}

// verifySignature checks the b= tag against a SHA-256 digest using the public
// key published at s._domainkey.d.
func verifySignature(ctx context.Context, tags map[string]string, digest []byte, lookup txtLookupFunc) error {
	domain, selector := stripSpace(tags["d"]), stripSpace(tags["s"])
	if domain == "" || selector == "" {
		return errors.New("missing d or s tag")
	}
	algo := strings.ToLower(tags["a"])
	if algo != "rsa-sha256" && algo != "ed25519-sha256" {
		return fmt.Errorf("unsupported algorithm %q", algo)
	}
	sig, err := decodeBase64(tags["b"])
	if err != nil || len(sig) == 0 {
		return errors.New("missing or malformed signature")
	}

	name := selector + "._domainkey." + domain
	records, err := lookup(ctx, name)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return fmt.Errorf("no public key at %s", name)
		}
		return arcTempError{fmt.Errorf("looking up public key: %w", err)}
	}
	if len(records) != 1 {
		return fmt.Errorf("%d TXT records at %s, want 1", len(records), name)
	}
	key, err := parsePublicKey(records[0])
	if err != nil {
		return fmt.Errorf("public key at %s: %w", name, err)
	}

	switch key := key.(type) {
	case *rsa.PublicKey:
		if algo != "rsa-sha256" {
			return errors.New("key type does not match algorithm")
		}
		if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest, sig) != nil {
			return errors.New("signature did not verify")
		}
	case ed25519.PublicKey:
		if algo != "ed25519-sha256" {
			return errors.New("key type does not match algorithm")
		}
		if !ed25519.Verify(key, digest, sig) {
			return errors.New("signature did not verify")
		}
	}
	return nil
}

// parsePublicKey parses a DKIM key record (RFC 6376 §3.6.1).
func parsePublicKey(record string) (crypto.PublicKey, error) {
	tags, err := parseTags(record)
	if err != nil {
		return nil, err
	}
	if v, ok := tags["v"]; ok && v != "DKIM1" {
		return nil, fmt.Errorf("unsupported version %q", v)
	}
	if h, ok := tags["h"]; ok && !tagListContains(h, "sha256") {
		return nil, errors.New("key does not allow sha256")
	}
	if s, ok := tags["s"]; ok && !tagListContains(s, "*") && !tagListContains(s, "email") {
		return nil, errors.New("key is not for email")
	}
	der, err := decodeBase64(tags["p"])
	if err != nil {
		return nil, errors.New("malformed key data")
	}
	if len(der) == 0 {
		return nil, errors.New("key missing or revoked")
	}

	switch k := tags["k"]; k {
	case "", "rsa":
		var key *rsa.PublicKey
		if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
			key, _ = pub.(*rsa.PublicKey)
		} else if pub, err := x509.ParsePKCS1PublicKey(der); err == nil {
			key = pub // allowed by RFC 6376 erratum 3017
		}
		if key == nil {
			return nil, errors.New("not an RSA key")
		}
		// RFC 8301 §3.2 sets the minimum.
		if bits := key.N.BitLen(); bits < 1024 || bits > maxRSAKeyBits {
			return nil, fmt.Errorf("unacceptable RSA key size: %d bits", bits)
		}
		return key, nil
	case "ed25519":
		if len(der) != ed25519.PublicKeySize {
			return nil, errors.New("not an Ed25519 key")
		}
		return ed25519.PublicKey(der), nil
	default:
		return nil, fmt.Errorf("unsupported key type %q", k)
	}
}

// headerField is a raw header field, including folds but not the final CRLF.
type headerField struct{ raw string }

func (f *headerField) name() string {
	name, _, _ := strings.Cut(f.raw, ":")
	return strings.TrimSpace(name)
}

func (f *headerField) value() string {
	_, value, _ := strings.Cut(f.raw, ":")
	return value
}

func (f *headerField) is(name string) bool { return strings.EqualFold(f.name(), name) }

// canonical applies simple or relaxed header canonicalization (RFC 6376 §3.4),
// without the final CRLF.
func (f *headerField) canonical(relaxed bool) string {
	if !relaxed {
		return f.raw
	}
	value := strings.Join(strings.FieldsFunc(f.value(), func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n'
	}), " ")
	return strings.ToLower(f.name()) + ":" + value
}

var signatureTag = regexp.MustCompile(`((?:^|;)[ \t\r\n]*b[ \t\r\n]*=)[^;]*`)

// withoutSignature returns the field with an empty b= tag, as it was signed.
func (f *headerField) withoutSignature() headerField {
	name, value, _ := strings.Cut(f.raw, ":")
	return headerField{raw: name + ":" + signatureTag.ReplaceAllString(value, "$1")}
}

// splitMessage splits a message into its header fields and body. Bare LF line
// endings in the header are normalized to CRLF.
func splitMessage(raw []byte) (fields []headerField, body []byte) {
	var field []byte
	flush := func() {
		if len(field) > 0 {
			fields = append(fields, headerField{raw: string(field)})
			field = field[:0]
		}
	}
	for len(raw) > 0 {
		var line []byte
		line, raw = cutLine(raw)
		if len(line) == 0 {
			break
		}
		if (line[0] == ' ' || line[0] == '\t') && len(field) > 0 {
			field = append(field, "\r\n"...)
		} else {
			flush()
		}
		field = append(field, line...)
	}
	flush()
	return fields, raw
}

// cutLine returns the first line without its line ending, and the rest.
func cutLine(b []byte) (line, rest []byte) {
	i := bytes.IndexByte(b, '\n')
	if i < 0 {
		return b, nil
	}
	return bytes.TrimSuffix(b[:i], []byte("\r")), b[i+1:]
}

func countFields(fields []headerField, name string) int {
	n := 0
	for i := range fields {
		if fields[i].is(name) {
			n++
		}
	}
	return n
}

// writeCanonicalBody applies simple or relaxed body canonicalization
// (RFC 6376 §3.4.3, §3.4.4): trailing empty lines are dropped, and relaxed also
// collapses whitespace.
func writeCanonicalBody(h hash.Hash, body []byte, relaxed bool) {
	crlf := []byte("\r\n")
	emptyLines, wrote := 0, false
	for len(body) > 0 {
		var line []byte
		line, body = cutLine(body)
		if relaxed {
			line = collapseSpace(line)
		}
		if len(line) == 0 {
			emptyLines++
			continue
		}
		for ; emptyLines > 0; emptyLines-- {
			h.Write(crlf)
		}
		h.Write(line)
		h.Write(crlf)
		wrote = true
	}
	if !wrote && !relaxed {
		h.Write(crlf)
	}
}

// collapseSpace reduces runs of spaces and tabs to one space and drops them at
// the end of the line.
func collapseSpace(line []byte) []byte {
	out := make([]byte, 0, len(line))
	space := false
	for _, c := range line {
		if c == ' ' || c == '\t' {
			space = true
			continue
		}
		if space {
			out = append(out, ' ')
			space = false
		}
		out = append(out, c)
	}
	return out
}

func isRelaxed(canonicalization string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(canonicalization)) {
	case "relaxed":
		return true, nil
	case "", "simple":
		return false, nil
	default:
		return false, fmt.Errorf("unsupported canonicalization %q", canonicalization)
	}
}

// parseTags parses a DKIM tag=value list (RFC 6376 §3.2).
func parseTags(s string) (map[string]string, error) {
	tags := make(map[string]string)
	for part := range strings.SplitSeq(s, ";") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			return nil, errors.New("malformed tag list")
		}
		key = strings.TrimSpace(key)
		if _, dup := tags[key]; dup {
			return nil, fmt.Errorf("duplicate tag %q", key)
		}
		tags[key] = strings.TrimSpace(value)
	}
	return tags, nil
}

func tagListContains(list, want string) bool {
	for item := range strings.SplitSeq(list, ":") {
		if strings.TrimSpace(item) == want {
			return true
		}
	}
	return false
}

func stripSpace(s string) string {
	return strings.Join(strings.Fields(s), "")
}

func decodeBase64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(stripSpace(s))
}

func normalizeDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(stripSpace(d)), ".")
}

// addressDomain returns the domain of an address, or the value itself when it
// is already a bare domain.
func addressDomain(addr string) string {
	addr = strings.Trim(addr, "<>")
	return normalizeDomain(addr[strings.LastIndexByte(addr, '@')+1:])
}

// reportedDomain returns the domain of an address in an ARC result, or of a bare
// domain, in the ASCII form the live checks use.
func reportedDomain(addr string) string {
	d, err := asciiDomain(addressDomain(addr))
	if err != nil {
		return ""
	}
	return d
}

// authMethodResult is one "method=result prop=value ..." entry of an
// Authentication-Results header (RFC 8601 §2.2).
type authMethodResult struct {
	method string
	value  string
	props  map[string]string
}

func (r authMethodResult) checkResult() models.AuthCheckResult {
	switch r.value {
	case "pass":
		return models.AuthPass
	case "fail", "softfail", "hardfail":
		return models.AuthFail
	default:
		return models.AuthNone
	}
}

// parseAuthResults parses the results in an Authentication-Results value.
// Comments and quoted strings often repeat sender-controlled addresses, so
// they are tokenized properly rather than searched for "spf=pass".
func parseAuthResults(s string) ([]authMethodResult, error) {
	type pair struct {
		key, value []byte
		// hasValue is set by "=", and ended once there is a value, which may be
		// an empty quoted string.
		hasValue, ended bool
	}
	var results []authMethodResult
	var pairs []pair
	var cur pair
	// gap is set after whitespace or a comment, which may surround the "=" but
	// otherwise ends a pair.
	gap := false

	endPair := func() {
		if len(cur.key) > 0 {
			pairs = append(pairs, cur)
		}
		cur, gap = pair{}, false
	}
	add := func(c rune) {
		if gap && (!cur.hasValue || cur.ended) {
			endPair()
		}
		gap = false
		if cur.hasValue {
			cur.value = utf8.AppendRune(cur.value, c)
			cur.ended = true
		} else {
			cur.key = utf8.AppendRune(cur.key, c)
		}
	}
	endResult := func() {
		endPair()
		defer func() { pairs = nil }()
		if len(pairs) == 0 || !pairs[0].hasValue {
			return // authserv-id or "none"
		}
		method, version, versioned := strings.Cut(strings.ToLower(string(pairs[0].key)), "/")
		if versioned && version != "1" {
			return
		}
		r := authMethodResult{method: method, value: strings.ToLower(string(pairs[0].value)), props: make(map[string]string)}
		for _, p := range pairs[1:] {
			key := strings.ToLower(string(p.key))
			if _, dup := r.props[key]; p.hasValue && !dup {
				r.props[key] = string(p.value)
			}
		}
		results = append(results, r)
	}

	depth, quoted, escaped := 0, false, false
	for _, c := range s {
		switch {
		case escaped:
			escaped = false
			if depth == 0 {
				add(c)
			}
		case c == '\\' && (quoted || depth > 0):
			escaped = true
		case quoted:
			if c == '"' {
				quoted = false
				cur.ended = cur.hasValue
			} else {
				add(c)
			}
		case c == '(':
			depth++
			gap = true
		case c == ')' && depth > 0:
			depth--
		case depth > 0:
		case c == '"':
			if gap && (!cur.hasValue || cur.ended) {
				endPair()
			}
			gap, quoted = false, true
		case c == ';':
			endResult()
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			gap = true
		case c == '=' && !cur.hasValue && len(cur.key) > 0:
			cur.hasValue, gap = true, false
		default:
			add(c)
		}
	}
	if depth > 0 || quoted {
		return nil, errors.New("unterminated comment or quoted string")
	}
	endResult()
	return results, nil
}
