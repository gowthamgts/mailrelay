package smtp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"

	"blitiri.com.ar/go/spf"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/gowthamgts/mailrelay/internal/metrics"
	"github.com/gowthamgts/mailrelay/internal/models"
)

const (
	// authTimeout bounds all the DNS lookups for one message.
	authTimeout = 30 * time.Second
	// maxDKIMSignatures limits the key lookups a sender can cause.
	maxDKIMSignatures = 10
	// maxDKIMKeyRecord fits an RSA key of maxRSAKeyBits, with room for notes.
	maxDKIMKeyRecord = 4096
	// maxDKIMSignedHeaders limits the names a signature lists, because the DKIM
	// library goes through the whole header for each.
	maxDKIMSignedHeaders = 500
)

var (
	errTooManySignedHeaders = errors.New("signature lists too many headers")
	errDKIMKeyTooLong       = errors.New("key record is too long")
)

// lookupTXT is used for DKIM, DMARC and ARC records. It is replaced in tests.
var lookupTXT txtLookupFunc = fqdnResolver{net.DefaultResolver}.LookupTXT

// fqdnResolver looks names up as they are. The system's search domains must not
// apply: another zone could answer for the sender's, and "not found" there would
// hide a DNS failure for the real name.
type fqdnResolver struct{ *net.Resolver }

func fqdn(name string) string { return strings.TrimSuffix(name, ".") + "." }

func (r fqdnResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	txts, err := r.Resolver.LookupTXT(ctx, fqdn(name))
	return txts, temporaryUnlessNotFound(err)
}

func (r fqdnResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	mxs, err := r.Resolver.LookupMX(ctx, fqdn(name))
	return mxs, temporaryUnlessNotFound(err)
}

func (r fqdnResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	addrs, err := r.Resolver.LookupIPAddr(ctx, fqdn(host))
	return addrs, temporaryUnlessNotFound(err)
}

// temporaryUnlessNotFound marks failures to get an answer as temporary. Go
// doesn't for some of them, such as a refused connection, and the SPF and DKIM
// libraries would then take them as final.
func temporaryUnlessNotFound(err error) error {
	var dnsErr *net.DNSError
	if err == nil || (errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
		return err
	}
	return &net.DNSError{Err: err.Error(), IsTemporary: true}
}

// lookupDKIMKey refuses keys far larger than any in use, which would be slow to
// verify. The DKIM library has no upper limit.
func lookupDKIMKey(ctx context.Context, name string) ([]string, error) {
	records, err := lookupTXT(ctx, name)
	for _, r := range records {
		if len(r) > maxDKIMKeyRecord {
			return nil, errDKIMKeyTooLong
		}
	}
	return records, err
}

// verifyDKIM checks up to maxDKIMSignatures signatures from the top. It returns
// nothing if the message can't be parsed.
//
// Signatures are passed to the library one at a time. Given several, it checks
// the body in a way that takes minutes for a large one made of blank lines.
func verifyDKIM(ctx context.Context, raw []byte) []*dkim.Verification {
	var verifications []*dkim.Verification
	for len(verifications) < maxDKIMSignatures {
		start, end := findField(raw, "DKIM-Signature")
		if start == end {
			break
		}
		if bytes.Count(raw[start:end], []byte(":")) > maxDKIMSignedHeaders {
			verifications = append(verifications, &dkim.Verification{Err: errTooManySignedHeaders})
		} else {
			v, err := dkim.VerifyWithOptions(bytes.NewReader(raw), &dkim.VerifyOptions{
				LookupTXT:        func(name string) ([]string, error) { return lookupDKIMKey(ctx, name) },
				MaxVerifications: 1,
			})
			if err != nil && !errors.Is(err, dkim.ErrTooManySignatures) {
				slog.Warn("DKIM verification error", "error", err)
				return nil
			}
			verifications = append(verifications, v...)
		}
		// Later signers add theirs on top, so the ones below don't cover it.
		raw = slices.Concat(raw[:start], raw[end:])
	}
	return verifications
}

// findField returns where the first header field with the given name starts and
// ends, including its line ending. Both are 0 if there is none.
func findField(raw []byte, name string) (start, end int) {
	for start < len(raw) {
		line, rest := cutLine(raw[start:])
		if len(line) == 0 {
			break
		}
		// The library doesn't take the first line as folded either.
		for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
			_, rest = cutLine(rest)
		}
		end = len(raw) - len(rest)
		// The colon may be on a folded line.
		if key, _, _ := bytes.Cut(raw[start:end], []byte(":")); strings.EqualFold(string(bytes.TrimSpace(key)), name) {
			return start, end
		}
		start = end
	}
	return 0, 0
}

// errAuthUndecided means DNS failed while checking a message that an enforced
// check might reject. The sender should be told to try again later.
var errAuthUndecided = errors.New("temporary DNS failure")

// undecided records which results DNS failures left open. A check that is
// undecided might have passed.
type undecided struct{ spf, dkim, dmarc bool }

// VerifyAuth runs SPF, DKIM, DMARC, and ARC checks on the email. helo is the
// name the client gave in HELO or EHLO. The error is non-nil if an enforced
// check rejects the email, and wraps errAuthUndecided if DNS failures left that
// open.
func VerifyAuth(ctx context.Context, cfg models.AuthConfig, remoteAddr net.Addr, helo, from string, rawEmail []byte) (*models.AuthResult, error) {
	ctx, cancel := context.WithTimeout(ctx, authTimeout)
	defer cancel()

	result := &models.AuthResult{
		SPF:   models.AuthNone,
		DKIM:  models.AuthNone,
		DMARC: models.AuthNone,
		ARC:   models.AuthNone,
	}
	var open undecided

	var ip net.IP
	if tcpAddr, ok := remoteAddr.(*net.TCPAddr); ok {
		ip = tcpAddr.IP
	} else {
		host, _, _ := net.SplitHostPort(remoteAddr.String())
		ip = net.ParseIP(host)
	}

	// SPF checks the domain of the SMTP MAIL FROM command. Bounces have an
	// empty one, and use the HELO name instead (RFC 7208 §2.4).
	spfSender := from
	if from == "" {
		if d, err := asciiDomain(helo); err == nil && strings.Contains(d, ".") {
			spfSender = "postmaster@" + d
		}
	}
	envelopeFromDomain := ""
	if i := strings.LastIndexByte(spfSender, '@'); i >= 0 {
		if d, err := asciiDomain(spfSender[i+1:]); err == nil {
			local := spfSender[:i]
			if strings.Contains(local, "@") {
				// The SPF library would take the domain from inside the quotes.
				local = "postmaster"
			}
			envelopeFromDomain, spfSender = d, local+"@"+d
		}
	}

	// DMARC checks the domain of the From header (RFC 7489 §6.6.1).
	hdrFromDomain, hdrFromErr := authorDomain(rawEmail)

	// ARC is always checked, and must run before SPF and DMARC: a forwarder
	// breaks both, so results preserved by trusted sealers replace the live
	// checks. The headers prove nothing until the chain is verified.
	preservedSPF, preservedDMARC := models.AuthNone, models.AuthNone
	arcMayPassSPF, arcMayPassDMARC := false, false
	chain, err := verifyARC(ctx, rawEmail, lookupTXT)
	var tempErr arcTempError
	switch {
	case errors.As(err, &tempErr):
		result.Details.ARC = "The forwarder's signature couldn't be checked because DNS failed."
		// Only a chain that would be used if it verified can change anything.
		if len(chain.untrustedSealers(cfg.ARCTrustedSealers)) == 0 {
			arcMayPassSPF = cfg.SPF.Enabled() && chain.spfResult(envelopeFromDomain) == models.AuthPass
			arcMayPassDMARC = chain.dmarcResult(hdrFromDomain) == models.AuthPass
		}
		slog.Warn("ARC check inconclusive (transient DNS failure)", "error", err, "from", from)
	case err != nil:
		result.ARC = models.AuthFail
		result.Details.ARC = "The forwarder's signature is forged, incomplete, or the email was changed after it. Its results are ignored."
		slog.Warn("ARC chain is invalid, ignoring it", "error", err, "from", from)
	case chain != nil:
		result.ARC = models.AuthPass
		if untrusted := chain.untrustedSealers(cfg.ARCTrustedSealers); len(untrusted) > 0 {
			result.Details.ARC = fmt.Sprintf("Forwarded by %s. The SPF and DMARC results reported there are ignored, because only forwarders in auth.arc_trusted_sealers are trusted. Add only ones you use yourself.", showDomains(untrusted))
			slog.Info("ARC chain is valid but not every sealer is trusted, ignoring its results", "from", from, "untrusted_sealers", untrusted)
		} else {
			result.Details.ARC = fmt.Sprintf("Forwarded by %s, which you trust.", showDomains(chain.sealers))
			preservedSPF = chain.spfResult(envelopeFromDomain)
			preservedDMARC = chain.dmarcResult(hdrFromDomain)
		}
	default:
		result.Details.ARC = "No forwarder signed this email."
	}
	metrics.AuthChecksTotal.WithLabelValues("arc", string(result.ARC)).Inc()

	// SPF check (RFC 7208).
	// For forwarded emails with a trusted ARC chain, use the original SPF
	// result rather than checking the forwarder's IP.
	switch {
	case !cfg.SPF.Enabled():
		result.Details.SPF = explainOff
	case ip == nil || envelopeFromDomain == "":
		result.Details.SPF = "The sending server gave no domain to check."
	default:
		if preservedSPF != models.AuthNone {
			result.SPF = preservedSPF
			result.Details.SPF = explainTrustedARC
			slog.Info("SPF result (ARC-preserved)", "result", result.SPF, "from", from)
		} else {
			spfResult, err := spf.CheckHostWithSender(ip, helo, spfSender, spf.WithContext(ctx), spf.WithResolver(fqdnResolver{net.DefaultResolver}))
			if err != nil {
				slog.Warn("SPF check error", "error", err, "from", from)
			}
			result.Details.SPF = explainSPF(spfResult, ip, envelopeFromDomain)
			switch spfResult {
			case spf.Pass:
				result.SPF = models.AuthPass
			case spf.Neutral, spf.None:
				// Neutral/None: domain makes no assertion; not a failure.
				result.SPF = models.AuthNone
			case spf.TempError:
				// RFC 7208 §2.6.6: transient DNS error; MUST NOT be treated as fail.
				result.SPF = models.AuthNone
				open.spf = true
				slog.Warn("SPF TempError (transient DNS failure)", "from", from)
			case spf.PermError:
				// RFC 7208 §2.6.7: permanent record error; treat as none, not fail.
				result.SPF = models.AuthNone
				slog.Warn("SPF PermError (misconfigured SPF record)", "from", from)
			default: // spf.Fail, spf.SoftFail
				result.SPF = models.AuthFail
				open.spf = arcMayPassSPF
			}
			slog.Info("SPF result", "result", result.SPF, "from", from, "ip", ip)
		}
		metrics.AuthChecksTotal.WithLabelValues("spf", string(result.SPF)).Inc()
	}

	// DKIM check (RFC 6376).
	// Per RFC 6376 §6.1: a message is considered authenticated by DKIM if at
	// least one signature verifies successfully. We also collect the signing
	// domains of all passing signatures for DMARC alignment below.
	var dkimPassDomains, dkimOpenDomains []string
	result.Details.DKIM = explainOff
	if cfg.DKIM.Enabled() {
		verifications := verifyDKIM(ctx, rawEmail)
		result.Details.DKIM = explainDKIM(verifications)
		for _, v := range verifications {
			switch {
			case v.Err == nil:
				dkimPassDomains = append(dkimPassDomains, v.Domain)
			case dkim.IsTempFail(v.Err):
				dkimOpenDomains = append(dkimOpenDomains, v.Domain)
				slog.Warn("DKIM check inconclusive (transient DNS failure)", "domain", v.Domain, "error", v.Err)
			default:
				slog.Warn("DKIM signature failed", "domain", v.Domain, "error", v.Err)
			}
		}
		switch {
		case len(dkimPassDomains) > 0:
			result.DKIM = models.AuthPass
		case len(dkimOpenDomains) > 0:
			open.dkim = true
		case len(verifications) > 0:
			result.DKIM = models.AuthFail
		}
		slog.Info("DKIM result", "result", result.DKIM, "from", from)
		metrics.AuthChecksTotal.WithLabelValues("dkim", string(result.DKIM)).Inc()
	}

	// DMARC check (RFC 7489).
	// A message passes DMARC if SPF or DKIM passes with proper identifier
	// alignment to the header From domain (RFC 7489 §3.1).
	result.Details.DMARC = explainOff
	if cfg.DMARC.Enabled() {
		switch {
		case hdrFromErr != nil:
			result.DMARC = models.AuthFail
			result.Details.DMARC = fmt.Sprintf("There is no single sender domain to check: %s.", hdrFromErr)
			slog.Warn("DMARC failed, message has no single author domain", "error", hdrFromErr, "from", from)
		case preservedDMARC != models.AuthNone:
			// That server already performed the correct alignment check against
			// the original message.
			result.DMARC = preservedDMARC
			result.Details.DMARC = explainTrustedARC
			slog.Info("DMARC result (ARC-preserved)", "result", result.DMARC, "from", from)
		default:
			record, err := lookupDMARC(ctx, hdrFromDomain, lookupTXT)
			switch {
			case err != nil:
				open.dmarc = true
				result.Details.DMARC = fmt.Sprintf("The DMARC record of %s couldn't be looked up because DNS failed.", hdrFromDomain)
				slog.Warn("DMARC check inconclusive (transient DNS failure)", "domain", hdrFromDomain, "error", err)
			case record == nil:
				result.Details.DMARC = fmt.Sprintf("%s has no DMARC record.", hdrFromDomain)
			default:
				spfAligned := domainAligns(envelopeFromDomain, hdrFromDomain, !record.strictSPF)
				dkimAligned := func(d string) bool { return domainAligns(d, hdrFromDomain, !record.strictDKIM) }
				switch {
				case slices.ContainsFunc(dkimPassDomains, dkimAligned):
					result.DMARC = models.AuthPass
					result.Details.DMARC = fmt.Sprintf("DKIM passed for the From domain, %s.", hdrFromDomain)
				case spfAligned && result.SPF == models.AuthPass:
					result.DMARC = models.AuthPass
					result.Details.DMARC = fmt.Sprintf("SPF passed for the From domain, %s.", hdrFromDomain)
				case spfAligned && (open.spf || arcMayPassSPF), slices.ContainsFunc(dkimOpenDomains, dkimAligned), arcMayPassDMARC:
					open.dmarc = true
					result.Details.DMARC = "It couldn't be decided because DNS failed for another check."
				default:
					result.DMARC = models.AuthFail
					result.Details.DMARC = fmt.Sprintf("Neither SPF nor DKIM passed for the From domain, %s.", hdrFromDomain)
				}
			}
			slog.Info("DMARC result", "result", result.DMARC, "from", from)
		}
		metrics.AuthChecksTotal.WithLabelValues("dmarc", string(result.DMARC)).Inc()
	}

	return result, enforceAuth(cfg, result, open, from)
}

// enforceAuth returns an error if the email must not be accepted.
//
// DMARC passing proves the From domain, which is what SPF and DKIM are enforced
// for. Forwarding breaks one of them for genuine mail, so their failures count
// only if DMARC doesn't pass (see RFC 7489 §10.1 and RFC 6376 §6.1).
func enforceAuth(cfg models.AuthConfig, result *models.AuthResult, open undecided, from string) error {
	if result.DMARC == models.AuthPass {
		if result.SPF == models.AuthFail || result.DKIM == models.AuthFail {
			slog.Info("DMARC passed, ignoring the SPF or DKIM failure", "from", from, "spf", result.SPF, "dkim", result.DKIM)
		}
		return nil
	}
	var undecidedErr error
	for _, c := range []struct {
		check, name string
		mode        models.AuthMode
		result      models.AuthCheckResult
		open        bool
	}{
		{"spf", "SPF", cfg.SPF, result.SPF, open.spf},
		{"dkim", "DKIM", cfg.DKIM, result.DKIM, open.dkim},
		{"dmarc", "DMARC", cfg.DMARC, result.DMARC, open.dmarc},
	} {
		if !c.mode.Enforced() || (c.result != models.AuthFail && !c.open) {
			continue
		}
		if c.open || open.dmarc {
			// Keep looking for a failure that no other result could change.
			if undecidedErr == nil {
				undecidedErr = fmt.Errorf("%s check for %s: %w", c.name, from, errAuthUndecided)
			}
			continue
		}
		metrics.AuthEnforcementFailuresTotal.WithLabelValues(c.check).Inc()
		return newRejection(c.name, from, cfg, result)
	}
	return undecidedErr
}
