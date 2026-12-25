package smtp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"strings"

	"blitiri.com.ar/go/spf"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-msgauth/dmarc"
	"github.com/gowthamgts/mailrelay/internal/metrics"
	"github.com/gowthamgts/mailrelay/internal/models"
	"golang.org/x/net/publicsuffix"
)

// maxDKIMSignatures bounds the work one message can cause: each signature costs
// a DNS lookup and a hash of the whole body.
const maxDKIMSignatures = 10

// dmarcLookupTXT is replaced in tests.
var dmarcLookupTXT = net.LookupTXT

// headerFromDomain returns the domain of the From header, which is what DMARC
// authenticates (RFC 7489 §6.6.1). It is empty if there is no From header.
//
// The address is parsed exactly as in ParseEmail, so DMARC always checks the
// domain that rules and webhooks see. An error means that no single domain can
// be checked: anything DMARC said about it could be about the wrong sender.
func headerFromDomain(rawEmail []byte) (string, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(rawEmail))
	if err != nil {
		return "", nil // ParseEmail refuses the message
	}
	headers := msg.Header["From"]
	if len(headers) == 0 {
		return "", nil
	}
	if len(headers) > 1 {
		return "", fmt.Errorf("message has %d From headers", len(headers))
	}
	domain := ""
	for _, addr := range parseAddressList(headers[0]) {
		d := addressDomain(addr)
		if d == "" || domain != "" && d != domain {
			return "", errors.New("addresses at different domains in the From header")
		}
		domain = d
	}
	if domain == "" {
		return "", errors.New("no address in the From header")
	}
	return domain, nil
}

// orgDomain returns the organizational domain used in relaxed alignment: the
// public suffix plus one label, so that a.co.uk and b.co.uk are unrelated
// (RFC 7489 §3.2).
func orgDomain(domain string) string {
	domain = normalizeDomain(domain)
	if org, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil {
		return org
	}
	return domain // is itself a public suffix, or not a domain name
}

// lookupDMARC returns the policy record for a From domain. Subdomains without
// their own record are covered by the organizational domain's (RFC 7489 §6.6.3).
func lookupDMARC(domain string) (*dmarc.Record, error) {
	opts := &dmarc.LookupOptions{LookupTXT: dmarcLookupTXT}
	record, err := dmarc.LookupWithOptions(domain, opts)
	if org := orgDomain(domain); errors.Is(err, dmarc.ErrNoPolicy) && org != domain {
		return dmarc.LookupWithOptions(org, opts)
	}
	return record, err
}

// domainAligns reports whether checkDomain passes DMARC alignment against
// fromDomain. In relaxed mode (default) the organisational domains must match
// (RFC 7489 §3.1). In strict mode the domains must be identical.
func domainAligns(checkDomain, fromDomain string, relaxed bool) bool {
	a := strings.ToLower(checkDomain)
	b := strings.ToLower(fromDomain)
	if a == b {
		return true
	}
	if relaxed {
		return orgDomain(a) == orgDomain(b)
	}
	return false
}

// VerifyAuth runs SPF, DKIM, DMARC, and ARC checks on the email.
func VerifyAuth(ctx context.Context, cfg models.AuthConfig, remoteAddr net.Addr, from string, rawEmail []byte) (*models.AuthResult, error) {
	result := &models.AuthResult{
		SPF:   models.AuthNone,
		DKIM:  models.AuthNone,
		DMARC: models.AuthNone,
		ARC:   models.AuthNone,
	}

	var ip net.IP
	if tcpAddr, ok := remoteAddr.(*net.TCPAddr); ok {
		ip = tcpAddr.IP
	} else {
		host, _, _ := net.SplitHostPort(remoteAddr.String())
		ip = net.ParseIP(host)
	}

	// envelopeFromDomain is from the SMTP MAIL FROM command, used for SPF
	// and SPF-alignment in DMARC.
	envelopeFromDomain := ""
	if i := strings.LastIndexByte(from, '@'); i >= 0 {
		envelopeFromDomain = from[i+1:]
	}

	// hdrFromDomain is from the RFC5322 From: header, used for DMARC lookup
	// and alignment (RFC 7489 §6.6.1). Fall back to envelope domain only if the
	// header is absent, so there is no other sender it could be confused with.
	fromDomain, fromErr := headerFromDomain(rawEmail)
	hdrFromDomain := fromDomain
	if hdrFromDomain == "" && fromErr == nil {
		hdrFromDomain = envelopeFromDomain
	}

	// ARC is always checked, and must run before SPF and DMARC: a forwarder
	// breaks both, so results preserved by trusted sealers replace the live
	// checks. The headers prove nothing until the chain is verified.
	preservedSPF, preservedDMARC := models.AuthNone, models.AuthNone
	chain, err := verifyARC(ctx, rawEmail, arcLookupTXT)
	var tempErr arcTempError
	switch {
	case errors.As(err, &tempErr):
		slog.Warn("ARC check inconclusive (transient DNS failure)", "error", err, "from", from)
	case err != nil:
		result.ARC = models.AuthFail
		slog.Warn("ARC chain is invalid, ignoring it", "error", err, "from", from)
	case chain != nil:
		result.ARC = models.AuthPass
		if untrusted := chain.untrustedSealers(cfg.ARCTrustedSealers); len(untrusted) > 0 {
			slog.Info("ARC chain is valid but not every sealer is trusted, ignoring its results", "from", from, "untrusted_sealers", untrusted)
		} else {
			preservedSPF = chain.spfResult(envelopeFromDomain)
			preservedDMARC = chain.dmarcResult(fromDomain)
		}
	}
	metrics.AuthChecksTotal.WithLabelValues("arc", string(result.ARC)).Inc()

	// SPF check (RFC 7208).
	// For forwarded emails with a trusted ARC chain, use the original SPF
	// result rather than checking the forwarder's IP.
	if cfg.SPF.Enabled() && ip != nil && envelopeFromDomain != "" {
		if preservedSPF != models.AuthNone {
			result.SPF = preservedSPF
			slog.Info("SPF result (ARC-preserved)", "result", result.SPF, "from", from)
		} else {
			spfResult, err := spf.CheckHostWithSender(ip, envelopeFromDomain, from)
			if err != nil {
				slog.Warn("SPF check error", "error", err, "from", from)
			}
			switch spfResult {
			case spf.Pass:
				result.SPF = models.AuthPass
			case spf.Neutral, spf.None:
				// Neutral/None: domain makes no assertion; not a failure.
				result.SPF = models.AuthNone
			case spf.TempError:
				// RFC 7208 §2.6.6: transient DNS error; MUST NOT be treated as fail.
				result.SPF = models.AuthNone
				slog.Warn("SPF TempError (transient DNS failure)", "from", from)
			case spf.PermError:
				// RFC 7208 §2.6.7: permanent record error; treat as none, not fail.
				result.SPF = models.AuthNone
				slog.Warn("SPF PermError (misconfigured SPF record)", "from", from)
			default: // spf.Fail, spf.SoftFail
				result.SPF = models.AuthFail
			}
			slog.Info("SPF result", "result", result.SPF, "from", from, "ip", ip)
		}
		metrics.AuthChecksTotal.WithLabelValues("spf", string(result.SPF)).Inc()
		if cfg.SPF.Enforced() && result.SPF == models.AuthFail {
			metrics.AuthEnforcementFailuresTotal.WithLabelValues("spf").Inc()
			return result, fmt.Errorf("SPF check failed for %s", from)
		}
	}

	// DKIM check (RFC 6376).
	// Per RFC 6376 §6.1: a message is considered authenticated by DKIM if at
	// least one signature verifies successfully. We also collect the signing
	// domains of all passing signatures for DMARC alignment below.
	var dkimPassDomains []string
	if cfg.DKIM.Enabled() {
		verifications, err := dkim.VerifyWithOptions(bytes.NewReader(rawEmail), &dkim.VerifyOptions{MaxVerifications: maxDKIMSignatures})
		if err != nil {
			slog.Warn("DKIM verification error", "error", err)
		}
		if len(verifications) == 0 {
			result.DKIM = models.AuthNone
		} else {
			for _, v := range verifications {
				if v.Err == nil {
					result.DKIM = models.AuthPass
					dkimPassDomains = append(dkimPassDomains, strings.ToLower(v.Domain))
				} else {
					slog.Warn("DKIM signature failed", "domain", v.Domain, "error", v.Err)
				}
			}
			if result.DKIM != models.AuthPass {
				result.DKIM = models.AuthFail
			}
		}
		slog.Info("DKIM result", "result", result.DKIM, "from", from)
		metrics.AuthChecksTotal.WithLabelValues("dkim", string(result.DKIM)).Inc()
		if cfg.DKIM.Enforced() && result.DKIM == models.AuthFail {
			metrics.AuthEnforcementFailuresTotal.WithLabelValues("dkim").Inc()
			return result, fmt.Errorf("DKIM check failed for %s", from)
		}
	}

	// DMARC check (RFC 7489).
	// The lookup domain is the RFC5322 header From domain, not the envelope
	// from domain (RFC 7489 §6.6.1).
	// A message passes DMARC if SPF or DKIM passes with proper identifier
	// alignment to the header From domain (RFC 7489 §3.1).
	if cfg.DMARC.Enabled() && (hdrFromDomain != "" || fromErr != nil) {
		// For forwarded emails with a trusted ARC chain, use the DMARC result
		// preserved by the original receiving MTA if available. That server
		// already performed the correct alignment check against the original
		// message.
		if fromErr != nil {
			result.DMARC = models.AuthFail
			slog.Warn("DMARC failed: the sender is ambiguous", "error", fromErr, "from", from)
		} else if preservedDMARC != models.AuthNone {
			result.DMARC = preservedDMARC
			slog.Info("DMARC result (ARC-preserved)", "result", result.DMARC, "from", from)
		} else {
			record, err := lookupDMARC(hdrFromDomain)
			if err != nil {
				if dmarc.IsTempFail(err) {
					slog.Warn("DMARC lookup temp failure", "domain", hdrFromDomain, "error", err)
				}
				result.DMARC = models.AuthNone
			} else {
				spfRelaxed := record.SPFAlignment != dmarc.AlignmentStrict
				dkimRelaxed := record.DKIMAlignment != dmarc.AlignmentStrict

				// SPF alignment: envelope-from domain must align with header-from
				// domain (RFC 7489 §3.1.1).
				spfAligned := result.SPF == models.AuthPass &&
					domainAligns(envelopeFromDomain, hdrFromDomain, spfRelaxed)

				// DKIM alignment: at least one passing DKIM signature's d= domain
				// must align with the header-from domain (RFC 7489 §3.1.2).
				dkimAligned := false
				for _, d := range dkimPassDomains {
					if domainAligns(d, hdrFromDomain, dkimRelaxed) {
						dkimAligned = true
						break
					}
				}

				if spfAligned || dkimAligned {
					result.DMARC = models.AuthPass
				} else {
					result.DMARC = models.AuthFail
				}
			}
			slog.Info("DMARC result", "result", result.DMARC, "from", from)
		}
		metrics.AuthChecksTotal.WithLabelValues("dmarc", string(result.DMARC)).Inc()
		if cfg.DMARC.Enforced() && result.DMARC == models.AuthFail {
			metrics.AuthEnforcementFailuresTotal.WithLabelValues("dmarc").Inc()
			return result, fmt.Errorf("DMARC check failed for %s", from)
		}
	}

	return result, nil
}
