package smtp

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"blitiri.com.ar/go/spf"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/gowthamgts/mailrelay/internal/models"
)

// The functions here explain auth results to the people reading them in the web
// UI. The text also reaches webhooks and MCP clients, so it must not repeat
// anything the sender wrote except valid domain names.

const (
	explainOff        = "Not checked, because this check is off."
	explainTrustedARC = "This is the result a trusted forwarder saw when the email reached it."
)

// showDomain returns a sender-supplied domain for display.
func showDomain(domain string) string {
	if d, err := asciiDomain(domain); err == nil {
		return d
	}
	return "an invalid domain"
}

// showDomains lists the distinct domains, naming at most three.
func showDomains(domains []string) string {
	const most = 3
	var names []string
	for _, d := range domains {
		if d = showDomain(d); !slices.Contains(names, d) {
			names = append(names, d)
		}
	}
	if extra := len(names) - most; extra > 0 {
		names = append(names[:most], fmt.Sprintf("%d more", extra))
	}
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
}

func explainSPF(result spf.Result, ip net.IP, domain string) string {
	domain = showDomain(domain)
	switch result {
	case spf.Pass:
		return fmt.Sprintf("%s is allowed to send mail for %s.", ip, domain)
	case spf.Fail:
		return fmt.Sprintf("%s isn't allowed to send mail for %s. This is normal if the email was forwarded.", ip, domain)
	case spf.SoftFail:
		return fmt.Sprintf("%s probably isn't allowed to send mail for %s (softfail). This is normal if the email was forwarded.", ip, domain)
	case spf.Neutral:
		return fmt.Sprintf("The SPF record of %s doesn't say whether %s may send mail for it.", domain, ip)
	case spf.TempError:
		return fmt.Sprintf("The SPF record of %s couldn't be looked up because DNS failed.", domain)
	case spf.PermError:
		return fmt.Sprintf("The SPF record of %s has an error in it.", domain)
	default:
		return fmt.Sprintf("%s has no SPF record.", domain)
	}
}

func explainDKIM(verifications []*dkim.Verification) string {
	var passed, sentences []string
	for _, v := range verifications {
		if v.Err == nil {
			passed = append(passed, v.Domain)
			continue
		}
		s := explainDKIMError(v.Err, showDomain(v.Domain))
		if !slices.Contains(sentences, s) {
			sentences = append(sentences, s)
		}
	}
	switch {
	case len(passed) > 0:
		return fmt.Sprintf("Signed by %s, and unchanged since.", showDomains(passed))
	case len(sentences) > 0:
		return strings.Join(sentences, " ")
	default:
		return "The email isn't signed."
	}
}

// explainDKIMError goes by the library's messages, as it has no other way to
// tell failures apart. They can quote the sender, so they aren't shown.
func explainDKIMError(err error, domain string) string {
	msg := err.Error()
	switch {
	case dkim.IsTempFail(err):
		return fmt.Sprintf("The signing key of %s couldn't be looked up because DNS failed.", domain)
	case errors.Is(err, errTooManySignedHeaders):
		return "A signature wasn't checked because it lists too many headers."
	case strings.Contains(msg, errDKIMKeyTooLong.Error()):
		return fmt.Sprintf("The signing key of %s is too large to check.", domain)
	case strings.Contains(msg, "body hash did not verify"):
		return fmt.Sprintf("The body was changed after %s signed it.", domain)
	case strings.Contains(msg, "signature did not verify"):
		return fmt.Sprintf("The signature of %s doesn't match. The headers were changed after signing, or it's forged.", domain)
	case strings.Contains(msg, "signature has expired"):
		return fmt.Sprintf("The signature of %s has expired.", domain)
	case strings.Contains(msg, "no key for signature"), strings.Contains(msg, "no valid key"), strings.Contains(msg, "key revoked"):
		return fmt.Sprintf("%s doesn't publish the key this email was signed with.", domain)
	default:
		return fmt.Sprintf("The signature of %s isn't valid.", domain)
	}
}

// rejection is the error for an email that failed an enforced check.
type rejection struct {
	reply  string // for the sending server
	reason string // for the people reading it in the web UI
}

func (r *rejection) Error() string { return r.reply }

// newRejection explains why the named check rejected an email, including why
// DMARC didn't overrule an SPF or DKIM failure.
func newRejection(check, from string, cfg models.AuthConfig, result *models.AuthResult) *rejection {
	r := &rejection{reply: fmt.Sprintf("%s check failed", check)}
	if from != "" {
		r.reply += " for " + from
	}
	r.reason = check + " failed, and it's set to enforce."
	if check == "DMARC" {
		return r
	}
	switch {
	case !cfg.DMARC.Enabled():
		r.reason += " A DMARC pass would have overruled this, but the DMARC check is off."
	case result.DMARC == models.AuthFail:
		r.reason += " A DMARC pass would have overruled this, but DMARC failed too."
	default:
		r.reason += " A DMARC pass would have overruled this, but the sender has no DMARC record."
	}
	return r
}
