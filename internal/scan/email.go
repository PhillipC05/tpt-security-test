package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// EmailScanner checks SPF, DKIM (common selectors) and DMARC DNS records
// for a domain using the standard library resolver.
type EmailScanner struct {
	mapper *mapping.Mapper
}

func NewEmailScanner(mapper *mapping.Mapper) *EmailScanner {
	return &EmailScanner{mapper: mapper}
}

func (e *EmailScanner) Name() string { return "email" }

func (e *EmailScanner) IsAvailable(_ context.Context) bool { return true }

func (e *EmailScanner) Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error) {
	domain := target.Host

	var findings []db.Finding

	if f := e.checkSPF(ctx, domain, opts); f != nil {
		findings = append(findings, *f)
	}
	if f := e.checkDMARC(ctx, domain, opts); f != nil {
		findings = append(findings, *f)
	}
	findings = append(findings, e.checkDKIM(ctx, domain, opts)...)

	return findings, nil
}

func (e *EmailScanner) checkSPF(ctx context.Context, domain string, opts ScanOptions) *db.Finding {
	records, err := net.DefaultResolver.LookupTXT(ctx, domain)
	if err != nil {
		return nil
	}

	for _, r := range records {
		if strings.HasPrefix(r, "v=spf1") {
			// SPF record exists — check for common misconfigurations
			if strings.Contains(r, "+all") {
				return e.finding(
					fmt.Sprintf("spf-plusall-%d", time.Now().UnixNano()),
					"SPF Record Uses +all (Permissive)",
					db.SeverityHigh,
					domain,
					fmt.Sprintf("SPF record: %s\n\n+all allows any host to send email as this domain.", r),
					"Change +all to ~all (softfail) or -all (fail) to prevent email spoofing.",
					opts,
				)
			}
			return nil // SPF exists and looks sane
		}
	}

	// No SPF record found
	return e.finding(
		fmt.Sprintf("spf-missing-%d", time.Now().UnixNano()),
		"Missing SPF DNS Record",
		db.SeverityMedium,
		domain,
		fmt.Sprintf("No v=spf1 TXT record found for domain %q.", domain),
		`Publish an SPF TXT record, e.g.: "v=spf1 include:_spf.google.com ~all"`,
		opts,
	)
}

func (e *EmailScanner) checkDMARC(ctx context.Context, domain string, opts ScanOptions) *db.Finding {
	dmarcDomain := "_dmarc." + domain
	records, err := net.DefaultResolver.LookupTXT(ctx, dmarcDomain)
	if err != nil || len(records) == 0 {
		return e.finding(
			fmt.Sprintf("dmarc-missing-%d", time.Now().UnixNano()),
			"Missing DMARC DNS Record",
			db.SeverityMedium,
			domain,
			fmt.Sprintf("No DMARC TXT record found at %q.", dmarcDomain),
			`Publish a DMARC record, e.g.: "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"`,
			opts,
		)
	}

	for _, r := range records {
		if strings.HasPrefix(r, "v=DMARC1") {
			if strings.Contains(r, "p=none") {
				return e.finding(
					fmt.Sprintf("dmarc-none-%d", time.Now().UnixNano()),
					"DMARC Policy Set to None (Monitor Only)",
					db.SeverityLow,
					domain,
					fmt.Sprintf("DMARC record: %s\n\np=none only monitors; it does not quarantine or reject spoofed email.", r),
					"Escalate DMARC policy to p=quarantine or p=reject once monitoring confirms no legitimate mail is failing.",
					opts,
				)
			}
		}
	}
	return nil
}

// commonDKIMSelectors are selector names commonly used by mail providers.
var commonDKIMSelectors = []string{
	"default", "google", "mail", "selector1", "selector2",
	"k1", "k2", "dkim", "smtp", "s1", "s2",
}

func (e *EmailScanner) checkDKIM(ctx context.Context, domain string, opts ScanOptions) []db.Finding {
	for _, sel := range commonDKIMSelectors {
		dkimDomain := fmt.Sprintf("%s._domainkey.%s", sel, domain)
		records, err := net.DefaultResolver.LookupTXT(ctx, dkimDomain)
		if err != nil {
			continue
		}
		for _, r := range records {
			if strings.Contains(r, "v=DKIM1") {
				// Found a valid DKIM record — check key length hint
				if strings.Contains(r, "k=rsa") && !strings.Contains(r, "p=") {
					return []db.Finding{*e.finding(
						fmt.Sprintf("dkim-invalid-%d", time.Now().UnixNano()),
						"DKIM Record Missing Public Key",
						db.SeverityMedium,
						domain,
						fmt.Sprintf("DKIM record at %s is missing the p= (public key) field: %s", dkimDomain, r),
						"Re-publish the DKIM record with the correct public key in the p= field.",
						opts,
					)}
				}
				return nil // Valid DKIM found
			}
		}
	}

	// No DKIM found on common selectors
	return []db.Finding{*e.finding(
		fmt.Sprintf("dkim-missing-%d", time.Now().UnixNano()),
		"No DKIM Record Found on Common Selectors",
		db.SeverityMedium,
		domain,
		fmt.Sprintf("No DKIM TXT record found for domain %q on selectors: %s", domain, strings.Join(commonDKIMSelectors, ", ")),
		"Configure DKIM signing on your mail server and publish the public key as a TXT record at <selector>._domainkey.<domain>.",
		opts,
	)}
}

func (e *EmailScanner) finding(id, title string, sev db.Severity, domain string, evidence, remediation string, opts ScanOptions) *db.Finding {
	controls := e.mapper.Map(db.CategoryEmail, sev, opts.Frameworks)
	controlsJSON, _ := json.Marshal(controls)
	return &db.Finding{
		ID:            id,
		Title:         title,
		Severity:      sev,
		CVSS:          cvssFromSeverity(sev),
		AffectedAsset: domain,
		Category:      db.CategoryEmail,
		Evidence:      evidence,
		Remediation:   remediation,
		Scanner:       "email",
		Controls:      string(controlsJSON),
		Status:        db.StatusOpen,
		DiscoveredAt:  time.Now(),
	}
}
