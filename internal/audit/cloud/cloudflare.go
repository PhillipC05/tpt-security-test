package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/tpt-security/tpt/internal/audit"
	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// CloudflareAuditor audits Cloudflare zones and account settings via the v4 API.
type CloudflareAuditor struct {
	token  string
	zoneID string // empty = audit all zones
	mapper *mapping.Mapper
}

func NewCloudflareAuditor(token, zoneID string, mapper *mapping.Mapper) *CloudflareAuditor {
	return &CloudflareAuditor{token: token, zoneID: zoneID, mapper: mapper}
}

func (c *CloudflareAuditor) Provider() string { return "cloudflare" }

func (c *CloudflareAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	zones, err := c.getZones(ctx)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: list zones: %w", err)
	}

	var checks []audit.AuditCheck
	for _, zone := range zones {
		checks = append(checks, c.checkSSLMode(ctx, zone, opts))
		checks = append(checks, c.checkDNSSEC(ctx, zone, opts))
		checks = append(checks, c.checkHSTS(ctx, zone, opts))
	}
	checks = append(checks, c.checkAccountTwoFactor(ctx, opts))
	return checks, nil
}

type cfZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cfResponse struct {
	Result  json.RawMessage `json:"result"`
	Success bool            `json:"success"`
	Errors  []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

func (c *CloudflareAuditor) getZones(ctx context.Context) ([]cfZone, error) {
	if c.zoneID != "" {
		return []cfZone{{ID: c.zoneID, Name: c.zoneID}}, nil
	}
	var zones []cfZone
	err := c.getResult(ctx, "/client/v4/zones?per_page=50", &zones)
	return zones, err
}

func (c *CloudflareAuditor) checkSSLMode(ctx context.Context, zone cfZone, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityHigh
	var setting struct {
		Value string `json:"value"`
	}
	err := c.getResult(ctx, fmt.Sprintf("/client/v4/zones/%s/settings/ssl", zone.ID), &setting)
	if err != nil {
		return c.errCheck(fmt.Sprintf("cf-ssl-%s", zone.ID), fmt.Sprintf("SSL Mode — %s", zone.Name), err, sev, opts)
	}

	passed := setting.Value == "full_strict" || setting.Value == "strict"
	evidence := fmt.Sprintf("Zone %s: SSL mode = %q (want: full_strict)", zone.Name, setting.Value)

	return audit.AuditCheck{
		ID: fmt.Sprintf("cf-ssl-%s", zone.ID),
		Title: fmt.Sprintf("SSL Mode Full (Strict) — %s", zone.Name),
		Description: "Cloudflare SSL mode should be 'Full (Strict)' to ensure end-to-end encryption",
		Passed: passed, Severity: sev, Category: db.CategoryCrypto,
		Evidence: evidence,
		Controls: c.mapper.Map(db.CategoryCrypto, sev, opts.Frameworks),
	}
}

func (c *CloudflareAuditor) checkDNSSEC(ctx context.Context, zone cfZone, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityMedium
	var dnssec struct {
		Status string `json:"status"`
	}
	err := c.getResult(ctx, fmt.Sprintf("/client/v4/zones/%s/dnssec", zone.ID), &dnssec)
	if err != nil {
		return c.errCheck(fmt.Sprintf("cf-dnssec-%s", zone.ID), fmt.Sprintf("DNSSEC — %s", zone.Name), err, sev, opts)
	}

	passed := dnssec.Status == "active"
	evidence := fmt.Sprintf("Zone %s: DNSSEC status = %q", zone.Name, dnssec.Status)

	return audit.AuditCheck{
		ID: fmt.Sprintf("cf-dnssec-%s", zone.ID),
		Title: fmt.Sprintf("DNSSEC Enabled — %s", zone.Name),
		Description: "DNSSEC should be active to prevent DNS spoofing attacks",
		Passed: passed, Severity: sev, Category: db.CategoryNetwork,
		Evidence: evidence,
		Controls: c.mapper.Map(db.CategoryNetwork, sev, opts.Frameworks),
	}
}

func (c *CloudflareAuditor) checkHSTS(ctx context.Context, zone cfZone, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityMedium
	var setting struct {
		Value struct {
			StrictTransportSecurity struct {
				Enabled    bool `json:"enabled"`
				MaxAge     int  `json:"max_age"`
				Preload    bool `json:"preload"`
			} `json:"strict_transport_security"`
		} `json:"value"`
	}
	err := c.getResult(ctx, fmt.Sprintf("/client/v4/zones/%s/settings/security_header", zone.ID), &setting)
	if err != nil {
		return c.errCheck(fmt.Sprintf("cf-hsts-%s", zone.ID), fmt.Sprintf("HSTS — %s", zone.Name), err, sev, opts)
	}

	hsts := setting.Value.StrictTransportSecurity
	passed := hsts.Enabled && hsts.MaxAge >= 31536000
	evidence := fmt.Sprintf("Zone %s: HSTS enabled=%v, max_age=%d, preload=%v",
		zone.Name, hsts.Enabled, hsts.MaxAge, hsts.Preload)

	return audit.AuditCheck{
		ID: fmt.Sprintf("cf-hsts-%s", zone.ID),
		Title: fmt.Sprintf("HSTS Enabled (max_age ≥ 1 year) — %s", zone.Name),
		Description: "HTTP Strict Transport Security should be enabled with max_age ≥ 31536000",
		Passed: passed, Severity: sev, Category: db.CategoryCrypto,
		Evidence: evidence,
		Controls: c.mapper.Map(db.CategoryCrypto, sev, opts.Frameworks),
	}
}

func (c *CloudflareAuditor) checkAccountTwoFactor(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityHigh

	// Get account ID first
	var accounts []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := c.getResult(ctx, "/client/v4/accounts?per_page=1", &accounts); err != nil || len(accounts) == 0 {
		return c.errCheck("cf-2fa", "Account 2FA Enforcement", fmt.Errorf("could not retrieve account"), sev, opts)
	}

	var members []struct {
		User struct {
			Email         string `json:"email"`
			TwoFactorEnabled bool `json:"two_factor_authentication_enabled"`
		} `json:"user"`
	}
	err := c.getResult(ctx, fmt.Sprintf("/client/v4/accounts/%s/members?per_page=100", accounts[0].ID), &members)
	if err != nil {
		return c.errCheck("cf-2fa", "Account 2FA Enforcement", err, sev, opts)
	}

	var no2fa []string
	for _, m := range members {
		if !m.User.TwoFactorEnabled {
			no2fa = append(no2fa, m.User.Email)
		}
	}

	passed := len(no2fa) == 0
	evidence := fmt.Sprintf("Checked %d account member(s).", len(members))
	if len(no2fa) > 0 {
		evidence += "\nMembers without 2FA:\n" + strings.Join(no2fa, "\n")
	}

	return audit.AuditCheck{
		ID: "cf-2fa", Title: "All Account Members Have 2FA Enabled",
		Description: "All Cloudflare account members should have two-factor authentication enabled",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: c.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (c *CloudflareAuditor) getResult(ctx context.Context, path string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.cloudflare.com"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")

	hc := &http.Client{Timeout: 20 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	var cfResp cfResponse
	if err := json.Unmarshal(body, &cfResp); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	if !cfResp.Success && len(cfResp.Errors) > 0 {
		return fmt.Errorf("cloudflare API error: %s", cfResp.Errors[0].Message)
	}
	return json.Unmarshal(cfResp.Result, out)
}

func (c *CloudflareAuditor) errCheck(id, title string, err error, sev db.Severity, opts audit.AuditOptions) audit.AuditCheck {
	return audit.AuditCheck{
		ID: id, Title: title,
		Passed: false, Severity: sev, Category: db.CategoryConfig,
		Evidence: fmt.Sprintf("Check failed: %v", err),
		Controls: c.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

// re-export for cross-file use
var _ = db.CategoryCrypto
