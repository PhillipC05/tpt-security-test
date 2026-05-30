package idp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/tpt-security/tpt/internal/audit"
	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// Auth0Auditor checks MFA rules, password policy, and brute-force protection
// using the Auth0 Management API v2.
// Required: AUTH0_DOMAIN (e.g. example.auth0.com) + AUTH0_TOKEN (Management API token).
type Auth0Auditor struct {
	domain string
	token  string
	mapper *mapping.Mapper
}

func NewAuth0Auditor(domain, token string, mapper *mapping.Mapper) *Auth0Auditor {
	return &Auth0Auditor{domain: domain, token: token, mapper: mapper}
}

func (a *Auth0Auditor) Provider() string { return "auth0" }

func (a *Auth0Auditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck

	mfa, err := a.checkMFAPolicy(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("auth0 mfa: %w", err)
	}
	checks = append(checks, mfa...)

	pwd, err := a.checkPasswordPolicy(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("auth0 password policy: %w", err)
	}
	checks = append(checks, pwd...)

	bf, err := a.checkBruteForceProtection(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("auth0 brute force: %w", err)
	}
	checks = append(checks, bf...)

	return checks, nil
}

// --- MFA ---

type auth0Factor struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	TrialExpired bool `json:"trial_expired"`
}

func (a *Auth0Auditor) checkMFAPolicy(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	var factors []auth0Factor
	if err := a.get(ctx, "/api/v2/guardian/factors", &factors); err != nil {
		return nil, err
	}

	controls := a.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)

	var enabled []string
	for _, f := range factors {
		if f.Enabled {
			enabled = append(enabled, f.Name)
		}
	}

	passed := len(enabled) > 0
	evidence := fmt.Sprintf("Guardian factors checked: %d total. Enabled: %v.", len(factors), enabled)
	if !passed {
		evidence = "No MFA factors are enabled in Auth0 Guardian."
	}

	return []audit.AuditCheck{{
		ID:          "auth0-mfa-enabled",
		Title:       "MFA factors enabled via Auth0 Guardian",
		Description: "Auth0 Guardian MFA factor configuration",
		Passed:      passed,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Password policy ---

type auth0Connection struct {
	Name    string `json:"name"`
	Options struct {
		PasswordPolicy      string `json:"password_policy"`       // none / low / fair / good / excellent
		BruteForceProtection bool  `json:"brute_force_protection"`
	} `json:"options"`
}

func (a *Auth0Auditor) checkPasswordPolicy(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	var conns []auth0Connection
	if err := a.get(ctx, "/api/v2/connections?strategy=auth0&fields=name,options&include_fields=true", &conns); err != nil {
		return nil, err
	}

	controls := a.mapper.Map(db.CategoryConfig, db.SeverityMedium, frameworks)

	// Acceptable strength levels in ascending order.
	acceptable := map[string]bool{"fair": true, "good": true, "excellent": true}

	compliant := false
	evidence := "No Auth0 database connections found."
	for _, c := range conns {
		policy := c.Options.PasswordPolicy
		if policy == "" {
			policy = "none"
		}
		if acceptable[policy] {
			compliant = true
			evidence = fmt.Sprintf("Connection %q: password_policy=%q (meets minimum 'fair' threshold).", c.Name, policy)
		} else {
			evidence = fmt.Sprintf("Connection %q: password_policy=%q — should be at least 'fair'.", c.Name, policy)
		}
		break // report on the first (default) connection
	}

	return []audit.AuditCheck{{
		ID:          "auth0-password-policy",
		Title:       "Password policy strength is at least 'fair'",
		Description: "Auth0 database connection password policy",
		Passed:      compliant,
		Severity:    db.SeverityMedium,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Brute force protection ---

func (a *Auth0Auditor) checkBruteForceProtection(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	var conns []auth0Connection
	if err := a.get(ctx, "/api/v2/connections?strategy=auth0&fields=name,options&include_fields=true", &conns); err != nil {
		return nil, err
	}

	controls := a.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)

	passed := false
	evidence := "No Auth0 database connections found."
	for _, c := range conns {
		if c.Options.BruteForceProtection {
			passed = true
			evidence = fmt.Sprintf("Connection %q: brute_force_protection is enabled.", c.Name)
		} else {
			evidence = fmt.Sprintf("Connection %q: brute_force_protection is disabled.", c.Name)
		}
		break
	}

	return []audit.AuditCheck{{
		ID:          "auth0-brute-force-protection",
		Title:       "Brute-force protection enabled on database connection",
		Description: "Auth0 brute-force protection setting",
		Passed:      passed,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Management API helper ---

func (a *Auth0Auditor) get(ctx context.Context, path string, out interface{}) error {
	url := fmt.Sprintf("https://%s%s", a.domain, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("auth0 API %s: HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
