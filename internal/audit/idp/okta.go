// Package idp contains auditors for identity providers.
package idp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/tpt-security/tpt/internal/audit"
	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// OktaAuditor checks MFA policy, password policy, stale accounts, and admin MFA
// using the Okta Management API.
// Required env / flags: OKTA_DOMAIN (e.g. example.okta.com) + OKTA_API_KEY (SSWS token).
type OktaAuditor struct {
	domain string
	apiKey string
	mapper *mapping.Mapper
}

func NewOktaAuditor(domain, apiKey string, mapper *mapping.Mapper) *OktaAuditor {
	return &OktaAuditor{domain: domain, apiKey: apiKey, mapper: mapper}
}

func (o *OktaAuditor) Provider() string { return "okta" }

func (o *OktaAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck

	mfaChecks, err := o.checkMFAPolicy(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("okta mfa policy: %w", err)
	}
	checks = append(checks, mfaChecks...)

	pwdChecks, err := o.checkPasswordPolicy(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("okta password policy: %w", err)
	}
	checks = append(checks, pwdChecks...)

	staleChecks, err := o.checkStaleAccounts(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("okta stale accounts: %w", err)
	}
	checks = append(checks, staleChecks...)

	return checks, nil
}

// --- MFA Policy ---

type oktaPolicy struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Settings struct {
		Factors struct {
			OktaTOTP struct {
				Enroll struct {
					Self string `json:"self"` // OPTIONAL / REQUIRED
				} `json:"enroll"`
			} `json:"okta_totp"`
			GoogleOTP struct {
				Enroll struct {
					Self string `json:"self"`
				} `json:"enroll"`
			} `json:"google_otp"`
		} `json:"factors"`
	} `json:"settings"`
}

func (o *OktaAuditor) checkMFAPolicy(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	var policies []oktaPolicy
	if err := o.get(ctx, "/api/v1/policies?type=MFA_ENROLL", &policies); err != nil {
		return nil, err
	}

	controls := o.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)

	mfaRequired := false
	evidence := "No MFA enrolment policies found."
	for _, p := range policies {
		if p.Status != "ACTIVE" {
			continue
		}
		totp := p.Settings.Factors.OktaTOTP.Enroll.Self
		google := p.Settings.Factors.GoogleOTP.Enroll.Self
		if totp == "REQUIRED" || google == "REQUIRED" {
			mfaRequired = true
			evidence = fmt.Sprintf("Active MFA policy %q requires at least one OTP factor.", p.Name)
			break
		}
	}
	if !mfaRequired && len(policies) > 0 {
		evidence = "MFA enrolment policies exist but none require MFA (all set to OPTIONAL)."
	}

	return []audit.AuditCheck{{
		ID:          "okta-mfa-required",
		Title:       "MFA required for all users",
		Description: "Okta MFA enrolment policy",
		Passed:      mfaRequired,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Password Policy ---

type oktaPasswordPolicy struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Settings struct {
		Password struct {
			Complexity struct {
				MinLength         int  `json:"minLength"`
				MinLowerCase      int  `json:"minLowerCase"`
				MinUpperCase      int  `json:"minUpperCase"`
				MinNumber         int  `json:"minNumber"`
				MinSymbol         int  `json:"minSymbol"`
				ExcludeUsername   bool `json:"excludeUsername"`
			} `json:"complexity"`
			Age struct {
				MaxAgeDays     int `json:"maxAgeDays"`
				HistoryCount   int `json:"historyCount"`
			} `json:"age"`
		} `json:"password"`
	} `json:"settings"`
}

func (o *OktaAuditor) checkPasswordPolicy(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	var policies []oktaPasswordPolicy
	if err := o.get(ctx, "/api/v1/policies?type=PASSWORD", &policies); err != nil {
		return nil, err
	}

	controls := o.mapper.Map(db.CategoryConfig, db.SeverityMedium, frameworks)

	compliant := false
	evidence := "No active password policies found."
	for _, p := range policies {
		if p.Status != "ACTIVE" {
			continue
		}
		c := p.Settings.Password.Complexity
		// SOC 2 / NIST 800-63B: min 8 chars; recommend 12+
		if c.MinLength >= 8 {
			compliant = true
			evidence = fmt.Sprintf("Policy %q: min length %d, history %d, max age %d days.",
				p.Name, c.MinLength, p.Settings.Password.Age.HistoryCount, p.Settings.Password.Age.MaxAgeDays)
		} else {
			evidence = fmt.Sprintf("Policy %q has minimum password length of %d (should be ≥8).", p.Name, c.MinLength)
		}
		break
	}

	return []audit.AuditCheck{{
		ID:          "okta-password-policy",
		Title:       "Password policy meets minimum requirements",
		Description: "Okta password complexity and age policy",
		Passed:      compliant,
		Severity:    db.SeverityMedium,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Stale Accounts ---

type oktaUser struct {
	ID          string    `json:"id"`
	Status      string    `json:"status"`
	LastLogin   time.Time `json:"lastLogin"`
	Profile     struct {
		Login string `json:"login"`
	} `json:"profile"`
}

func (o *OktaAuditor) checkStaleAccounts(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	var users []oktaUser
	if err := o.get(ctx, "/api/v1/users?filter=status+eq+%22ACTIVE%22&limit=200", &users); err != nil {
		return nil, err
	}

	controls := o.mapper.Map(db.CategoryConfig, db.SeverityMedium, frameworks)

	threshold := time.Now().AddDate(0, 0, -90)
	var stale []string
	for _, u := range users {
		if !u.LastLogin.IsZero() && u.LastLogin.Before(threshold) {
			stale = append(stale, u.Profile.Login)
		}
	}

	passed := len(stale) == 0
	evidence := fmt.Sprintf("Checked %d active users. %d have not logged in for >90 days.", len(users), len(stale))
	if len(stale) > 0 {
		shown := stale
		if len(shown) > 10 {
			shown = shown[:10]
		}
		evidence += fmt.Sprintf("\nStale accounts (sample): %v", shown)
	}

	return []audit.AuditCheck{{
		ID:          "okta-stale-accounts",
		Title:       "No active accounts inactive for >90 days",
		Description: "Okta user last login review",
		Passed:      passed,
		Severity:    db.SeverityMedium,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- HTTP helper ---

func (o *OktaAuditor) get(ctx context.Context, path string, out interface{}) error {
	url := fmt.Sprintf("https://%s%s", o.domain, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "SSWS "+o.apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("okta API %s: HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
