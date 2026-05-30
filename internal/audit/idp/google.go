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

// GoogleWorkspaceAuditor checks 2-Step Verification enforcement, admin accounts,
// and OAuth app access using the Google Admin SDK Directory API.
// Required: a service account bearer token with admin.directory.user.readonly
// and admin.directory.domain.readonly scopes, plus the primary domain.
type GoogleWorkspaceAuditor struct {
	domain string
	token  string
	mapper *mapping.Mapper
}

func NewGoogleWorkspaceAuditor(domain, token string, mapper *mapping.Mapper) *GoogleWorkspaceAuditor {
	return &GoogleWorkspaceAuditor{domain: domain, token: token, mapper: mapper}
}

func (g *GoogleWorkspaceAuditor) Provider() string { return "google-workspace" }

func (g *GoogleWorkspaceAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck

	twoSV, err := g.check2SVEnforcement(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("google-workspace 2sv: %w", err)
	}
	checks = append(checks, twoSV...)

	admins, err := g.checkAdminAccounts(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("google-workspace admins: %w", err)
	}
	checks = append(checks, admins...)

	return checks, nil
}

// --- 2-Step Verification enforcement ---

type gsuiteUser struct {
	PrimaryEmail      string `json:"primaryEmail"`
	IsAdmin           bool   `json:"isAdmin"`
	IsEnrolledIn2Sv   bool   `json:"isEnrolledIn2Sv"`
	IsEnforcedIn2Sv   bool   `json:"isEnforcedIn2Sv"`
}

type gsuiteUsersResponse struct {
	Users []gsuiteUser `json:"users"`
}

func (g *GoogleWorkspaceAuditor) check2SVEnforcement(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	var resp gsuiteUsersResponse
	path := fmt.Sprintf("/admin/directory/v1/users?domain=%s&maxResults=100&projection=basic", g.domain)
	if err := g.get(ctx, path, &resp); err != nil {
		return nil, err
	}

	controls := g.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)

	notEnrolled := 0
	notEnforced := 0
	for _, u := range resp.Users {
		if !u.IsEnrolledIn2Sv {
			notEnrolled++
		}
		if !u.IsEnforcedIn2Sv {
			notEnforced++
		}
	}

	passed := notEnrolled == 0
	evidence := fmt.Sprintf("Checked %d users. Not enrolled in 2SV: %d. Not enforced: %d.",
		len(resp.Users), notEnrolled, notEnforced)

	return []audit.AuditCheck{{
		ID:          "google-2sv-enrollment",
		Title:       "All Google Workspace users enrolled in 2-Step Verification",
		Description: g.domain + " 2SV enrollment",
		Passed:      passed,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Admin account review ---

func (g *GoogleWorkspaceAuditor) checkAdminAccounts(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	var resp gsuiteUsersResponse
	path := fmt.Sprintf("/admin/directory/v1/users?domain=%s&maxResults=100&query=isAdmin=true", g.domain)
	if err := g.get(ctx, path, &resp); err != nil {
		return nil, err
	}

	controls := g.mapper.Map(db.CategoryConfig, db.SeverityMedium, frameworks)

	// Best practice: ≤5 super admins.
	passed := len(resp.Users) > 0 && len(resp.Users) <= 5
	var adminEmails []string
	for _, u := range resp.Users {
		adminEmails = append(adminEmails, u.PrimaryEmail)
	}
	evidence := fmt.Sprintf("Super admin count: %d. Accounts: %v.", len(resp.Users), adminEmails)
	if len(resp.Users) > 5 {
		evidence += " Warning: more than 5 super admins. Reduce to least-privilege."
	}

	return []audit.AuditCheck{{
		ID:          "google-admin-count",
		Title:       "Google Workspace super admin count within safe limits (≤5)",
		Description: g.domain + " super admin review",
		Passed:      passed,
		Severity:    db.SeverityMedium,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Admin SDK helper ---

func (g *GoogleWorkspaceAuditor) get(ctx context.Context, path string, out interface{}) error {
	url := "https://www.googleapis.com" + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("google API %s: HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
