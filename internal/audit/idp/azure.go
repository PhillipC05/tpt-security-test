package idp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/tpt-security/tpt/internal/audit"
	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// AzureADAuditor checks MFA, Conditional Access, guest accounts, and privileged roles
// using the Microsoft Graph API.
// Required: tenant ID + a bearer token with Directory.Read.All and Policy.Read.All scopes.
type AzureADAuditor struct {
	tenantID string
	token    string
	mapper   *mapping.Mapper
}

func NewAzureADAuditor(tenantID, token string, mapper *mapping.Mapper) *AzureADAuditor {
	return &AzureADAuditor{tenantID: tenantID, token: token, mapper: mapper}
}

func (a *AzureADAuditor) Provider() string { return "azure-ad" }

func (a *AzureADAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck

	ca, err := a.checkConditionalAccessMFA(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("azure-ad conditional access: %w", err)
	}
	checks = append(checks, ca...)

	guests, err := a.checkGuestAccounts(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("azure-ad guests: %w", err)
	}
	checks = append(checks, guests...)

	admins, err := a.checkPrivilegedRoles(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("azure-ad privileged roles: %w", err)
	}
	checks = append(checks, admins...)

	return checks, nil
}

// --- Conditional Access MFA policy ---

type caPolicy struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
	State       string `json:"state"` // enabled / disabled / enabledForReportingButNotEnforced
	GrantControls *struct {
		BuiltInControls []string `json:"builtInControls"` // includes "mfa"
	} `json:"grantControls"`
}

func (a *AzureADAuditor) checkConditionalAccessMFA(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	var result struct {
		Value []caPolicy `json:"value"`
	}
	if err := a.get(ctx, "/v1.0/identity/conditionalAccess/policies", &result); err != nil {
		return nil, err
	}

	controls := a.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)
	mfaEnforced := false
	for _, p := range result.Value {
		if p.State != "enabled" {
			continue
		}
		if p.GrantControls == nil {
			continue
		}
		for _, ctrl := range p.GrantControls.BuiltInControls {
			if ctrl == "mfa" {
				mfaEnforced = true
			}
		}
	}

	evidence := fmt.Sprintf("Checked %d Conditional Access policies. MFA enforcement policy active: %v.", len(result.Value), mfaEnforced)

	return []audit.AuditCheck{{
		ID:          "azure-ad-ca-mfa",
		Title:       "Conditional Access policy enforces MFA",
		Description: "Azure AD / Entra Conditional Access MFA",
		Passed:      mfaEnforced,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Guest accounts ---

type msUser struct {
	ID              string    `json:"id"`
	UserPrincipalName string  `json:"userPrincipalName"`
	UserType        string    `json:"userType"` // "Guest" or "Member"
	SignInActivity  *struct {
		LastSignInDateTime time.Time `json:"lastSignInDateTime"`
	} `json:"signInActivity"`
}

func (a *AzureADAuditor) checkGuestAccounts(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	var result struct {
		Value []msUser `json:"value"`
	}
	if err := a.get(ctx, "/v1.0/users?$filter=userType eq 'Guest'&$select=id,userPrincipalName,userType,signInActivity&$top=100", &result); err != nil {
		return nil, err
	}

	controls := a.mapper.Map(db.CategoryConfig, db.SeverityMedium, frameworks)
	threshold := time.Now().AddDate(0, 0, -90)
	var stale []string
	for _, u := range result.Value {
		if u.SignInActivity == nil || u.SignInActivity.LastSignInDateTime.Before(threshold) {
			stale = append(stale, u.UserPrincipalName)
		}
	}

	passed := len(stale) == 0
	evidence := fmt.Sprintf("Guest accounts: %d total, %d inactive >90 days.", len(result.Value), len(stale))
	if len(stale) > 0 {
		shown := stale
		if len(shown) > 5 {
			shown = shown[:5]
		}
		evidence += fmt.Sprintf("\nSample: %v", shown)
	}

	return []audit.AuditCheck{{
		ID:          "azure-ad-stale-guests",
		Title:       "No guest accounts inactive for >90 days",
		Description: "Azure AD guest account review",
		Passed:      passed,
		Severity:    db.SeverityMedium,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Privileged roles ---

type roleAssignment struct {
	PrincipalID string `json:"principalId"`
	RoleDefinition struct {
		DisplayName string `json:"displayName"`
	} `json:"roleDefinition"`
}

func (a *AzureADAuditor) checkPrivilegedRoles(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	var result struct {
		Value []roleAssignment `json:"value"`
	}
	path := "/v1.0/roleManagement/directory/roleAssignments?$expand=roleDefinition&$filter=roleDefinition/isBuiltIn eq true"
	if err := a.get(ctx, path, &result); err != nil {
		return nil, err
	}

	controls := a.mapper.Map(db.CategoryConfig, db.SeverityMedium, frameworks)

	// Count Global Administrator assignments.
	globalAdmins := 0
	for _, r := range result.Value {
		if strings.Contains(r.RoleDefinition.DisplayName, "Global Administrator") {
			globalAdmins++
		}
	}

	// Best practice: ≤5 Global Admins, prefer PIM over permanent assignment.
	passed := globalAdmins > 0 && globalAdmins <= 5
	evidence := fmt.Sprintf("Total privileged role assignments: %d. Global Administrators: %d.", len(result.Value), globalAdmins)
	if globalAdmins > 5 {
		evidence += " Warning: more than 5 Global Admins is excessive. Consider using PIM."
	}

	return []audit.AuditCheck{{
		ID:          "azure-ad-privileged-roles",
		Title:       "Privileged role assignments within safe limits (≤5 Global Admins)",
		Description: "Azure AD privileged role review",
		Passed:      passed,
		Severity:    db.SeverityMedium,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Graph API helper ---

func (a *AzureADAuditor) get(ctx context.Context, path string, out interface{}) error {
	url := "https://graph.microsoft.com" + path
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
		return fmt.Errorf("graph API %s: HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
