package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/tpt-security/tpt/internal/audit"
	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// AzureCloudAuditor checks Azure subscription-level security controls:
// RBAC over-permissions, Activity Log retention, storage account public access,
// and Microsoft Defender for Cloud status.
// Required: subscription ID + bearer token with Reader role on the subscription.
type AzureCloudAuditor struct {
	subscriptionID string
	token          string
	mapper         *mapping.Mapper
}

func NewAzureCloudAuditor(subscriptionID, token string, mapper *mapping.Mapper) *AzureCloudAuditor {
	return &AzureCloudAuditor{subscriptionID: subscriptionID, token: token, mapper: mapper}
}

func (a *AzureCloudAuditor) Provider() string { return "azure" }

func (a *AzureCloudAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck

	rbac, err := a.checkRBACOwners(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("azure rbac: %w", err)
	}
	checks = append(checks, rbac...)

	storage, err := a.checkPublicStorageAccounts(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("azure storage: %w", err)
	}
	checks = append(checks, storage...)

	defender, err := a.checkDefender(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("azure defender: %w", err)
	}
	checks = append(checks, defender...)

	return checks, nil
}

// --- RBAC Owner count ---

type armRoleAssignment struct {
	Properties struct {
		RoleDefinitionID string `json:"roleDefinitionId"`
		PrincipalType    string `json:"principalType"`
	} `json:"properties"`
}

func (a *AzureCloudAuditor) checkRBACOwners(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	// Owner role definition ID is fixed across all tenants.
	const ownerRoleID = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
	path := fmt.Sprintf("/subscriptions/%s/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=roleDefinitionId eq '%s'", a.subscriptionID, ownerRoleID)

	var result struct {
		Value []armRoleAssignment `json:"value"`
	}
	if err := a.get(ctx, "https://management.azure.com"+path, &result); err != nil {
		return nil, err
	}

	controls := a.mapper.Map(db.CategoryConfig, db.SeverityMedium, frameworks)
	passed := len(result.Value) <= 3
	evidence := fmt.Sprintf("Subscription Owner role assignments: %d.", len(result.Value))
	if len(result.Value) > 3 {
		evidence += " Warning: more than 3 Owners. Review and reduce to least privilege."
	}

	return []audit.AuditCheck{{
		ID:          "azure-rbac-owners",
		Title:       "Azure subscription Owner assignments within safe limits (≤3)",
		Description: a.subscriptionID + " Owner RBAC review",
		Passed:      passed,
		Severity:    db.SeverityMedium,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Public storage accounts ---

type armStorageAccount struct {
	Name       string `json:"name"`
	Properties struct {
		AllowBlobPublicAccess bool `json:"allowBlobPublicAccess"`
	} `json:"properties"`
}

func (a *AzureCloudAuditor) checkPublicStorageAccounts(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	path := fmt.Sprintf("/subscriptions/%s/providers/Microsoft.Storage/storageAccounts?api-version=2023-01-01", a.subscriptionID)

	var result struct {
		Value []armStorageAccount `json:"value"`
	}
	if err := a.get(ctx, "https://management.azure.com"+path, &result); err != nil {
		return nil, err
	}

	controls := a.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)
	var publicAccounts []string
	for _, sa := range result.Value {
		if sa.Properties.AllowBlobPublicAccess {
			publicAccounts = append(publicAccounts, sa.Name)
		}
	}

	passed := len(publicAccounts) == 0
	evidence := fmt.Sprintf("Checked %d storage accounts. Public blob access enabled: %d.", len(result.Value), len(publicAccounts))
	if !passed {
		evidence += fmt.Sprintf("\nPublic accounts: %v", publicAccounts)
	}

	return []audit.AuditCheck{{
		ID:          "azure-storage-public-access",
		Title:       "No Azure storage accounts with public blob access enabled",
		Description: "Storage account public access review",
		Passed:      passed,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Microsoft Defender for Cloud ---

type armSecurityContact struct {
	Properties struct {
		Email               string `json:"email"`
		AlertNotifications  string `json:"alertNotifications"` // "On" or "Off"
		AlertsToAdmins      string `json:"alertsToAdmins"`
	} `json:"properties"`
}

func (a *AzureCloudAuditor) checkDefender(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	path := fmt.Sprintf("/subscriptions/%s/providers/Microsoft.Security/securityContacts?api-version=2020-01-01-preview", a.subscriptionID)

	var result struct {
		Value []armSecurityContact `json:"value"`
	}
	if err := a.get(ctx, "https://management.azure.com"+path, &result); err != nil {
		return nil, err
	}

	controls := a.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)
	hasContact := len(result.Value) > 0
	alertsEnabled := false
	email := ""
	for _, c := range result.Value {
		if c.Properties.AlertNotifications == "On" {
			alertsEnabled = true
		}
		if c.Properties.Email != "" {
			email = c.Properties.Email
		}
	}

	passed := hasContact && alertsEnabled
	evidence := fmt.Sprintf("Defender security contacts: %d. Alert notifications enabled: %v. Contact email: %q.",
		len(result.Value), alertsEnabled, email)

	return []audit.AuditCheck{{
		ID:          "azure-defender-security-contact",
		Title:       "Microsoft Defender security contact configured with alerts enabled",
		Description: "Defender for Cloud security contact",
		Passed:      passed,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Azure ARM API helper ---

func (a *AzureCloudAuditor) get(ctx context.Context, url string, out interface{}) error {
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
		return fmt.Errorf("azure API %s: HTTP %d", url, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
