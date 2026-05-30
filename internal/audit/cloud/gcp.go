package cloud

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

// GCPAuditor checks key security controls in a GCP project using the GCP REST APIs.
// Required: project ID + a bearer token with at minimum roles/viewer.
type GCPAuditor struct {
	projectID string
	token     string
	mapper    *mapping.Mapper
}

func NewGCPAuditor(projectID, token string, mapper *mapping.Mapper) *GCPAuditor {
	return &GCPAuditor{projectID: projectID, token: token, mapper: mapper}
}

func (g *GCPAuditor) Provider() string { return "gcp" }

func (g *GCPAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck

	auditLogs, err := g.checkAuditLogs(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("gcp audit logs: %w", err)
	}
	checks = append(checks, auditLogs...)

	sa, err := g.checkServiceAccountKeys(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("gcp service accounts: %w", err)
	}
	checks = append(checks, sa...)

	storage, err := g.checkPublicBuckets(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("gcp public buckets: %w", err)
	}
	checks = append(checks, storage...)

	return checks, nil
}

// --- Audit Logs (Cloud Audit Logs) ---

type gcpAuditConfig struct {
	Service         string `json:"service"`
	AuditLogConfigs []struct {
		LogType string `json:"logType"` // ADMIN_READ, DATA_READ, DATA_WRITE
	} `json:"auditLogConfigs"`
}

type gcpIAMPolicy struct {
	AuditConfigs []gcpAuditConfig `json:"auditConfigs"`
}

func (g *GCPAuditor) checkAuditLogs(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	var policy gcpIAMPolicy
	path := fmt.Sprintf("/v1/projects/%s:getIamPolicy", g.projectID)
	if err := g.post(ctx, "https://cloudresourcemanager.googleapis.com"+path, nil, &policy); err != nil {
		return nil, err
	}

	controls := g.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)

	hasAdminRead := false
	for _, ac := range policy.AuditConfigs {
		for _, lc := range ac.AuditLogConfigs {
			if lc.LogType == "ADMIN_READ" {
				hasAdminRead = true
			}
		}
	}

	evidence := fmt.Sprintf("Cloud Audit Log configs: %d service entries. ADMIN_READ logs enabled: %v.", len(policy.AuditConfigs), hasAdminRead)

	return []audit.AuditCheck{{
		ID:          "gcp-audit-logs",
		Title:       "GCP Cloud Audit Logs enabled for admin activity",
		Description: g.projectID + " audit logging",
		Passed:      hasAdminRead,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Service Account Key Age ---

type gcpServiceAccount struct {
	Email string `json:"email"`
	Name  string `json:"name"`
}

type gcpKey struct {
	Name           string    `json:"name"`
	ValidAfterTime time.Time `json:"validAfterTime"`
	KeyType        string    `json:"keyType"` // USER_MANAGED or SYSTEM_MANAGED
}

func (g *GCPAuditor) checkServiceAccountKeys(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	var saList struct {
		Accounts []gcpServiceAccount `json:"accounts"`
	}
	path := fmt.Sprintf("https://iam.googleapis.com/v1/projects/%s/serviceAccounts", g.projectID)
	if err := g.get(ctx, path, &saList); err != nil {
		return nil, err
	}

	controls := g.mapper.Map(db.CategoryConfig, db.SeverityMedium, frameworks)
	threshold := time.Now().AddDate(0, 0, -90)
	var oldKeys []string

	for _, sa := range saList.Accounts {
		var keyList struct {
			Keys []gcpKey `json:"keys"`
		}
		keyPath := fmt.Sprintf("https://iam.googleapis.com/v1/%s/keys?keyTypes=USER_MANAGED", sa.Name)
		if err := g.get(ctx, keyPath, &keyList); err != nil {
			continue
		}
		for _, k := range keyList.Keys {
			if k.ValidAfterTime.Before(threshold) {
				oldKeys = append(oldKeys, fmt.Sprintf("%s (%s)", sa.Email, k.Name[strings.LastIndex(k.Name, "/")+1:]))
			}
		}
	}

	passed := len(oldKeys) == 0
	evidence := fmt.Sprintf("Checked %d service accounts. User-managed keys older than 90 days: %d.", len(saList.Accounts), len(oldKeys))
	if !passed && len(oldKeys) <= 5 {
		evidence += fmt.Sprintf("\nOld keys: %v", oldKeys)
	}

	return []audit.AuditCheck{{
		ID:          "gcp-service-account-key-age",
		Title:       "No GCP service account keys older than 90 days",
		Description: g.projectID + " service account key rotation",
		Passed:      passed,
		Severity:    db.SeverityMedium,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Public Storage Buckets ---

type gcpBucket struct {
	Name string `json:"name"`
	IAM  struct {
		Bindings []struct {
			Role    string   `json:"role"`
			Members []string `json:"members"`
		} `json:"bindings"`
	}
}

func (g *GCPAuditor) checkPublicBuckets(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	var bucketList struct {
		Items []gcpBucket `json:"items"`
	}
	path := fmt.Sprintf("https://storage.googleapis.com/storage/v1/b?project=%s", g.projectID)
	if err := g.get(ctx, path, &bucketList); err != nil {
		return nil, err
	}

	controls := g.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)
	var publicBuckets []string

	for _, b := range bucketList.Items {
		var iamPolicy struct {
			Bindings []struct {
				Members []string `json:"members"`
			} `json:"bindings"`
		}
		iamPath := fmt.Sprintf("https://storage.googleapis.com/storage/v1/b/%s/iam", b.Name)
		if err := g.get(ctx, iamPath, &iamPolicy); err != nil {
			continue
		}
		for _, binding := range iamPolicy.Bindings {
			for _, m := range binding.Members {
				if m == "allUsers" || m == "allAuthenticatedUsers" {
					publicBuckets = append(publicBuckets, b.Name)
				}
			}
		}
	}

	passed := len(publicBuckets) == 0
	evidence := fmt.Sprintf("Checked %d GCS buckets. Publicly accessible: %d.", len(bucketList.Items), len(publicBuckets))
	if !passed {
		evidence += fmt.Sprintf("\nPublic buckets: %v", publicBuckets)
	}

	return []audit.AuditCheck{{
		ID:          "gcp-public-buckets",
		Title:       "No GCS buckets accessible to allUsers or allAuthenticatedUsers",
		Description: g.projectID + " public bucket review",
		Passed:      passed,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- HTTP helpers ---

func (g *GCPAuditor) get(ctx context.Context, url string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("GCP API %s: HTTP %d", url, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (g *GCPAuditor) post(ctx context.Context, url string, body interface{}, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("GCP API %s: HTTP %d", url, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
