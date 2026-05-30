package cloud

import (
	"bytes"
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

// BackblazeAuditor audits a Backblaze B2 account via the B2 Cloud Storage API.
type BackblazeAuditor struct {
	keyID  string
	appKey string
	mapper *mapping.Mapper
}

func NewBackblazeAuditor(keyID, appKey string, mapper *mapping.Mapper) *BackblazeAuditor {
	return &BackblazeAuditor{keyID: keyID, appKey: appKey, mapper: mapper}
}

func (b *BackblazeAuditor) Provider() string { return "backblaze" }

type b2AuthResp struct {
	APIURL          string `json:"apiUrl"`
	AuthorizationToken string `json:"authorizationToken"`
	AccountID       string `json:"accountId"`
}

func (b *BackblazeAuditor) authorize(ctx context.Context) (*b2AuthResp, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.backblazeb2.com/b2api/v2/b2_authorize_account", nil)
	req.SetBasicAuth(b.keyID, b.appKey)

	hc := &http.Client{Timeout: 15 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("authorize: HTTP %d — %s", resp.StatusCode, string(body))
	}
	var auth b2AuthResp
	return &auth, json.NewDecoder(resp.Body).Decode(&auth)
}

func (b *BackblazeAuditor) post(ctx context.Context, auth *b2AuthResp, path string, body interface{}, out interface{}) error {
	data, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, auth.APIURL+"/b2api/v2/"+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", auth.AuthorizationToken)
	req.Header.Set("Content-Type", "application/json")

	hc := &http.Client{Timeout: 20 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("POST %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("POST %s: HTTP %d — %s", path, resp.StatusCode, string(respBody))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (b *BackblazeAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	auth, err := b.authorize(ctx)
	if err != nil {
		return nil, fmt.Errorf("backblaze authorize: %w", err)
	}

	var checks []audit.AuditCheck
	checks = append(checks, b.checkPublicBuckets(ctx, auth, opts))
	checks = append(checks, b.checkApplicationKeyPermissions(ctx, auth, opts))
	return checks, nil
}

func (b *BackblazeAuditor) checkPublicBuckets(ctx context.Context, auth *b2AuthResp, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityHigh

	var result struct {
		Buckets []struct {
			BucketName string `json:"bucketName"`
			BucketType string `json:"bucketType"` // "allPublic" | "allPrivate" | "snapshot"
		} `json:"buckets"`
	}
	if err := b.post(ctx, auth, "b2_list_buckets", map[string]string{"accountId": auth.AccountID}, &result); err != nil {
		return b.errCheck("b2-public-buckets", "Public Bucket Check", err, sev, opts)
	}

	var public []string
	for _, bucket := range result.Buckets {
		if bucket.BucketType == "allPublic" {
			public = append(public, bucket.BucketName)
		}
	}

	passed := len(public) == 0
	evidence := fmt.Sprintf("Checked %d bucket(s).", len(result.Buckets))
	if len(public) > 0 {
		evidence += "\nPublicly accessible buckets (bucketType=allPublic):\n" + strings.Join(public, "\n")
	}

	return audit.AuditCheck{
		ID: "b2-public-buckets", Title: "No Public Backblaze B2 Buckets",
		Description: "Backblaze B2 buckets should use 'allPrivate' type unless intentionally public",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: b.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (b *BackblazeAuditor) checkApplicationKeyPermissions(ctx context.Context, auth *b2AuthResp, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityHigh

	var result struct {
		Keys []struct {
			KeyName      string   `json:"keyName"`
			Capabilities []string `json:"capabilities"`
			BucketID     string   `json:"bucketId"` // empty = all buckets
		} `json:"keys"`
	}
	if err := b.post(ctx, auth, "b2_list_keys", map[string]string{"accountId": auth.AccountID}, &result); err != nil {
		return b.errCheck("b2-key-permissions", "Application Key Permissions", err, sev, opts)
	}

	var risky []string
	for _, key := range result.Keys {
		hasDelete := false
		hasAllBuckets := key.BucketID == ""
		for _, cap := range key.Capabilities {
			if cap == "deleteFiles" {
				hasDelete = true
				break
			}
		}
		if hasDelete && hasAllBuckets {
			risky = append(risky, fmt.Sprintf("%s (deleteFiles on all buckets)", key.KeyName))
		}
	}

	passed := len(risky) == 0
	evidence := fmt.Sprintf("Checked %d application key(s).", len(result.Keys))
	if len(risky) > 0 {
		evidence += "\nKeys with deleteFiles capability on all buckets:\n" + strings.Join(risky, "\n")
		evidence += "\nConsider restricting these keys to specific buckets."
	}

	return audit.AuditCheck{
		ID: "b2-key-permissions", Title: "No Unrestricted deleteFiles Application Keys",
		Description: "Application keys with deleteFiles capability should be scoped to specific buckets, not all buckets",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: b.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (b *BackblazeAuditor) errCheck(id, title string, err error, sev db.Severity, opts audit.AuditOptions) audit.AuditCheck {
	return audit.AuditCheck{
		ID: id, Title: title,
		Passed: false, Severity: sev, Category: db.CategoryConfig,
		Evidence: fmt.Sprintf("Check failed: %v", err),
		Controls: b.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}
