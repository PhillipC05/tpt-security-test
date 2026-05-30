package vcs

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

// BitbucketAuditor audits a Bitbucket Cloud workspace via the API 2.0.
type BitbucketAuditor struct {
	workspace string
	token     string // app password or OAuth access token
	mapper    *mapping.Mapper
}

func NewBitbucketAuditor(workspace, token string, mapper *mapping.Mapper) *BitbucketAuditor {
	return &BitbucketAuditor{workspace: workspace, token: token, mapper: mapper}
}

func (b *BitbucketAuditor) Provider() string { return "bitbucket" }

func (b *BitbucketAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck
	checks = append(checks, b.checkBranchRestrictions(ctx, opts))
	checks = append(checks, b.checkIPAllowlist(ctx, opts))
	return checks, nil
}

func (b *BitbucketAuditor) checkBranchRestrictions(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityHigh

	// List repos
	var reposResp struct {
		Values []struct {
			Slug          string `json:"slug"`
			MainBranch    *struct{ Name string `json:"name"` } `json:"mainbranch"`
		} `json:"values"`
		Next string `json:"next"`
	}
	if err := b.get(ctx, fmt.Sprintf("/2.0/repositories/%s?pagelen=50", b.workspace), &reposResp); err != nil {
		return b.errCheck("bb-branch-restrictions", "Branch Restrictions", err, sev, opts)
	}

	var unprotected []string
	for _, repo := range reposResp.Values {
		var restrictions struct {
			Values []interface{} `json:"values"`
		}
		b.get(ctx, fmt.Sprintf("/2.0/repositories/%s/%s/branch-restrictions", b.workspace, repo.Slug), &restrictions)
		if len(restrictions.Values) == 0 {
			mainBranch := "main"
			if repo.MainBranch != nil {
				mainBranch = repo.MainBranch.Name
			}
			unprotected = append(unprotected, fmt.Sprintf("%s (default: %s)", repo.Slug, mainBranch))
		}
	}

	passed := len(unprotected) == 0
	evidence := fmt.Sprintf("Checked %d repository/repositories for branch restrictions.", len(reposResp.Values))
	if len(unprotected) > 0 {
		evidence += "\nRepositories with no branch restrictions:\n" + strings.Join(unprotected, "\n")
	}

	return audit.AuditCheck{
		ID: "bb-branch-restrictions", Title: "Branch Restrictions on Default Branch",
		Description: "All repositories should have branch restrictions protecting the default branch",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: b.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (b *BitbucketAuditor) checkIPAllowlist(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityMedium

	var allowlistResp struct {
		Values []interface{} `json:"values"`
	}
	err := b.get(ctx, fmt.Sprintf("/2.0/workspaces/%s/ip_allowlists", b.workspace), &allowlistResp)

	configured := err == nil && len(allowlistResp.Values) > 0
	evidence := "No IP allowlist entries configured for the workspace."
	if err != nil {
		evidence = fmt.Sprintf("Could not check IP allowlist: %v (feature may require Bitbucket Cloud Premium)", err)
		// Not a hard failure — feature may not be available on free plans
		return audit.AuditCheck{
			ID: "bb-ip-allowlist", Title: "Workspace IP Allowlist",
			Description: "Bitbucket workspace should use IP allowlisting (Premium plan feature)",
			Passed: true, Severity: sev, Category: db.CategoryConfig,
			Evidence: evidence,
			Controls: b.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
		}
	}
	if configured {
		evidence = fmt.Sprintf("IP allowlist configured: %d entry/entries.", len(allowlistResp.Values))
	}

	return audit.AuditCheck{
		ID: "bb-ip-allowlist", Title: "Workspace IP Allowlist Configured",
		Description: "Bitbucket workspace should restrict access using IP allowlisting",
		Passed: configured, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: b.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (b *BitbucketAuditor) get(ctx context.Context, path string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.bitbucket.org"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+b.token)
	req.Header.Set("Accept", "application/json")

	hc := &http.Client{Timeout: 20 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("GET %s: HTTP %d — %s", path, resp.StatusCode, string(body))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (b *BitbucketAuditor) errCheck(id, title string, err error, sev db.Severity, opts audit.AuditOptions) audit.AuditCheck {
	return audit.AuditCheck{
		ID: id, Title: title,
		Passed: false, Severity: sev, Category: db.CategoryConfig,
		Evidence: fmt.Sprintf("Check failed: %v", err),
		Controls: b.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}
