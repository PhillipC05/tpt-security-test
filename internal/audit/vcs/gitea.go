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

// GiteaAuditor audits a Gitea / Forgejo instance via the Gitea API v1.
type GiteaAuditor struct {
	baseURL string
	org     string
	token   string
	mapper  *mapping.Mapper
}

func NewGiteaAuditor(baseURL, org, token string, mapper *mapping.Mapper) *GiteaAuditor {
	return &GiteaAuditor{
		baseURL: strings.TrimRight(baseURL, "/"),
		org:     org,
		token:   token,
		mapper:  mapper,
	}
}

func (g *GiteaAuditor) Provider() string { return "gitea" }

func (g *GiteaAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck
	checks = append(checks, g.checkBranchProtection(ctx, opts))
	checks = append(checks, g.checkAdminCount(ctx, opts))
	return checks, nil
}

func (g *GiteaAuditor) checkBranchProtection(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityHigh

	var repos []struct {
		Name          string `json:"name"`
		DefaultBranch string `json:"default_branch"`
	}
	if err := g.get(ctx, fmt.Sprintf("/api/v1/orgs/%s/repos?limit=50", g.org), &repos); err != nil {
		return g.errCheck("gitea-branch-protection", "Branch Protection", err, sev, opts)
	}

	var unprotected []string
	for _, repo := range repos {
		var protections []struct {
			BranchName string `json:"branch_name"`
		}
		g.get(ctx, fmt.Sprintf("/api/v1/repos/%s/%s/branch_protections", g.org, repo.Name), &protections)

		defaultBranch := repo.DefaultBranch
		if defaultBranch == "" {
			defaultBranch = "main"
		}

		protected := false
		for _, p := range protections {
			if p.BranchName == defaultBranch || p.BranchName == "*" {
				protected = true
				break
			}
		}
		if !protected {
			unprotected = append(unprotected, fmt.Sprintf("%s/%s (branch: %s)", g.org, repo.Name, defaultBranch))
		}
	}

	passed := len(unprotected) == 0
	evidence := fmt.Sprintf("Checked %d repository/repositories for branch protection.", len(repos))
	if len(unprotected) > 0 {
		evidence += "\nRepositories without default branch protection:\n" + strings.Join(unprotected, "\n")
	}

	return audit.AuditCheck{
		ID: "gitea-branch-protection", Title: "Default Branch Protection Configured",
		Description: "All repositories should have branch protection rules on the default branch",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: g.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (g *GiteaAuditor) checkAdminCount(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityMedium

	// Get site admins via the admin API
	var users []struct {
		Login    string `json:"login"`
		IsAdmin  bool   `json:"is_admin"`
	}
	if err := g.get(ctx, "/api/v1/admin/users?limit=50", &users); err != nil {
		// May require site-admin token — surface as informational
		return audit.AuditCheck{
			ID: "gitea-admin-count", Title: "Site Admin Count",
			Description: "Gitea should have a minimal number of site admins (requires admin token)",
			Passed: true, Severity: sev, Category: db.CategoryConfig,
			Evidence: fmt.Sprintf("Could not enumerate admin users: %v (requires admin-level API token)", err),
			Controls: g.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
		}
	}

	var admins []string
	for _, u := range users {
		if u.IsAdmin {
			admins = append(admins, u.Login)
		}
	}

	passed := len(admins) <= 3
	evidence := fmt.Sprintf("Found %d site admin(s): %s", len(admins), strings.Join(admins, ", "))
	if !passed {
		evidence += "\n⚠ More than 3 site admins is a risk — review and reduce to the minimum necessary."
	}

	return audit.AuditCheck{
		ID: "gitea-admin-count", Title: "Site Admin Count ≤ 3",
		Description: "Gitea should have 3 or fewer site administrators",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: g.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (g *GiteaAuditor) get(ctx context.Context, path string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.baseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "token "+g.token)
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

func (g *GiteaAuditor) errCheck(id, title string, err error, sev db.Severity, opts audit.AuditOptions) audit.AuditCheck {
	return audit.AuditCheck{
		ID: id, Title: title,
		Passed: false, Severity: sev, Category: db.CategoryConfig,
		Evidence: fmt.Sprintf("Check failed: %v", err),
		Controls: g.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}
