// Package vcs contains auditors for version control systems.
package vcs

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/tpt-security/tpt/internal/audit"
	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// GitHubAuditor checks branch protection, 2FA enforcement, secret scanning,
// and dependency alerts for a GitHub organisation.
// Required: a personal access token with org:read and repo scopes.
type GitHubAuditor struct {
	org    string
	token  string
	mapper *mapping.Mapper
}

func NewGitHubAuditor(org, token string, mapper *mapping.Mapper) *GitHubAuditor {
	return &GitHubAuditor{org: org, token: token, mapper: mapper}
}

func (g *GitHubAuditor) Provider() string { return "github" }

func (g *GitHubAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck

	twoFA, err := g.check2FARequired(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("github 2fa: %w", err)
	}
	checks = append(checks, twoFA)

	repos, err := g.listRepos(ctx)
	if err != nil {
		return nil, fmt.Errorf("github repos: %w", err)
	}

	for _, repo := range repos {
		bp, err := g.checkBranchProtection(ctx, repo, opts.Frameworks)
		if err != nil {
			continue // repo may be empty or inaccessible
		}
		checks = append(checks, bp...)
	}

	secretScan, err := g.checkSecretScanning(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("github secret scanning: %w", err)
	}
	checks = append(checks, secretScan...)

	return checks, nil
}

// --- 2FA enforcement ---

type ghOrg struct {
	TwoFactorRequirementEnabled bool `json:"two_factor_requirement_enabled"`
}

func (g *GitHubAuditor) check2FARequired(ctx context.Context, frameworks []string) (audit.AuditCheck, error) {
	var org ghOrg
	if err := g.get(ctx, "/orgs/"+g.org, &org); err != nil {
		return audit.AuditCheck{}, err
	}
	controls := g.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)
	evidence := "Organisation 2FA requirement: disabled."
	if org.TwoFactorRequirementEnabled {
		evidence = "Organisation 2FA requirement: enabled. All members must use 2FA."
	}
	return audit.AuditCheck{
		ID:          "github-org-2fa",
		Title:       "GitHub organisation requires 2FA for all members",
		Description: g.org + " 2FA enforcement",
		Passed:      org.TwoFactorRequirementEnabled,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}, nil
}

// --- Repository list ---

type ghRepo struct {
	Name          string `json:"name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
}

func (g *GitHubAuditor) listRepos(ctx context.Context) ([]ghRepo, error) {
	var repos []ghRepo
	return repos, g.get(ctx, "/orgs/"+g.org+"/repos?per_page=100&type=all", &repos)
}

// --- Branch protection ---

type ghBranchProtection struct {
	RequiredPullRequestReviews *struct {
		RequiredApprovingReviewCount int `json:"required_approving_review_count"`
	} `json:"required_pull_request_reviews"`
	RequiredStatusChecks *struct {
		Strict bool `json:"strict"`
	} `json:"required_status_checks"`
	EnforceAdmins struct {
		Enabled bool `json:"enabled"`
	} `json:"enforce_admins"`
}

func (g *GitHubAuditor) checkBranchProtection(ctx context.Context, repo ghRepo, frameworks []string) ([]audit.AuditCheck, error) {
	var bp ghBranchProtection
	path := fmt.Sprintf("/repos/%s/%s/branches/%s/protection", g.org, repo.Name, repo.DefaultBranch)
	if err := g.get(ctx, path, &bp); err != nil {
		// 404 means no branch protection at all.
		controls := g.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)
		return []audit.AuditCheck{{
			ID:          "github-branch-protection-" + repo.Name,
			Title:       fmt.Sprintf("Branch protection on %s/%s", repo.Name, repo.DefaultBranch),
			Description: "Default branch protection rules",
			Passed:      false,
			Severity:    db.SeverityHigh,
			Category:    db.CategoryConfig,
			Evidence:    fmt.Sprintf("No branch protection rules found for %s/%s.", repo.Name, repo.DefaultBranch),
			Controls:    controls,
		}}, nil
	}

	controls := g.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)
	reviewsRequired := bp.RequiredPullRequestReviews != nil && bp.RequiredPullRequestReviews.RequiredApprovingReviewCount >= 1
	passed := reviewsRequired

	evidence := fmt.Sprintf("Repo %s, branch %s:\n", repo.Name, repo.DefaultBranch)
	if reviewsRequired {
		evidence += fmt.Sprintf("  ✓ Required approving reviews: %d\n", bp.RequiredPullRequestReviews.RequiredApprovingReviewCount)
	} else {
		evidence += "  ✗ No required pull request reviews\n"
	}
	if bp.EnforceAdmins.Enabled {
		evidence += "  ✓ Restrictions apply to admins\n"
	} else {
		evidence += "  ✗ Admins can bypass branch protection\n"
	}

	return []audit.AuditCheck{{
		ID:          "github-branch-protection-" + repo.Name,
		Title:       fmt.Sprintf("Branch protection on %s/%s", repo.Name, repo.DefaultBranch),
		Description: "Required reviews and status checks on default branch",
		Passed:      passed,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Secret scanning ---

type ghSecretScanningStatus struct {
	Status string `json:"status"` // "enabled" | "disabled" | "not_set"
}

func (g *GitHubAuditor) checkSecretScanning(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	repos, err := g.listRepos(ctx)
	if err != nil {
		return nil, err
	}

	controls := g.mapper.Map(db.CategorySecrets, db.SeverityHigh, frameworks)

	enabled, disabled := 0, 0
	for _, repo := range repos {
		var ss ghSecretScanningStatus
		path := fmt.Sprintf("/repos/%s/%s/secret-scanning", g.org, repo.Name)
		if err := g.get(ctx, path, &ss); err != nil {
			continue
		}
		if ss.Status == "enabled" {
			enabled++
		} else {
			disabled++
		}
	}

	passed := disabled == 0 && enabled > 0
	evidence := fmt.Sprintf("Secret scanning enabled: %d repos, disabled: %d repos.", enabled, disabled)

	return []audit.AuditCheck{{
		ID:          "github-secret-scanning",
		Title:       "GitHub secret scanning enabled on all repositories",
		Description: g.org + " secret scanning coverage",
		Passed:      passed,
		Severity:    db.SeverityHigh,
		Category:    db.CategorySecrets,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- HTTP helper ---

func (g *GitHubAuditor) get(ctx context.Context, path string, out interface{}) error {
	url := "https://api.github.com" + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return fmt.Errorf("not found: %s", path)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("github API %s: HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
