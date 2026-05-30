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

// GitLabAuditor checks branch protection, merge request approvals, and 2FA enforcement
// for a GitLab group using the GitLab REST API v4.
// Required: group path/ID + a personal access token with read_api scope.
type GitLabAuditor struct {
	groupID string // numeric ID or URL-encoded group path
	baseURL string // e.g. "https://gitlab.com" or self-hosted URL
	token   string
	mapper  *mapping.Mapper
}

func NewGitLabAuditor(groupID, baseURL, token string, mapper *mapping.Mapper) *GitLabAuditor {
	if baseURL == "" {
		baseURL = "https://gitlab.com"
	}
	return &GitLabAuditor{groupID: groupID, baseURL: baseURL, token: token, mapper: mapper}
}

func (g *GitLabAuditor) Provider() string { return "gitlab" }

func (g *GitLabAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck

	twoFA, err := g.check2FAEnforcement(ctx, opts.Frameworks)
	if err != nil {
		return nil, fmt.Errorf("gitlab 2fa: %w", err)
	}
	checks = append(checks, twoFA)

	projects, err := g.listProjects(ctx)
	if err != nil {
		return nil, fmt.Errorf("gitlab projects: %w", err)
	}

	for _, proj := range projects {
		bp, err := g.checkBranchProtection(ctx, proj, opts.Frameworks)
		if err != nil {
			continue
		}
		checks = append(checks, bp...)

		mr, err := g.checkMRApprovals(ctx, proj, opts.Frameworks)
		if err != nil {
			continue
		}
		checks = append(checks, mr...)
	}

	return checks, nil
}

// --- 2FA enforcement ---

type glGroup struct {
	ID                  int    `json:"id"`
	Name                string `json:"name"`
	RequireTwoFactorAuth bool  `json:"require_two_factor_authentication"`
}

func (g *GitLabAuditor) check2FAEnforcement(ctx context.Context, frameworks []string) (audit.AuditCheck, error) {
	var grp glGroup
	if err := g.get(ctx, "/api/v4/groups/"+g.groupID, &grp); err != nil {
		return audit.AuditCheck{}, err
	}
	controls := g.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)
	evidence := fmt.Sprintf("Group %q 2FA requirement: %v.", grp.Name, grp.RequireTwoFactorAuth)
	return audit.AuditCheck{
		ID:          "gitlab-group-2fa",
		Title:       "GitLab group requires 2FA for all members",
		Description: grp.Name + " 2FA enforcement",
		Passed:      grp.RequireTwoFactorAuth,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}, nil
}

// --- Project list ---

type glProject struct {
	ID            int    `json:"id"`
	Name          string `json:"name"`
	DefaultBranch string `json:"default_branch"`
}

func (g *GitLabAuditor) listProjects(ctx context.Context) ([]glProject, error) {
	var projects []glProject
	return projects, g.get(ctx, "/api/v4/groups/"+g.groupID+"/projects?per_page=100&include_subgroups=true", &projects)
}

// --- Branch protection ---

type glProtectedBranch struct {
	Name                      string `json:"name"`
	PushAccessLevels          []struct{ AccessLevel int `json:"access_level"` } `json:"push_access_levels"`
	MergeAccessLevels         []struct{ AccessLevel int `json:"access_level"` } `json:"merge_access_levels"`
	AllowForcePush            bool   `json:"allow_force_push"`
	CodeOwnerApprovalRequired bool   `json:"code_owner_approval_required"`
}

func (g *GitLabAuditor) checkBranchProtection(ctx context.Context, proj glProject, frameworks []string) ([]audit.AuditCheck, error) {
	if proj.DefaultBranch == "" {
		return nil, nil
	}
	var branches []glProtectedBranch
	path := fmt.Sprintf("/api/v4/projects/%d/protected_branches", proj.ID)
	if err := g.get(ctx, path, &branches); err != nil {
		return nil, err
	}

	controls := g.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)

	defaultProtected := false
	allowsForcePush := false
	for _, b := range branches {
		if b.Name == proj.DefaultBranch || b.Name == "*" {
			defaultProtected = true
			allowsForcePush = b.AllowForcePush
		}
	}

	passed := defaultProtected && !allowsForcePush
	evidence := fmt.Sprintf("Project %s, default branch %q: protected=%v, force push allowed=%v.",
		proj.Name, proj.DefaultBranch, defaultProtected, allowsForcePush)

	return []audit.AuditCheck{{
		ID:          fmt.Sprintf("gitlab-branch-protection-%d", proj.ID),
		Title:       fmt.Sprintf("Branch protection on %s/%s", proj.Name, proj.DefaultBranch),
		Description: "Default branch protection and force-push prevention",
		Passed:      passed,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- MR approvals ---

type glApprovalSettings struct {
	ApprovalsBeforeMerge int `json:"approvals_before_merge"`
}

func (g *GitLabAuditor) checkMRApprovals(ctx context.Context, proj glProject, frameworks []string) ([]audit.AuditCheck, error) {
	var settings glApprovalSettings
	path := fmt.Sprintf("/api/v4/projects/%d/approvals", proj.ID)
	if err := g.get(ctx, path, &settings); err != nil {
		return nil, err
	}

	controls := g.mapper.Map(db.CategoryConfig, db.SeverityMedium, frameworks)
	passed := settings.ApprovalsBeforeMerge >= 1
	evidence := fmt.Sprintf("Project %s: required MR approvals before merge = %d.", proj.Name, settings.ApprovalsBeforeMerge)

	return []audit.AuditCheck{{
		ID:          fmt.Sprintf("gitlab-mr-approvals-%d", proj.ID),
		Title:       fmt.Sprintf("Merge requests require at least 1 approval in %s", proj.Name),
		Description: "MR approval policy",
		Passed:      passed,
		Severity:    db.SeverityMedium,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- GitLab API helper ---

func (g *GitLabAuditor) get(ctx context.Context, path string, out interface{}) error {
	url := g.baseURL + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("PRIVATE-TOKEN", g.token)
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("gitlab API %s: HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
