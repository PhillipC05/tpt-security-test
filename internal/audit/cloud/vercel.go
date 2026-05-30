package cloud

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

// VercelAuditor audits a Vercel team/account via the Vercel REST API.
type VercelAuditor struct {
	token  string
	teamID string // optional — personal account if empty
	mapper *mapping.Mapper
}

func NewVercelAuditor(token, teamID string, mapper *mapping.Mapper) *VercelAuditor {
	return &VercelAuditor{token: token, teamID: teamID, mapper: mapper}
}

func (v *VercelAuditor) Provider() string { return "vercel" }

func (v *VercelAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck
	checks = append(checks, v.checkHTTPSEnforced(ctx, opts))
	checks = append(checks, v.checkDeploymentProtection(ctx, opts))
	checks = append(checks, v.checkTeamTwoFactor(ctx, opts))
	checks = append(checks, v.checkSensitiveEnvVarNames(ctx, opts))
	return checks, nil
}

func (v *VercelAuditor) checkHTTPSEnforced(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityHigh

	path := "/v9/projects?limit=100"
	if v.teamID != "" {
		path += "&teamId=" + v.teamID
	}
	var resp struct {
		Projects []struct {
			Name    string `json:"name"`
			Targets map[string]struct {
				URL string `json:"url"`
			} `json:"targets"`
		} `json:"projects"`
	}
	if err := v.get(ctx, path, &resp); err != nil {
		return v.errCheck("vercel-https", "HTTPS Enforcement", err, sev, opts)
	}

	// Vercel enforces HTTPS by default — check for any http:// URLs in project aliases
	var httpProjects []string
	for _, p := range resp.Projects {
		for _, t := range p.Targets {
			if strings.HasPrefix(t.URL, "http://") {
				httpProjects = append(httpProjects, p.Name)
				break
			}
		}
	}

	passed := len(httpProjects) == 0
	evidence := fmt.Sprintf("Checked %d project(s). Vercel enforces HTTPS by default.", len(resp.Projects))
	if len(httpProjects) > 0 {
		evidence += "\nProjects with HTTP URLs:\n" + strings.Join(httpProjects, "\n")
	}

	return audit.AuditCheck{
		ID: "vercel-https", Title: "HTTPS Enforced on All Projects",
		Description: "All Vercel project URLs should use HTTPS",
		Passed: passed, Severity: sev, Category: db.CategoryCrypto,
		Evidence: evidence,
		Controls: v.mapper.Map(db.CategoryCrypto, sev, opts.Frameworks),
	}
}

func (v *VercelAuditor) checkDeploymentProtection(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityMedium

	path := "/v9/projects?limit=100"
	if v.teamID != "" {
		path += "&teamId=" + v.teamID
	}
	var resp struct {
		Projects []struct {
			Name              string `json:"name"`
			PasswordProtection *struct {
				DeploymentType string `json:"deploymentType"`
			} `json:"passwordProtection"`
			SsoProtection *struct {
				DeploymentType string `json:"deploymentType"`
			} `json:"ssoProtection"`
		} `json:"projects"`
	}
	if err := v.get(ctx, path, &resp); err != nil {
		return v.errCheck("vercel-protection", "Deployment Protection", err, sev, opts)
	}

	var unprotected []string
	for _, p := range resp.Projects {
		if p.PasswordProtection == nil && p.SsoProtection == nil {
			unprotected = append(unprotected, p.Name)
		}
	}

	passed := len(unprotected) == 0
	evidence := fmt.Sprintf("Checked %d project(s) for deployment protection.", len(resp.Projects))
	if len(unprotected) > 0 {
		evidence += "\nProjects without password or SSO protection:\n" + strings.Join(unprotected, "\n")
		evidence += "\n(Note: public projects are expected to be unprotected — review list manually)"
	}

	return audit.AuditCheck{
		ID: "vercel-protection", Title: "Deployment Protection Configured",
		Description: "Non-public Vercel deployments should use password or SSO protection",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: v.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (v *VercelAuditor) checkTeamTwoFactor(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityHigh

	if v.teamID == "" {
		return audit.AuditCheck{
			ID: "vercel-2fa", Title: "Team Members 2FA Check",
			Passed: true, Severity: sev, Category: db.CategoryConfig,
			Evidence: "Skipped: no --vercel-team-id provided (personal account).",
			Controls: v.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
		}
	}

	var resp struct {
		Members []struct {
			Email string `json:"email"`
			Role  string `json:"role"`
		} `json:"members"`
	}
	if err := v.get(ctx, fmt.Sprintf("/v2/teams/%s/members?limit=100", v.teamID), &resp); err != nil {
		return v.errCheck("vercel-2fa", "Team Members 2FA", err, sev, opts)
	}

	// Vercel API doesn't expose 2FA status per-member directly — report member count as evidence
	evidence := fmt.Sprintf("Team has %d member(s). Vercel does not expose per-member 2FA status via API — enforce 2FA in team security settings manually.", len(resp.Members))

	return audit.AuditCheck{
		ID: "vercel-2fa", Title: "Team 2FA Policy",
		Description: "Vercel team should require 2FA — verify in team settings",
		Passed: true, // can't determine programmatically — surface as informational
		Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: v.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (v *VercelAuditor) checkSensitiveEnvVarNames(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityMedium

	path := "/v9/projects?limit=100"
	if v.teamID != "" {
		path += "&teamId=" + v.teamID
	}
	var resp struct {
		Projects []struct {
			Name string `json:"name"`
			Env  []struct {
				Key  string `json:"key"`
				Type string `json:"type"` // "plain" | "secret" | "encrypted"
			} `json:"env"`
		} `json:"projects"`
	}
	if err := v.get(ctx, path, &resp); err != nil {
		return v.errCheck("vercel-env-exposure", "Sensitive Env Var Exposure", err, sev, opts)
	}

	sensitiveKeywords := []string{"SECRET", "PASSWORD", "API_KEY", "TOKEN", "PRIVATE_KEY", "DATABASE_URL"}
	var exposed []string
	for _, p := range resp.Projects {
		for _, e := range p.Env {
			if strings.HasPrefix(e.Key, "NEXT_PUBLIC_") {
				for _, kw := range sensitiveKeywords {
					if strings.Contains(strings.ToUpper(e.Key), kw) {
						exposed = append(exposed, fmt.Sprintf("%s: %s", p.Name, e.Key))
					}
				}
			}
		}
	}

	passed := len(exposed) == 0
	evidence := "No NEXT_PUBLIC_ environment variables with sensitive names found."
	if len(exposed) > 0 {
		evidence = fmt.Sprintf("Potentially exposed client-side env vars (NEXT_PUBLIC_ prefix with sensitive names):\n%s", strings.Join(exposed, "\n"))
	}

	return audit.AuditCheck{
		ID: "vercel-env-exposure", Title: "No Sensitive Secrets in Client-Side Env Vars",
		Description: "Variables prefixed NEXT_PUBLIC_ are exposed to the browser — avoid using sensitive key names",
		Passed: passed, Severity: sev, Category: db.CategorySecrets,
		Evidence: evidence,
		Controls: v.mapper.Map(db.CategorySecrets, sev, opts.Frameworks),
	}
}

func (v *VercelAuditor) get(ctx context.Context, path string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.vercel.com"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+v.token)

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

func (v *VercelAuditor) errCheck(id, title string, err error, sev db.Severity, opts audit.AuditOptions) audit.AuditCheck {
	return audit.AuditCheck{
		ID: id, Title: title,
		Passed: false, Severity: sev, Category: db.CategoryConfig,
		Evidence: fmt.Sprintf("Check failed: %v", err),
		Controls: v.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}
