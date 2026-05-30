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

// SupabaseAuditor audits a Supabase project via the Management API.
type SupabaseAuditor struct {
	token      string
	projectRef string
	mapper     *mapping.Mapper
}

func NewSupabaseAuditor(token, projectRef string, mapper *mapping.Mapper) *SupabaseAuditor {
	return &SupabaseAuditor{token: token, projectRef: projectRef, mapper: mapper}
}

func (s *SupabaseAuditor) Provider() string { return "supabase" }

func (s *SupabaseAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck
	checks = append(checks, s.checkRowLevelSecurity(ctx, opts))
	checks = append(checks, s.checkAuthConfig(ctx, opts))
	checks = append(checks, s.checkPITR(ctx, opts))
	return checks, nil
}

func (s *SupabaseAuditor) checkRowLevelSecurity(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityCritical

	var tables []struct {
		Name           string `json:"name"`
		Schema         string `json:"schema"`
		RLSEnabled     bool   `json:"rls_enabled"`
		RLSForced      bool   `json:"rls_forced"`
	}
	err := s.get(ctx, fmt.Sprintf("/v1/projects/%s/database/tables", s.projectRef), &tables)
	if err != nil {
		return s.errCheck("supabase-rls", "Row Level Security", err, sev, opts)
	}

	var noRLS []string
	for _, t := range tables {
		if t.Schema == "public" && !t.RLSEnabled {
			noRLS = append(noRLS, fmt.Sprintf("%s.%s", t.Schema, t.Name))
		}
	}

	passed := len(noRLS) == 0
	evidence := fmt.Sprintf("Checked %d public table(s).", len(tables))
	if len(noRLS) > 0 {
		evidence += "\nPublic tables without RLS enabled:\n" + strings.Join(noRLS, "\n")
		evidence += "\nThese tables may be accessible to all authenticated users via the Supabase API."
	}

	return audit.AuditCheck{
		ID: "supabase-rls", Title: "Row Level Security Enabled on All Public Tables",
		Description: "All public schema tables must have RLS enabled to prevent unauthorised data access via the Supabase API",
		Passed: passed, Severity: sev, Category: db.CategoryAPI,
		Evidence: evidence,
		Controls: s.mapper.Map(db.CategoryAPI, sev, opts.Frameworks),
	}
}

func (s *SupabaseAuditor) checkAuthConfig(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityMedium

	var authConfig struct {
		EmailConfirmationRequired bool   `json:"MAILER_AUTOCONFIRM"`
		MFAEnabled                bool   `json:"MFA_TOTP_ENROLL_ENABLED"`
		SMTPHost                  string `json:"SMTP_HOST"`
		SMTPSenderEmail           string `json:"SMTP_SENDER_EMAIL"`
	}
	err := s.get(ctx, fmt.Sprintf("/v1/projects/%s/config/auth", s.projectRef), &authConfig)
	if err != nil {
		return s.errCheck("supabase-auth", "Auth Configuration", err, sev, opts)
	}

	var issues []string
	// MAILER_AUTOCONFIRM=true means NO email confirmation (confusingly named)
	if authConfig.EmailConfirmationRequired {
		issues = append(issues, "Email confirmation is disabled (MAILER_AUTOCONFIRM=true)")
	}
	// Custom SMTP check
	customSMTP := authConfig.SMTPHost != "" && !strings.Contains(authConfig.SMTPHost, "supabase")
	if !customSMTP {
		issues = append(issues, "Using default Supabase SMTP (consider custom SMTP for production)")
	}

	passed := len(issues) == 0
	evidence := fmt.Sprintf("MFA enabled: %v, Custom SMTP: %v, SMTP host: %q",
		authConfig.MFAEnabled, customSMTP, authConfig.SMTPHost)
	if len(issues) > 0 {
		evidence += "\nIssues found:\n" + strings.Join(issues, "\n")
	}

	return audit.AuditCheck{
		ID: "supabase-auth", Title: "Auth Configuration Security",
		Description: "Supabase auth should require email confirmation and use custom SMTP in production",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: s.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (s *SupabaseAuditor) checkPITR(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityMedium

	var project struct {
		Database struct {
			Version string `json:"version"`
		} `json:"db"`
		PITREnabled bool `json:"pitr_enabled"`
	}
	err := s.get(ctx, fmt.Sprintf("/v1/projects/%s", s.projectRef), &project)
	if err != nil {
		return s.errCheck("supabase-pitr", "Point-in-Time Recovery", err, sev, opts)
	}

	evidence := fmt.Sprintf("PITR enabled: %v", project.PITREnabled)
	return audit.AuditCheck{
		ID: "supabase-pitr", Title: "Point-in-Time Recovery Enabled",
		Description: "PITR should be enabled on production Supabase projects for data recovery",
		Passed: project.PITREnabled, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: s.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (s *SupabaseAuditor) get(ctx context.Context, path string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.supabase.com"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")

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

func (s *SupabaseAuditor) errCheck(id, title string, err error, sev db.Severity, opts audit.AuditOptions) audit.AuditCheck {
	return audit.AuditCheck{
		ID: id, Title: title,
		Passed: false, Severity: sev, Category: db.CategoryConfig,
		Evidence: fmt.Sprintf("Check failed: %v", err),
		Controls: s.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}
