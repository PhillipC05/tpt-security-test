package idp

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

// KeycloakAuditor audits a Keycloak realm via the Admin REST API.
type KeycloakAuditor struct {
	baseURL string
	realm   string
	token   string
	mapper  *mapping.Mapper
}

func NewKeycloakAuditor(baseURL, realm, token string, mapper *mapping.Mapper) *KeycloakAuditor {
	return &KeycloakAuditor{
		baseURL: strings.TrimRight(baseURL, "/"),
		realm:   realm,
		token:   token,
		mapper:  mapper,
	}
}

func (k *KeycloakAuditor) Provider() string { return "keycloak" }

func (k *KeycloakAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck
	checks = append(checks, k.checkBruteForceProtection(ctx, opts))
	checks = append(checks, k.checkOTPRequired(ctx, opts))
	checks = append(checks, k.checkPasswordPolicy(ctx, opts))
	checks = append(checks, k.checkSessionTimeout(ctx, opts))
	return checks, nil
}

type keycloakRealm struct {
	BruteForceProtected   bool   `json:"bruteForceProtected"`
	PasswordPolicy        string `json:"passwordPolicy"`
	SSOSessionIdleTimeout int    `json:"ssoSessionIdleTimeout"` // seconds
	LoginWithEmailAllowed bool   `json:"loginWithEmailAllowed"`
}

type keycloakRequiredAction struct {
	Alias   string `json:"alias"`
	Enabled bool   `json:"enabled"`
}

func (k *KeycloakAuditor) getRealm(ctx context.Context) (*keycloakRealm, error) {
	var realm keycloakRealm
	err := k.get(ctx, fmt.Sprintf("/admin/realms/%s", k.realm), &realm)
	return &realm, err
}

func (k *KeycloakAuditor) checkBruteForceProtection(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	realm, err := k.getRealm(ctx)
	sev := db.SeverityHigh
	if err != nil {
		return k.errCheck("keycloak-brute-force", "Brute Force Protection", err, sev, opts)
	}
	evidence := fmt.Sprintf("bruteForceProtected: %v", realm.BruteForceProtected)
	return audit.AuditCheck{
		ID: "keycloak-brute-force", Title: "Brute Force Protection Enabled",
		Description: "Keycloak realm should have bruteForceProtected=true to lock accounts on repeated failures",
		Passed: realm.BruteForceProtected, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: k.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (k *KeycloakAuditor) checkOTPRequired(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	var actions []keycloakRequiredAction
	err := k.get(ctx, fmt.Sprintf("/admin/realms/%s/authentication/required-actions", k.realm), &actions)
	sev := db.SeverityHigh
	if err != nil {
		return k.errCheck("keycloak-otp", "OTP/TOTP Required Action", err, sev, opts)
	}

	otpEnabled := false
	for _, a := range actions {
		if (a.Alias == "CONFIGURE_TOTP" || a.Alias == "totp") && a.Enabled {
			otpEnabled = true
			break
		}
	}
	evidence := fmt.Sprintf("CONFIGURE_TOTP required action enabled: %v", otpEnabled)
	return audit.AuditCheck{
		ID: "keycloak-otp", Title: "OTP/TOTP Authentication Required",
		Description: "The CONFIGURE_TOTP required action should be enabled to enforce MFA",
		Passed: otpEnabled, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: k.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (k *KeycloakAuditor) checkPasswordPolicy(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	realm, err := k.getRealm(ctx)
	sev := db.SeverityMedium
	if err != nil {
		return k.errCheck("keycloak-password-policy", "Password Policy", err, sev, opts)
	}

	policy := realm.PasswordPolicy
	// Keycloak password policy string looks like: "length(8) and upperCase(1) and digits(1)"
	hasLength := strings.Contains(policy, "length(")
	minLen := 0
	if hasLength {
		fmt.Sscanf(policy[strings.Index(policy, "length(")+7:], "%d", &minLen)
	}

	passed := hasLength && minLen >= 8
	evidence := fmt.Sprintf("passwordPolicy: %q (minLength parsed: %d)", policy, minLen)

	return audit.AuditCheck{
		ID: "keycloak-password-policy", Title: "Password Policy Minimum Length ≥ 8",
		Description: "Keycloak realm password policy should require at least 8 characters",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: k.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (k *KeycloakAuditor) checkSessionTimeout(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	realm, err := k.getRealm(ctx)
	sev := db.SeverityLow
	if err != nil {
		return k.errCheck("keycloak-session-timeout", "SSO Session Idle Timeout", err, sev, opts)
	}

	idleHours := float64(realm.SSOSessionIdleTimeout) / 3600
	passed := realm.SSOSessionIdleTimeout > 0 && realm.SSOSessionIdleTimeout <= 28800 // 8 hours
	evidence := fmt.Sprintf("ssoSessionIdleTimeout: %d seconds (%.1f hours)", realm.SSOSessionIdleTimeout, idleHours)

	return audit.AuditCheck{
		ID: "keycloak-session-timeout", Title: "SSO Session Idle Timeout ≤ 8 Hours",
		Description: "Session idle timeout should be 8 hours or less to limit session hijacking risk",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: k.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (k *KeycloakAuditor) get(ctx context.Context, path string, out interface{}) error {
	url := k.baseURL + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+k.token)
	req.Header.Set("Accept", "application/json")

	hc := &http.Client{Timeout: 15 * time.Second}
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

func (k *KeycloakAuditor) errCheck(id, title string, err error, sev db.Severity, opts audit.AuditOptions) audit.AuditCheck {
	return audit.AuditCheck{
		ID: id, Title: title,
		Passed: false, Severity: sev, Category: db.CategoryConfig,
		Evidence: fmt.Sprintf("Check failed: %v", err),
		Controls: k.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}
