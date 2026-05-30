package idp

import (
	"context"
	"fmt"
	"strings"
	"time"

	ldap "github.com/go-ldap/ldap/v3"

	"github.com/tpt-security/tpt/internal/audit"
	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// LDAPAuditor audits an Active Directory / LDAP directory for common security misconfigurations.
type LDAPAuditor struct {
	url      string // e.g. ldap://dc.corp.local:389 or ldaps://dc.corp.local:636
	bindDN   string
	password string
	baseDN   string
	mapper   *mapping.Mapper
}

func NewLDAPAuditor(url, bindDN, password, baseDN string, mapper *mapping.Mapper) *LDAPAuditor {
	return &LDAPAuditor{url: url, bindDN: bindDN, password: password, baseDN: baseDN, mapper: mapper}
}

func (l *LDAPAuditor) Provider() string { return "ldap" }

func (l *LDAPAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	conn, err := ldap.DialURL(l.url)
	if err != nil {
		return nil, fmt.Errorf("ldap dial %s: %w", l.url, err)
	}
	defer conn.Close()

	if err := conn.Bind(l.bindDN, l.password); err != nil {
		return nil, fmt.Errorf("ldap bind: %w", err)
	}

	var checks []audit.AuditCheck
	checks = append(checks, l.checkPasswordPolicy(conn, opts))
	checks = append(checks, l.checkStaleAccounts(conn, opts))
	checks = append(checks, l.checkPasswordNeverExpires(conn, opts))
	checks = append(checks, l.checkAdminGroupMembers(conn, opts))
	return checks, nil
}

func (l *LDAPAuditor) checkPasswordPolicy(conn *ldap.Conn, opts audit.AuditOptions) audit.AuditCheck {
	sr, err := conn.Search(ldap.NewSearchRequest(
		l.baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=domainDNS)",
		[]string{"minPwdLength", "pwdHistoryLength", "maxPwdAge", "pwdComplexity"},
		nil,
	))

	sev := db.SeverityMedium
	if err != nil || len(sr.Entries) == 0 {
		return audit.AuditCheck{
			ID: "ldap-password-policy", Title: "Password Policy Check",
			Passed: false, Severity: sev, Category: db.CategoryConfig,
			Evidence: fmt.Sprintf("Could not read domain password policy: %v", err),
			Controls: l.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
		}
	}

	entry := sr.Entries[0]
	minLen := entry.GetAttributeValue("minPwdLength")
	history := entry.GetAttributeValue("pwdHistoryLength")
	complexity := entry.GetAttributeValue("pwdComplexity")

	passed := minLen >= "8" && complexity == "1"
	evidence := fmt.Sprintf("minPwdLength=%s, pwdHistoryLength=%s, pwdComplexity=%s (1=enabled)", minLen, history, complexity)

	return audit.AuditCheck{
		ID: "ldap-password-policy", Title: "Domain Password Policy Strength",
		Description: "Domain password policy should require min 8 chars and complexity",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: l.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (l *LDAPAuditor) checkStaleAccounts(conn *ldap.Conn, opts audit.AuditOptions) audit.AuditCheck {
	// lastLogonTimestamp is in Windows FILETIME (100-nanosecond intervals since 1601-01-01)
	staleThreshold := time.Now().AddDate(0, 0, -90)
	windowsEpoch := time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC)
	thresholdFT := uint64(staleThreshold.Sub(windowsEpoch).Nanoseconds() / 100)

	filter := fmt.Sprintf("(&(objectClass=user)(objectCategory=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(lastLogonTimestamp<=%d))", thresholdFT)
	sr, err := conn.Search(ldap.NewSearchRequest(
		l.baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, []string{"sAMAccountName", "lastLogonTimestamp"}, nil,
	))

	sev := db.SeverityMedium
	if err != nil {
		return audit.AuditCheck{
			ID: "ldap-stale-accounts", Title: "Stale Active Directory Accounts",
			Passed: false, Severity: sev, Category: db.CategoryConfig,
			Evidence: fmt.Sprintf("Could not query stale accounts: %v", err),
			Controls: l.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
		}
	}

	passed := len(sr.Entries) == 0
	sample := make([]string, 0, 10)
	for i, e := range sr.Entries {
		if i >= 10 {
			break
		}
		sample = append(sample, e.GetAttributeValue("sAMAccountName"))
	}
	evidence := fmt.Sprintf("%d active accounts inactive for >90 days", len(sr.Entries))
	if len(sample) > 0 {
		evidence += ":\n" + strings.Join(sample, "\n")
	}

	return audit.AuditCheck{
		ID: "ldap-stale-accounts", Title: "No Stale Active Directory Accounts (>90 days)",
		Description: "Active user accounts inactive for more than 90 days should be disabled",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: l.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (l *LDAPAuditor) checkPasswordNeverExpires(conn *ldap.Conn, opts audit.AuditOptions) audit.AuditCheck {
	// userAccountControl bit 65536 = DONT_EXPIRE_PASSWORD
	filter := "(&(objectClass=user)(objectCategory=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(userAccountControl:1.2.840.113556.1.4.803:=65536))"
	sr, err := conn.Search(ldap.NewSearchRequest(
		l.baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, []string{"sAMAccountName", "description"}, nil,
	))

	sev := db.SeverityMedium
	if err != nil {
		return audit.AuditCheck{
			ID: "ldap-pw-never-expires", Title: "Password Never Expires Flag",
			Passed: false, Severity: sev, Category: db.CategoryConfig,
			Evidence: fmt.Sprintf("Could not query: %v", err),
			Controls: l.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
		}
	}

	passed := len(sr.Entries) == 0
	sample := make([]string, 0, 10)
	for i, e := range sr.Entries {
		if i >= 10 {
			break
		}
		sample = append(sample, e.GetAttributeValue("sAMAccountName"))
	}
	evidence := fmt.Sprintf("%d non-service accounts with PasswordNeverExpires set", len(sr.Entries))
	if len(sample) > 0 {
		evidence += ":\n" + strings.Join(sample, "\n")
	}

	return audit.AuditCheck{
		ID: "ldap-pw-never-expires", Title: "No User Accounts with PasswordNeverExpires",
		Description: "Regular user accounts should not have the DONT_EXPIRE_PASSWORD flag set",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: l.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (l *LDAPAuditor) checkAdminGroupMembers(conn *ldap.Conn, opts audit.AuditOptions) audit.AuditCheck {
	groups := []string{"Domain Admins", "Enterprise Admins"}
	sev := db.SeverityHigh
	var evidenceParts []string
	totalAdmins := 0

	for _, group := range groups {
		filter := fmt.Sprintf("(&(objectClass=group)(sAMAccountName=%s))", ldap.EscapeFilter(group))
		sr, err := conn.Search(ldap.NewSearchRequest(
			l.baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 0, false,
			filter, []string{"member"}, nil,
		))
		if err != nil || len(sr.Entries) == 0 {
			continue
		}
		members := sr.Entries[0].GetAttributeValues("member")
		totalAdmins += len(members)
		evidenceParts = append(evidenceParts, fmt.Sprintf("%s: %d member(s)", group, len(members)))
	}

	// Flag if any admin group has more than 5 members (principle of least privilege)
	passed := totalAdmins <= 5
	evidence := strings.Join(evidenceParts, "\n")
	if evidence == "" {
		evidence = "Could not enumerate admin groups."
	}

	return audit.AuditCheck{
		ID: "ldap-admin-members", Title: "Domain Admin Group Membership (≤5 members)",
		Description: "Domain Admins and Enterprise Admins groups should have minimal membership",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: l.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}
