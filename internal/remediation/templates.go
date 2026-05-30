// Package remediation provides static per-category remediation advice used as
// a fallback when no AI API key is configured.
package remediation

import (
	"strings"

	"github.com/tpt-security/tpt/internal/db"
)

// Lookup returns the best-match static remediation text for a finding.
// It first tries to match by title keywords, then falls back to category defaults.
func Lookup(f *db.Finding) string {
	title := strings.ToLower(f.Title)

	// Title-keyword matches (highest specificity)
	for _, rule := range keywordRules {
		for _, kw := range rule.keywords {
			if strings.Contains(title, kw) {
				return rule.advice
			}
		}
	}

	// Category fallback
	if advice, ok := categoryDefaults[f.Category]; ok {
		return advice
	}
	return "Review the finding evidence and apply vendor-recommended hardening guidance. Refer to NIST SP 800-53 or CIS Benchmarks for control-specific remediation steps."
}

type keywordRule struct {
	keywords []string
	advice   string
}

var keywordRules = []keywordRule{
	{
		keywords: []string{"tls 1.0", "tls1.0", "ssl 3.0", "sslv3"},
		advice:   "Disable TLS 1.0 and SSL 3.0 in the server configuration. Set the minimum TLS version to 1.2 and prefer TLS 1.3. Update cipher suite lists to exclude RC4, DES, and 3DES.",
	},
	{
		keywords: []string{"tls 1.1", "tls1.1"},
		advice:   "Disable TLS 1.1 in the server configuration. Require TLS 1.2 as the minimum version and enable TLS 1.3 support.",
	},
	{
		keywords: []string{"certificate expired", "cert expired"},
		advice:   "Renew the TLS certificate immediately. Automate future renewals with ACME/Let's Encrypt (certbot) or your certificate management platform to prevent recurrence.",
	},
	{
		keywords: []string{"certificate expir"},
		advice:   "Renew the TLS certificate before the expiry date. Set up automated renewal with ACME/Let's Encrypt or configure alerts 30 days before expiry.",
	},
	{
		keywords: []string{"weak cipher", "rc4", "3des", "sweet32"},
		advice:   "Remove RC4, DES, and 3DES cipher suites from the server TLS configuration. Prefer ECDHE+AES-GCM and ChaCha20-Poly1305 cipher suites that provide forward secrecy.",
	},
	{
		keywords: []string{"spf", "sender policy"},
		advice:   `Publish a restrictive SPF TXT record for your domain: "v=spf1 include:<mail-provider> -all". Use -all (hard fail) or ~all (soft fail) — never +all. Test with tools such as MXToolbox.`,
	},
	{
		keywords: []string{"dmarc"},
		advice:   `Publish a DMARC TXT record at _dmarc.<domain>: "v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>". Escalate policy from p=none → p=quarantine → p=reject over 30–60 days as you monitor the rua reports.`,
	},
	{
		keywords: []string{"dkim"},
		advice:   "Configure DKIM signing on your mail server (Postfix, Google Workspace, Microsoft 365). Publish the public key as a TXT record at <selector>._domainkey.<domain>. Use a 2048-bit RSA key minimum.",
	},
	{
		keywords: []string{"hardcoded secret", "hardcoded credential", "api key", "secret"},
		advice:   "Remove the secret from source code and commit history (use git filter-repo or BFG Repo-Cleaner). Rotate the credential immediately. Store secrets in environment variables or a secrets manager such as HashiCorp Vault, AWS Secrets Manager, or 1Password Secrets Automation.",
	},
	{
		keywords: []string{"sql injection", "sqli"},
		advice:   "Replace dynamic SQL string concatenation with parameterised queries or prepared statements. Apply an ORM with built-in escaping. Implement a Web Application Firewall (WAF) as a defence-in-depth layer.",
	},
	{
		keywords: []string{"xss", "cross-site scripting"},
		advice:   "HTML-encode all user-supplied output using a context-aware escaping library. Set Content-Security-Policy headers to restrict inline script execution. Enable HttpOnly and Secure flags on all session cookies.",
	},
	{
		keywords: []string{"open redirect"},
		advice:   "Validate redirect targets against a server-side allowlist of trusted domains. Never construct redirect URLs from unvalidated user input. Return an error or redirect to a safe default when validation fails.",
	},
	{
		keywords: []string{"cors"},
		advice:   "Set Access-Control-Allow-Origin to an explicit list of trusted origins rather than a wildcard or reflected value. Never allow credentials (Access-Control-Allow-Credentials: true) alongside a wildcard origin.",
	},
	{
		keywords: []string{"swagger", "openapi", "api documentation"},
		advice:   "Restrict access to API documentation endpoints behind authentication or remove them from production deployments. Disable GraphQL introspection in production with a server-side configuration flag.",
	},
	{
		keywords: []string{"default credential", "default password"},
		advice:   "Change all default credentials immediately. Enforce strong unique passwords during initial provisioning. Remove or disable default administrative accounts where possible.",
	},
	{
		keywords: []string{"debug", "stack trace", ".env"},
		advice:   "Disable debug mode and verbose error output in production environments. Set environment-specific configuration flags (e.g. DEBUG=false, APP_ENV=production). Ensure .env files are in .gitignore and not served by the web server.",
	},
	{
		keywords: []string{"mongodb", "redis", "elasticsearch"},
		advice:   "Immediately restrict access to database and cache services using network-level controls (firewall rules, security groups). Enable authentication and TLS on all datastore ports. Follow the principle of least privilege for service accounts.",
	},
	{
		keywords: []string{"vulnerable dependency", "cve-"},
		advice:   "Update the affected dependency to the minimum patched version listed in the CVE advisory. Use a dependency management tool (Dependabot, Renovate) to automate future updates. Review the SBOM for other affected packages.",
	},
}

var categoryDefaults = map[db.Category]string{
	db.CategoryNetwork: "Restrict unnecessary open ports using firewall rules or security groups. Apply the principle of least exposure — only expose services that are required externally. Keep network services patched and monitor for new vulnerabilities.",
	db.CategoryWeb:     "Apply input validation and output encoding throughout the application. Implement security headers (CSP, HSTS, X-Frame-Options). Keep web frameworks and CMS plugins updated. Use a WAF in blocking mode.",
	db.CategoryAPI:     "Enforce authentication and authorisation on all API endpoints. Rate-limit unauthenticated endpoints. Return minimal error information to clients. Version and deprecate endpoints explicitly.",
	db.CategoryConfig:  "Harden server and service configurations using CIS Benchmarks or vendor hardening guides. Automate configuration management with Ansible, Terraform, or equivalent tooling. Audit configurations periodically.",
	db.CategoryCrypto:  "Use TLS 1.2 or 1.3 for all network communication. Prefer ECDHE key exchange for forward secrecy. Rotate certificates before expiry and monitor cipher suite strength.",
	db.CategoryEmail:   "Publish and validate SPF, DKIM, and DMARC DNS records. Use a DMARC policy of p=quarantine or p=reject. Monitor DMARC aggregate reports for anomalies.",
	db.CategorySecrets: "Never commit secrets to source control. Use environment variables or a secrets manager (HashiCorp Vault, AWS Secrets Manager). Rotate all exposed credentials immediately.",
	db.CategoryDependency: "Keep dependencies up to date using automated tools (Dependabot, Renovate). Subscribe to vulnerability feeds for key libraries. Pin dependency versions and verify checksums in CI.",
}
