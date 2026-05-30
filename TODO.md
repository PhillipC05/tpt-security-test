# TPT Security Platform — Task Checklist

## Phase 1 — Core Pipeline ✅ COMPLETE

- [x] Go module init (`github.com/tpt-security/tpt`), project structure, Cobra CLI skeleton
- [x] Core data model: `Finding`, `ScanJob`, `ControlMapping` types (`internal/db/models.go`)
- [x] SQLite storage layer — GORM + glebarez/sqlite, no CGO (`internal/db/store.go`)
- [x] **Nuclei adapter** — embedded Go SDK v3, compliance templates, normalize to `Finding[]` (`internal/scan/nuclei.go`)
- [x] **Naabu adapter** — port scanner exec, severity by port risk (`internal/scan/naabu.go`)
- [x] **SOC 2 control mapping YAML** — category + severity → Trust Services Criteria (`mappings/soc2.yaml`)
- [x] **ISO 27001 control mapping YAML** — category + severity → Annex A controls (`mappings/iso27001.yaml`)
- [x] **Control mapping engine** — load YAML, map findings offline (`internal/mapping/mapper.go`)
- [x] **HTML report generator** — exec summary, control coverage matrix, findings detail (`internal/report/report.go`)
- [x] **JSON report generator** — machine-readable output for compliance platform integrations
- [x] **AI layer** — Anthropic, OpenAI, Grok, OpenRouter; auto-detected by env var (`internal/ai/ai.go`)
- [x] **CLI: `tpt scan`** — target, scope, framework, concurrency flags (`cmd/tpt/commands/scan.go`)
- [x] **CLI: `tpt report`** — job ID, format (html/json/pdf), output path (`cmd/tpt/commands/report.go`)
- [x] **CLI: `tpt list`** — list all scan jobs (`cmd/tpt/commands/list.go`)
- [x] **Starter Nuclei templates** — 6 MIT-licensed compliance-organised templates (`templates/soc2/`, `templates/iso27001/`)

## Phase 2 — Broaden Coverage

- [x] **OWASP ZAP adapter** — REST API mode, parse JSON findings
- [x] **File import: .nessus** — parse Nessus XML export
- [x] **File import: Burp XML** — parse Burp Suite export
- [x] **File import: OpenVAS XML** — parse OpenVAS export
- [x] **PDF report** — HTML → PDF (go-pdf/fpdf)
- [x] **Retest tracking** — update finding status (open / remediated / accepted / false_positive)
- [x] **REST API server** — stdlib net/http with Go 1.22 pattern routing
- [x] **CLI: `tpt serve`** — start API server with port + db flags
- [x] **CLI: `tpt import`** — import existing scan files

## Phase 2b — Additional Scanners (Gap Analysis)

- [x] **TLS deep scanner** (`internal/scan/tls.go`, stdlib only) — cert chain, expiry, cipher suite strength, TLS 1.0/1.1 detection
  - Controls: SOC 2 CC6.7 · ISO 27001 A.8.24
- [x] **Email security scanner** (`internal/scan/email.go`, stdlib net only) — SPF, DKIM, DMARC DNS checks
  - Controls: SOC 2 CC6.6 · ISO 27001 A.8.20, A.8.21
- [x] **Secrets scanner** (`internal/scan/secrets.go`, Gitleaks exec MIT) — hardcoded creds, API keys in repo/directory
  - Controls: SOC 2 CC6.1, CC6.2 · ISO 27001 A.8.8, A.5.17
- [x] **Dependency vulnerability scanner** (`internal/scan/deps.go`, govulncheck BSD-3 + OSV-scanner Apache-2.0) — CVEs in Go + multi-language lockfiles
  - Controls: SOC 2 CC7.1, CC7.2 · ISO 27001 A.8.8
- [x] **Dalfox XSS scanner** (`internal/scan/dalfox.go`, exec MIT) — active XSS, open redirect
  - Controls: SOC 2 CC6.6 · ISO 27001 A.8.29
- [x] **New mapping categories** (`mappings/soc2.yaml`, `mappings/iso27001.yaml`) — added `email`, `secrets`, `dependency` categories
- [x] **Expand Nuclei templates** (`templates/`) — grew from 6 → 13 compliance-oriented templates
  - `soc2/cc6.3-broken-auth.yaml` — JWT, session fixation, insecure cookies
  - `soc2/cc6.6-cors-misconfig.yaml` — wildcard CORS, reflective CORS
  - `soc2/cc9.2-api-exposure.yaml` — Swagger, GraphQL introspection
  - `iso27001/a.5.17-auth-weakness.yaml` — default creds, HTTP basic auth
  - `iso27001/a.8.25-ssdlc.yaml` — debug endpoints, stack traces, .env exposure
  - `iso27001/a.8.29-injection.yaml` — SQLi indicators, SSTI
  - `iso27001/a.8.20-network-exposure.yaml` — exposed MongoDB, Redis, Elasticsearch

## Phase 2c — Remaining Scanner Gaps

- [x] **gosec** (`internal/scan/gosec.go`, exec Apache-2.0) — SAST for Go source code: weak crypto, unsafe patterns, hardcoded secrets in code
  - Controls: SOC 2 CC8.1 · ISO 27001 A.8.25, A.8.29
- [x] **syft** (`internal/scan/sbom.go`, exec Apache-2.0) — SBOM generation (CycloneDX/SPDX), supply chain visibility, license compliance
  - Controls: SOC 2 CC7.2 · ISO 27001 A.8.8, A.8.9
- [x] **Container/IaC scanner** (`internal/scan/container.go`, Trivy exec Apache-2.0) — image vulns + Terraform/K8s/Helm misconfiguration
  - Controls: SOC 2 CC7.1, CC8.1 · ISO 27001 A.8.8, A.8.9

## Phase 3 — Internal Audit Mode (`tpt audit`)

When a company runs this against their **own** infrastructure with internal API access, far more controls become automatable. This is a separate command mode alongside `tpt scan`.

```bash
tpt audit --provider okta --api-key <key> --domain example.okta.com --framework soc2
tpt audit --provider aws --profile default --region us-east-1 --framework iso27001
tpt audit --provider github --org myorg --token <token> --framework soc2
```

### Identity Providers (`internal/audit/idp/`)
- [x] **Okta auditor** — MFA policy enforcement, stale accounts (90d+), admin MFA, password policy strength
  - Controls: SOC 2 CC6.1, CC6.2, CC6.3 · ISO 27001 A.5.15, A.5.17
- [x] **Azure AD / Entra auditor** — Conditional Access MFA, guest accounts, privileged roles, password policy
  - Controls: SOC 2 CC6.1, CC6.2, CC6.3 · ISO 27001 A.5.15, A.5.17
- [x] **Google Workspace auditor** — 2-Step Verification enforcement, admin accounts, OAuth app access
  - Controls: SOC 2 CC6.1, CC6.2 · ISO 27001 A.5.15, A.5.17
- [x] **Auth0 auditor** — MFA rules, password policy, brute force protection settings
  - Controls: SOC 2 CC6.1, CC6.2 · ISO 27001 A.5.17

### Cloud Providers (`internal/audit/cloud/`)
- [x] **AWS auditor** — Root MFA, IAM password policy, CloudTrail enabled, public S3 buckets, encryption at rest, unrestricted security groups
  - Controls: SOC 2 CC6.1, CC6.6, CC6.7, CC7.2 · ISO 27001 A.5.15, A.8.8, A.8.20, A.8.24
- [x] **GCP auditor** — Org policy, audit logs enabled, service account key age, public storage buckets
  - Controls: SOC 2 CC6.1, CC7.2 · ISO 27001 A.8.8, A.8.20
- [x] **Azure auditor** — RBAC over-permissions, Activity Log retention, storage account public access, Defender enabled
  - Controls: SOC 2 CC6.1, CC6.6, CC7.2 · ISO 27001 A.5.15, A.8.20

### Code Repositories (`internal/audit/vcs/`)
- [x] **GitHub auditor** — Branch protection on main, required PR reviews, 2FA enforced for org, secret scanning enabled, dependency alerts
  - Controls: SOC 2 CC6.1, CC8.1 · ISO 27001 A.8.25, A.8.29
- [x] **GitLab auditor** — Protected branches, merge request approvals, 2FA enforcement, dependency scanning enabled
  - Controls: SOC 2 CC6.1, CC8.1 · ISO 27001 A.8.25

## Phase 3b — Provider-Agnostic & Alternative Infrastructure Auditors

### New Compliance Framework
- [x] **HIPAA Security Rule mapping** (`mappings/hipaa.yaml`) — all categories mapped to 45 CFR §164.308 / §164.312 technical safeguards; use with `--framework hipaa`

### New Category Constants (`internal/db/models.go`)
- [x] `CategoryInfrastructure` (`"infrastructure"`) and `CategoryKubernetes` (`"kubernetes"`) added to both SOC 2, ISO 27001, and HIPAA mappings

### Universal Infrastructure (`internal/audit/infra/`)
- [x] **Linux SSH auditor** (`linux.go`) — SSH config hardening, sysctl, firewall active, unattended-upgrades, fail2ban, world-writable /etc files
  - Deps: `golang.org/x/crypto/ssh` (already indirect) · Flags: `--linux-host`, `--linux-user`, `--linux-key`/`--linux-password`
  - Controls: SOC 2 CC6.1, CC6.6, CC7.1, CC7.2 · ISO 27001 A.8.8, A.8.9, A.8.20 · HIPAA §164.312(a)(1), §164.312(e)(1)
- [x] **Kubernetes cluster auditor** (`kubernetes.go`) — privileged pods, network policies, cluster-admin bindings, secrets as env vars, default SA automount
  - Deps: execs `kubectl` · Flags: `--kube-context`, `--kube-namespace`
  - Controls: SOC 2 CC6.1, CC6.6, CC7.1 · ISO 27001 A.8.8, A.8.9 · HIPAA §164.312(a)(1)

### Self-Hosted Identity (`internal/audit/idp/`)
- [x] **Active Directory / LDAP auditor** (`ldap.go`) — password policy, stale accounts (>90d), PasswordNeverExpires flag, Domain Admins membership
  - Deps: `github.com/go-ldap/ldap/v3` (already indirect) · Flags: `--ldap-url`, `--ldap-bind-dn`, `--ldap-bind-password`, `--ldap-base-dn`
  - Controls: SOC 2 CC6.1, CC6.2, CC6.3 · ISO 27001 A.5.15, A.5.17 · HIPAA §164.312(a)(2)(i), §164.312(d)
- [x] **Keycloak auditor** (`keycloak.go`) — brute force protection, OTP/TOTP required action, password min length, SSO session idle timeout
  - Deps: stdlib `net/http` · Flags: `--keycloak-url`, `--keycloak-realm`, `--keycloak-token`
  - Controls: SOC 2 CC6.1, CC6.2 · ISO 27001 A.5.17 · HIPAA §164.312(d)

### Alternative Clouds (`internal/audit/cloud/`)
- [x] **DigitalOcean auditor** (`digitalocean.go`) — droplets without firewall, managed databases with public network
  - Flags: `--do-token`
  - Controls: SOC 2 CC6.1, CC6.6, CC7.2 · ISO 27001 A.8.8, A.8.20
- [x] **Hetzner Cloud auditor** (`hetzner.go`) — servers without firewall/private network, SSH key age >365d, backups disabled
  - Flags: `--hetzner-token`
  - Controls: SOC 2 CC6.6, CC7.1 · ISO 27001 A.8.20, A.8.8
- [x] **Cloudflare auditor** (`cloudflare.go`) — SSL mode Full(Strict), DNSSEC, HSTS, account 2FA per member
  - Flags: `--cloudflare-token`, `--cloudflare-zone-id` (optional)
  - Controls: SOC 2 CC6.1, CC6.6, CC6.7 · ISO 27001 A.8.20, A.8.24 · HIPAA §164.312(e)(1)
- [x] **Vercel auditor** (`vercel.go`) — HTTPS enforced, deployment protection, team 2FA, NEXT_PUBLIC_ sensitive env var names
  - Flags: `--vercel-token`, `--vercel-team-id` (optional)
  - Controls: SOC 2 CC6.1, CC6.6, CC6.7 · ISO 27001 A.8.20, A.8.24
- [x] **Supabase auditor** (`supabase.go`) — RLS on all public tables, email confirmation, MFA, custom SMTP, PITR enabled
  - Flags: `--supabase-token`, `--supabase-project-ref`
  - Controls: SOC 2 CC6.1, CC6.3, CC7.2 · ISO 27001 A.5.15, A.8.8 · HIPAA §164.312(a)(1)
- [x] **Wasabi auditor** (`wasabi.go`) — public bucket ACLs (S3-compatible signed requests, zero new deps)
  - Flags: `--wasabi-access-key`, `--wasabi-secret-key`, `--wasabi-region`
  - Controls: SOC 2 CC6.1, CC6.6 · ISO 27001 A.8.20 · HIPAA §164.312(e)(1)
- [x] **Backblaze B2 auditor** (`backblaze.go`) — public buckets, unrestricted deleteFiles application keys
  - Flags: `--backblaze-key-id`, `--backblaze-app-key`
  - Controls: SOC 2 CC6.1, CC6.6 · ISO 27001 A.8.20 · HIPAA §164.312(e)(1)

### Alternative VCS (`internal/audit/vcs/`)
- [x] **Bitbucket Cloud auditor** (`bitbucket.go`) — branch restrictions per repo, IP allowlist configured
  - Flags: `--bitbucket-workspace`, `--bitbucket-token`
  - Controls: SOC 2 CC6.1, CC8.1 · ISO 27001 A.8.25
- [x] **Gitea / Forgejo auditor** (`gitea.go`) — branch protection on default branch, site admin count ≤3
  - Flags: `--gitea-url`, `--gitea-org`, `--gitea-token`
  - Controls: SOC 2 CC6.1, CC8.1 · ISO 27001 A.8.25

## Phase 3c — AI Governance (`tpt audit --provider ai-governance`)

File-system auditor that scans a project path for evidence of AI governance controls,
aligned with NIST AI RMF and emerging ISO 42001 assessments. No external API required.

- [x] **`CategoryAIGovernance`** (`"ai_governance"`) added to `internal/db/models.go`
- [x] **`ai_governance` mapping category** added to `mappings/soc2.yaml` (CC6.1, CC6.2, CC6.3, CC7.2, CC9.2) and `mappings/iso27001.yaml` (A.5.15, A.5.17, A.5.18, A.5.23, A.8.8, A.8.16)
- [x] **AI Governance auditor** (`internal/audit/ai/governance.go`) — 5 checks:
  - `ai-gov-key-hardcoding` — regex scan for hardcoded AI API keys (`sk-ant-`, `sk-`, `AIzaSy`, `xai-`, `or-v1-`)
  - `ai-gov-key-isolation` — count distinct AI key env vars in `.env.example` / compose files
  - `ai-gov-action-log` — detect structured logging library imports (zap, zerolog, slog) or agent log files
  - `ai-gov-policy-doc` — look for `AI_POLICY.md`, `docs/ai-governance.md`, or AI content in `SECURITY.md`
  - `ai-gov-data-boundary` — search source for PII/redaction terms near AI API usage
  - Controls: SOC 2 CC6.1, CC6.2, CC7.2, CC9.2 · ISO 27001 A.5.23, A.5.15, A.5.17, A.8.16
- [x] **CLI wiring** — `--provider ai-governance`, `--ai-gov-path` flag (default `.`)

## Phase 5 — Web UI (`tpt serve`)

HTMX + Tailwind CSS + DaisyUI — embedded in the binary, no build step, dark "night" theme.

- [x] **`internal/web/web.go`** — `WebHandler`, template parsing, route registration, data types, helper functions
- [x] **`internal/web/templates/layout.html`** — base shell: navbar, Tailwind CDN, DaisyUI CDN, HTMX CDN
- [x] **`internal/web/templates/dashboard.html`** — stats row (scans / open findings / frameworks) + job cards grid
- [x] **`internal/web/templates/job.html`** — job header, severity breakdown bars, filter tabs, findings table
- [x] **`internal/web/templates/partials/finding_row.html`** — `<tr>` partial, HTMX swap target for status updates
- [x] **`internal/web/templates/partials/finding_detail.html`** — accordion panel: evidence, remediation, control badges, status select
- [x] **`internal/db/store.go`** — added `GetFinding(id)` method
- [x] **`internal/api/server.go`** — mounts `WebHandler` routes alongside API routes; `New()` now returns error
- [x] **`cmd/tpt/commands/serve.go`** — updated startup output with Web UI URL

## Phase 4 — Polish

- [x] **AI layer integration into reports** — per-finding remediation + executive summary narrative wired into `tpt report`; `--no-ai` flag to disable
- [x] **Static remediation templates** (`internal/remediation/templates.go`) — 20+ keyword + category rules; used as fallback when no AI key set
- [x] **Docker + docker-compose** — multi-stage Alpine image, `/data` volume, all API keys passed via env
- [x] **GitHub Actions CI** — build, vet, test (race detector), golangci-lint, Docker build
- [x] **Methodology statement generator** (`internal/report/methodology.go`) — PTES/OWASP/NIST appendix with tool list and timeline; `--methodology` flag (default on)

## Completed

### Phase 1 — Core Pipeline
- Go monorepo scaffold with cobra CLI
- Core data model: `Finding`, `ScanJob`, `ControlMapping`
- SQLite storage layer (GORM + glebarez/sqlite)
- **Naabu adapter** — port scanner, normalize to `Finding[]`
- **Nuclei adapter** — embedded Go SDK, normalize to `Finding[]`
- **SOC 2 control mapping YAML** — finding category + severity → Trust Services Criteria
- **ISO 27001 control mapping YAML** — finding category + severity → Annex A controls
- **Control mapping engine** — load YAML, map findings offline
- **HTML report generator** — executive summary, control coverage matrix, findings detail
- **JSON report generator** — machine-readable output
- **CLI: `tpt scan`** — target, scope, framework flags
- **CLI: `tpt report`** — job ID, format, output path flags

### Phase 2 — Broaden Coverage
- **OWASP ZAP adapter** (`internal/scan/zap.go`) — spider + passive alerts via REST API
- **File importers** (`internal/importer/`) — .nessus, Burp XML, OpenVAS XML
- **PDF report** (`internal/report/pdf.go`) — go-pdf/fpdf, severity grid + tables
- **Retest tracking** (`tpt retest <id> <status>`) — open/remediated/accepted/false_positive
- **REST API server** (`internal/api/server.go`) — GET jobs/findings, PATCH status
- **CLI: `tpt serve`** — port + db flags
- **CLI: `tpt import`** — auto-detects format by extension/XML probe
