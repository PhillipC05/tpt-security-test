# Configuration Reference

All configuration is via CLI flags. There are no config files — flags can be scripted or set in shell aliases.

---

## Global flags (available on all commands)

| Flag | Default | Description |
|------|---------|-------------|
| `--db` | `tpt.db` | Path to the SQLite database file |
| `--mappings-dir` | `mappings` | Directory containing `*.yaml` control mapping files |

---

## `tpt scan`

Scan a network target and map findings to compliance controls.

```
tpt scan <target> [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--framework` | `soc2` | Compliance frameworks to map against (comma-separated or repeated). Values: `soc2`, `iso27001`, `hipaa`, or any custom framework filename |
| `--scope` | `web,network` | Scan modules to run (comma-separated). See scope table below |
| `--template-dir` | `templates` | Path to Nuclei templates directory |
| `--concurrency` | `10` | Concurrent Nuclei workers |
| `--scheme` | *(auto)* | URL scheme override: `http` or `https` |
| `--zap-url` | | OWASP ZAP REST API URL — enables the ZAP scanner (e.g. `http://localhost:8080`) |
| `--zap-api-key` | | ZAP API key (if configured in ZAP) |
| `--secrets-dir` | | Directory to scan for hardcoded secrets — requires `gitleaks` in PATH |
| `--deps-dir` | | Directory to scan for vulnerable dependencies — requires `govulncheck` and/or `osv-scanner` |

### Scope values

| Value | Scanners activated |
|-------|-------------------|
| `network` | Naabu (port scan) + TLS inspector |
| `web` | Nuclei + Dalfox |
| `api` | Nuclei + Dalfox |
| `tls` | TLS inspector only |
| `crypto` | TLS inspector only |
| `email` | SPF / DKIM / DMARC checker |

Multiple scopes can be combined: `--scope web,network,email`

### Examples

```bash
# Full web + network scan with all three frameworks
tpt scan example.com --scope web,network,tls,email --framework soc2,iso27001,hipaa

# Web-only scan with custom ZAP instance
tpt scan example.com --scope web --zap-url http://localhost:8080

# Scan with secrets and dependency checks
tpt scan myapp --secrets-dir ./src --deps-dir . --framework soc2

# HTTP target on non-standard port
tpt scan example.com --scheme http --scope web
```

---

## `tpt audit`

Run a compliance audit against your own infrastructure using API credentials.

```
tpt audit --provider <name> [provider-flags] [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--provider` | *(required)* | Provider name — see provider reference below |
| `--framework` | `soc2,iso27001` | Frameworks to map against |

### Cloud providers

#### `aws`
```bash
tpt audit --provider aws --aws-profile <profile> --aws-region <region>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--aws-profile` | `default` | AWS CLI named profile |
| `--aws-region` | `us-east-1` | AWS region to query |

Requires `aws` CLI v2 installed and configured. No additional IAM permissions needed beyond `ReadOnlyAccess`.

#### `gcp`
```bash
tpt audit --provider gcp --gcp-project-id <id> --gcp-token $(gcloud auth print-access-token)
```
| Flag | Default | Description |
|------|---------|-------------|
| `--gcp-project-id` | *(required)* | GCP project ID |
| `--gcp-token` | *(required)* | GCP bearer token |

#### `azure`
```bash
tpt audit --provider azure --azure-subscription-id <id> --azure-token $(az account get-access-token --query accessToken -o tsv)
```
| Flag | Default | Description |
|------|---------|-------------|
| `--azure-subscription-id` | *(required)* | Azure subscription ID |
| `--azure-token` | *(required)* | Azure bearer token |

#### `digitalocean`
```bash
tpt audit --provider digitalocean --do-token <token>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--do-token` | *(required)* | DigitalOcean personal access token. Required scopes: `read` |

#### `hetzner`
```bash
tpt audit --provider hetzner --hetzner-token <token>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--hetzner-token` | *(required)* | Hetzner Cloud API token (read-only) |

#### `cloudflare`
```bash
tpt audit --provider cloudflare --cloudflare-token <token>
tpt audit --provider cloudflare --cloudflare-token <token> --cloudflare-zone-id <zone-id>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--cloudflare-token` | *(required)* | Cloudflare API token. Required permissions: Zone:Read, Account:Read |
| `--cloudflare-zone-id` | *(all zones)* | Audit a specific zone only |

#### `vercel`
```bash
tpt audit --provider vercel --vercel-token <token> --vercel-team-id <id>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--vercel-token` | *(required)* | Vercel API token |
| `--vercel-team-id` | *(personal)* | Vercel team ID (omit for personal account) |

#### `supabase`
```bash
tpt audit --provider supabase --supabase-token <token> --supabase-project-ref <ref>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--supabase-token` | *(required)* | Supabase Management API token |
| `--supabase-project-ref` | *(required)* | Project reference ID (found in project URL) |

#### `wasabi`
```bash
tpt audit --provider wasabi --wasabi-access-key <key> --wasabi-secret-key <secret>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--wasabi-access-key` | *(required)* | Wasabi access key ID |
| `--wasabi-secret-key` | *(required)* | Wasabi secret access key |
| `--wasabi-region` | `us-east-1` | Wasabi region |

#### `backblaze`
```bash
tpt audit --provider backblaze --backblaze-key-id <id> --backblaze-app-key <key>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--backblaze-key-id` | *(required)* | Backblaze B2 key ID |
| `--backblaze-app-key` | *(required)* | Backblaze B2 application key |

### Identity providers

#### `okta`
```bash
tpt audit --provider okta --okta-domain example.okta.com --okta-api-key <token>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--okta-domain` | *(required)* | Okta domain (without `https://`) |
| `--okta-api-key` | *(required)* | Okta SSWS API token — requires `okta.policies.read` and `okta.users.read` |

#### `azure-ad`
```bash
tpt audit --provider azure-ad --azure-tenant-id <id> --azure-token <token>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--azure-tenant-id` | *(required)* | Azure / Entra tenant ID |
| `--azure-token` | *(required)* | Azure bearer token with `Directory.Read.All` scope |

#### `google-workspace`
```bash
tpt audit --provider google-workspace --google-domain example.com --google-token <token>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--google-domain` | *(required)* | Google Workspace primary domain |
| `--google-token` | *(required)* | OAuth2 token with `admin.directory.user.readonly` scope |

#### `auth0`
```bash
tpt audit --provider auth0 --auth0-domain example.auth0.com --auth0-token <token>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--auth0-domain` | *(required)* | Auth0 tenant domain |
| `--auth0-token` | *(required)* | Auth0 Management API token with `read:tenant_settings`, `read:clients`, `read:users` |

#### `keycloak`
```bash
tpt audit --provider keycloak --keycloak-url http://keycloak:8080 --keycloak-realm master --keycloak-token <token>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--keycloak-url` | *(required)* | Keycloak base URL |
| `--keycloak-realm` | `master` | Realm to audit |
| `--keycloak-token` | *(required)* | Admin bearer token (`POST /realms/master/protocol/openid-connect/token`) |

#### `ldap`
```bash
tpt audit --provider ldap \
  --ldap-url ldap://dc.corp.local:389 \
  --ldap-bind-dn "cn=tpt-audit,dc=corp,dc=local" \
  --ldap-bind-password <pass> \
  --ldap-base-dn "dc=corp,dc=local"
```
| Flag | Default | Description |
|------|---------|-------------|
| `--ldap-url` | *(required)* | LDAP URL: `ldap://host:389` or `ldaps://host:636` |
| `--ldap-bind-dn` | *(required)* | Bind distinguished name |
| `--ldap-bind-password` | | Bind password (can be empty for anonymous bind if allowed) |
| `--ldap-base-dn` | *(required)* | Search base DN |

The bind account needs read access to `domainDNS`, `user`, and `group` objects.

### Infrastructure

#### `linux`
```bash
tpt audit --provider linux --linux-host 10.0.0.1:22 --linux-user ubuntu --linux-key ~/.ssh/id_rsa
```
| Flag | Default | Description |
|------|---------|-------------|
| `--linux-host` | *(required)* | `host:port` — port defaults to 22 if omitted |
| `--linux-user` | *(required)* | SSH username |
| `--linux-key` | | Path to SSH private key file |
| `--linux-password` | | SSH password (key-based auth is preferred) |

The SSH user needs read access to `/etc/ssh/sshd_config` and the ability to run `sysctl -n`, `systemctl is-active`, `ufw status`, `find`, and `dpkg`/`rpm` queries.

#### `kubernetes`
```bash
tpt audit --provider kubernetes --kube-context prod-cluster
```
| Flag | Default | Description |
|------|---------|-------------|
| `--kube-context` | *(current)* | kubectl context name |
| `--kube-namespace` | *(all)* | Limit checks to a specific namespace |

Requires `kubectl` in PATH. The kubeconfig must have `get`/`list` permissions on `pods`, `namespaces`, `networkpolicies`, `clusterrolebindings`, and `serviceaccounts`.

### VCS providers

#### `github`
```bash
tpt audit --provider github --github-org myorg --github-token <token>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--github-org` | *(required)* | GitHub organisation name |
| `--github-token` | *(required)* | Personal access token with `read:org`, `repo` scopes |

#### `gitlab`
```bash
tpt audit --provider gitlab --gitlab-group-id 123 --gitlab-token <token>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--gitlab-group-id` | *(required)* | GitLab group ID or path |
| `--gitlab-base-url` | `https://gitlab.com` | Base URL for self-hosted GitLab |
| `--gitlab-token` | *(required)* | Personal access token with `read_api` scope |

#### `bitbucket`
```bash
tpt audit --provider bitbucket --bitbucket-workspace myworkspace --bitbucket-token <token>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--bitbucket-workspace` | *(required)* | Bitbucket Cloud workspace slug |
| `--bitbucket-token` | *(required)* | App password or OAuth token with `repository:read`, `workspace:read` |

#### `gitea`
```bash
tpt audit --provider gitea --gitea-url https://git.example.com --gitea-org myorg --gitea-token <token>
```
| Flag | Default | Description |
|------|---------|-------------|
| `--gitea-url` | *(required)* | Gitea/Forgejo base URL |
| `--gitea-org` | *(required)* | Organisation name |
| `--gitea-token` | *(required)* | API token with `read:organization`, `read:repository` |

---

## `tpt report`

Generate reports for a completed scan or audit job.

```
tpt report <job-id> [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--format` | `html,json` | Output formats: `html`, `json`, `pdf` (comma-separated or repeated) |
| `--output` | `reports` | Output directory |
| `--no-ai` | `false` | Disable AI enhancement even if an API key is set |
| `--methodology` | `true` | Include PTES/OWASP/NIST methodology appendix |

---

## `tpt serve`

Start the web UI and REST API server.

```
tpt serve [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--port` | `4242` | TCP port to listen on |

Open `http://localhost:4242` in a browser to access the web UI.

### Web UI routes

| Path | Description |
|------|-------------|
| `GET /` | Dashboard — all jobs, stats, framework coverage |
| `GET /jobs/{id}` | Job detail — severity breakdown, filter tabs, findings table |
| `GET /jobs/{id}/findings/{fid}` | Finding detail partial (HTMX — expands inline in table) |
| `PATCH /jobs/{id}/findings/{fid}/status` | Update finding status (HTMX — re-renders the row) |

### REST API endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Liveness check — returns `{"status":"ok"}` |
| `GET` | `/api/jobs` | List all scan/audit jobs |
| `GET` | `/api/jobs/{id}` | Get a single job |
| `GET` | `/api/jobs/{id}/findings` | List all findings for a job |
| `GET` | `/api/jobs/{id}/report` | Get the full report as JSON |
| `PATCH` | `/api/findings/{id}/status` | Update finding status |

`PATCH` body: `{"status": "remediated"}` — values: `open`, `remediated`, `accepted`, `false_positive`

---

## `tpt import`

Import scan results from external scanner exports.

```
tpt import <file> [file...] [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--target` | `imported` | Target description shown in reports |
| `--framework` | `soc2` | Frameworks to map imported findings against |

Supported file types: `.nessus` (Nessus XML), `.xml` (Burp Suite or OpenVAS — auto-detected by content).

---

## `tpt retest`

Update the status of a single finding (for retest tracking).

```
tpt retest <finding-id> <status>
```

Valid statuses: `open`, `remediated`, `accepted`, `false_positive`

---

## `tpt list`

List all jobs in the database.

```
tpt list [flags]
```

Output is a table with job ID, target, frameworks, status, and finding count.
