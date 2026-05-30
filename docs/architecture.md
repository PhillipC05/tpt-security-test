# System Architecture

## Overview

TPT Security Platform is a single Go binary (`tpt`) that orchestrates security scanning, compliance auditing, and report generation. It stores all state in a local SQLite database and has no required external services.

```
┌─────────────────────────────────────────────────────────────┐
│                        tpt CLI                              │
│   scan │ audit │ import │ report │ serve │ retest │ list    │
└───────┬──────────────────────────────────────┬──────────────┘
        │                                      │ tpt serve
        │                         ┌────────────▼─────────────┐
        │                         │   Web UI (HTMX/Tailwind) │
        │                         │   internal/web/          │
        │                         │   GET /                  │
        │                         │   GET /jobs/{id}         │
        │                         │   PATCH findings/status  │
        │                         ├──────────────────────────┤
        │                         │   REST API               │
        │                         │   internal/api/          │
        │                         │   GET /api/jobs          │
        │                         │   GET /api/jobs/{id}/... │
        │                         └────────────┬─────────────┘
        │                                      │
        │
        ▼
┌───────────────────┐     ┌──────────────────────────────────┐
│   Scanner layer   │     │        Auditor layer             │
│                   │     │                                  │
│  nuclei  naabu    │     │  cloud: aws gcp azure do hetzner │
│  zap     tls      │     │         cloudflare vercel        │
│  email   secrets  │     │         supabase wasabi backblaze│
│  deps    dalfox   │     │  idp:   okta azure-ad google     │
│                   │     │         auth0 keycloak ldap      │
│  → []Finding      │     │  vcs:   github gitlab bitbucket  │
└─────────┬─────────┘     │         gitea                    │
          │               │  infra: linux kubernetes         │
          │               │  → []AuditCheck → []Finding      │
          └───────────────┴──────────────┬───────────────────┘
                                         │
                          ┌──────────────▼──────────────┐
                          │      Mapping engine         │
                          │  mappings/soc2.yaml         │
                          │  mappings/iso27001.yaml      │
                          │  mappings/hipaa.yaml         │
                          │  (+ any custom *.yaml)      │
                          │  category+severity → controls│
                          └──────────────┬──────────────┘
                                         │
                          ┌──────────────▼──────────────┐
                          │     SQLite database         │
                          │  ScanJob · Finding          │
                          └──────────────┬──────────────┘
                                         │
                     ┌───────────────────┼────────────────────┐
                     │                   │                    │
           ┌─────────▼────────┐ ┌───────▼──────┐  ┌─────────▼────────┐
           │   HTML report    │ │  JSON report │  │   PDF report     │
           │  (self-contained)│ │  (API-ready) │  │  (go-pdf/fpdf)   │
           └──────────────────┘ └──────────────┘  └──────────────────┘
                     │
           ┌─────────▼────────┐
           │   AI layer       │
           │  Anthropic / OAI │   ← optional, env-key activated
           │  exec summary    │
           │  per-finding     │
           │  remediation     │
           └──────────────────┘
```

## Components

### CLI (`cmd/tpt/`)

Cobra-based CLI. Each subcommand is in `cmd/tpt/commands/`. `main.go` registers all commands and calls `root.Execute()`. No global state — all context is passed down via function arguments.

### Scanner layer (`internal/scan/`)

All scanners implement the `Scanner` interface:

```go
type Scanner interface {
    Name() string
    IsAvailable(ctx context.Context) bool
    Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error)
}
```

`IsAvailable` is called before each scan so unavailable tools (e.g. `gitleaks` not installed) are skipped with a `[skip]` message rather than failing the whole job. The `buildScanners()` function in `scan.go` selects which scanners run based on the `--scope` flag.

**Scanner types:**
- **Embedded library** — Nuclei uses `github.com/projectdiscovery/nuclei/v3/lib` directly; always available
- **exec wrapper** — Naabu, Gitleaks, govulncheck, Dalfox, osv-scanner, kubectl; `IsAvailable` does `exec.LookPath`
- **Pure stdlib** — TLS inspector, email checker; always available
- **REST API client** — OWASP ZAP; `IsAvailable` does an HTTP probe

### Auditor layer (`internal/audit/`)

Auditors implement a parallel interface:

```go
type Auditor interface {
    Provider() string
    Run(ctx context.Context, opts AuditOptions) ([]AuditCheck, error)
}
```

`AuditCheck` has a `Passed bool` field — passing checks are stored as `StatusAccepted` findings (compliance evidence), failing checks as `StatusOpen` (gaps). Both flow through the same reporting pipeline.

`ChecksToFindings()` in `auditor.go` handles the conversion and JSON-encodes the `Controls` slice.

**Auditor patterns:**
- **REST API** — most cloud/SaaS providers; private `get()` helper + private `checkXxx()` methods
- **CLI exec** — AWS (wraps `aws` CLI), Kubernetes (wraps `kubectl`)
- **SSH exec** — Linux auditor; dials with `golang.org/x/crypto/ssh`, runs commands via `session.Output()`
- **LDAP protocol** — Active Directory auditor; uses `github.com/go-ldap/ldap/v3`

### Mapping engine (`internal/mapping/`)

Loads all `*.yaml` files from the mappings directory at startup. Each file is keyed by its basename (e.g. `soc2.yaml` → framework `"soc2"`). The `Map(category, severity, frameworks)` method does a linear scan of rules and returns matched `[]ControlMapping`.

The mapper is **stateless and thread-safe** after `Load()` — it can be shared across concurrent scanners.

Rule format:
```yaml
- category: web          # db.Category constant value
  severity: [high, critical]
  controls:
    - id: CC6.6
      name: Security measures against threats outside system boundaries
      relevance: direct  # or "supporting"
```

### Database (`internal/db/`)

GORM with `glebarez/sqlite` (pure Go, no CGO). Two tables: `ScanJob` and `Finding`. `AutoMigrate` runs on every `db.Open()` — safe to run repeatedly, only adds missing columns.

`Controls` on `Finding` is stored as a JSON string to avoid a join table. Decoded by report generators and the API.

### Report layer (`internal/report/`)

- `Build()` assembles a `Report` struct from job + findings, deduplicates controls, counts severities
- `WriteHTML()` uses `html/template` with an inline template (no external files required)
- `WritePDF()` uses `go-pdf/fpdf`
- `WriteJSON()` marshals the `Report` struct
- `MethodologyStatement()` generates the PTES/OWASP/NIST appendix text

### AI layer (`internal/ai/`)

Optional — activated when any of `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GROK_API_KEY`, `OPENROUTER_API_KEY` is set. `ai.New()` returns `nil` if no key is found; all methods on a nil `*Client` are no-ops. Grok and OpenRouter use the OpenAI-compatible Chat Completions endpoint.

### Web UI (`internal/web/`)

Server-rendered UI using Go's `html/template` package with HTMX for dynamic interactions and Tailwind CSS + DaisyUI for styling. No build step — CDN-loaded assets, templates embedded in the binary.

**Routes:**
- `GET /` — Dashboard: all jobs, stats bar (total scans, open findings, frameworks in use)
- `GET /jobs/{id}` — Job detail: severity breakdown bars, filter tabs, findings table
- `GET /jobs/{id}/findings/{fid}` — Finding detail partial (HTMX target; expands inline in the table)
- `PATCH /jobs/{id}/findings/{fid}/status` — Update status; returns re-rendered row (HTMX swap)

**HTMX interactions:**
1. Clicking a finding row `▾` button fetches the detail partial and inserts it into a hidden row below — no page reload
2. Changing the status dropdown fires a `PATCH` request; the server re-renders the row and swaps it in place

**Template helpers** (`funcMap`): `severityBadge`, `statusBadge`, `frameworkBadge`, `fmtTime`, `pct`, `selected` — map Go types to DaisyUI CSS class strings.

### REST API (`internal/api/`)

Stdlib `net/http` with Go 1.22 pattern routing (`METHOD /path/{id}`). Stateless — reads/writes only through the `db.Store`. Shuts down cleanly when the context is cancelled (used by `tpt serve` with signal handling). The web UI and REST API share the same `http.ServeMux` and the same process — `web.NewWebHandler` registers its routes first, then the API routes are added.

## Data flow

### Scan job

```
tpt scan example.com
  → create ScanJob (status: running)
  → for each Scanner in buildScanners(scope):
      Scanner.Scan() → []db.Finding
      mapper.Map(category, severity, frameworks) → []ControlMapping (JSON)
      store.CreateFinding() for each
  → update ScanJob (status: complete)
  → print summary
```

### Audit job

```
tpt audit --provider aws
  → create ScanJob (target: "aws", scope: ["audit"])
  → Auditor.Run() → []AuditCheck
  → ChecksToFindings(jobID, checks) → []db.Finding
  → store.CreateFinding() for each
  → update ScanJob (status: complete)
```

### Report generation

```
tpt report <job-id>
  → store.GetJob() + store.GetFindingsByJob()
  → fill missing Remediation from remediation.Lookup() (static templates)
  → report.Build() → *Report
  → if AI key set: ai.ExecutiveSummary() + ai.EnhanceFinding() per gap
  → if --methodology: report.MethodologyStatement()
  → r.WriteHTML() / r.WriteJSON() / r.WritePDF()
```

## Database schema

```sql
CREATE TABLE scan_jobs (
    id           TEXT PRIMARY KEY,
    target       TEXT,
    scope        TEXT,      -- JSON []string
    frameworks   TEXT,      -- JSON []string
    status       TEXT,      -- queued|running|complete|failed
    error        TEXT,
    started_at   DATETIME,
    completed_at DATETIME
);

CREATE TABLE findings (
    id             TEXT PRIMARY KEY,
    job_id         TEXT,
    title          TEXT,
    severity       TEXT,      -- critical|high|medium|low|info
    cvss           REAL,
    cve            TEXT,
    affected_asset TEXT,
    category       TEXT,
    evidence       TEXT,
    scanner        TEXT,
    controls       TEXT,      -- JSON []ControlMapping
    remediation    TEXT,
    status         TEXT,      -- open|remediated|accepted|false_positive
    discovered_at  DATETIME
);
```

## Extension points

### Adding a scanner

1. Create `internal/scan/myscanner.go` implementing `Scanner`
2. Add `NewMyScanner(mapper)` constructor
3. Wire into `buildScanners()` in `cmd/tpt/commands/scan.go` with appropriate scope condition
4. Add `--my-scanner-flag` flags to `NewScanCmd()`

### Adding an audit provider

1. Create `internal/audit/<category>/myprovider.go` implementing `Auditor`
2. Add `NewMyProviderAuditor(...)` constructor
3. Add a `case "myprovider":` in `buildAuditor()` in `cmd/tpt/commands/audit.go`
4. Add provider flags to `NewAuditCmd()` and `auditConfig`

### Adding a compliance framework

1. Create `mappings/myframework.yaml` with category+severity rules
2. No code changes needed — the mapper loads all `*.yaml` files at startup
3. Use with `--framework myframework`

### Adding a static remediation rule

Add a `keywordRule` to `internal/remediation/templates.go` or a new entry in `categoryDefaults`.
