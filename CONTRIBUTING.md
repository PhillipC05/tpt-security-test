# Contributing to TPT Security Platform

Thank you for your interest in contributing. This project is MIT licensed and welcomes contributions of all kinds — new scanner adapters, audit providers, Nuclei templates, bug fixes, and documentation improvements.

## Getting started

```bash
git clone https://github.com/tpt-security/tpt.git
cd tpt
go build ./...
go test ./...
```

Requires Go 1.22+.

## Types of contributions

### New scanner adapter (`internal/scan/`)

Implement the `Scanner` interface in `internal/scan/scanner.go`:

```go
type Scanner interface {
    Name() string
    IsAvailable(ctx context.Context) bool
    Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error)
}
```

See `internal/scan/tls.go` (stdlib, no exec) or `internal/scan/dalfox.go` (exec pattern) as examples.

### New audit provider (`internal/audit/`)

Implement the `Auditor` interface in `internal/audit/auditor.go`:

```go
type Auditor interface {
    Provider() string
    Run(ctx context.Context, opts AuditOptions) ([]AuditCheck, error)
}
```

See `internal/audit/cloud/hetzner.go` (REST API pattern) or `internal/audit/infra/linux.go` (SSH pattern).

Then register it in `cmd/tpt/commands/audit.go` — add a `case "provider-name":` in `buildAuditor()` and flags in `NewAuditCmd()`.

### New Nuclei template (`templates/`)

Templates live under `templates/soc2/` or `templates/iso27001/`. Follow the existing naming convention:
- SOC 2: `cc<number>-<short-description>.yaml`
- ISO 27001: `a.<number>-<short-description>.yaml`

Each template should have `compliance:` metadata listing the relevant control ID.

### New control mapping category

1. Add a constant to `internal/db/models.go`
2. Add rules to `mappings/soc2.yaml` and `mappings/iso27001.yaml` (and `mappings/hipaa.yaml` if applicable)
3. Update `internal/remediation/templates.go` with static advice for the new category

### New compliance framework

Add a new file to `mappings/` — the filename (minus `.yaml`) becomes the `--framework` flag value. No code changes required; the mapper loads all YAML files at startup.

## Code style

- Run `go vet ./...` before submitting — the CI will reject vet failures
- Keep new dependencies minimal; prefer stdlib and packages already in `go.mod`
- No CGO — the project must build with `CGO_ENABLED=0`
- Tests for new auditors should be table-driven and not require live credentials (mock the HTTP client or CLI exec)

## Pull request process

1. Fork the repo and create a branch: `git checkout -b feat/my-provider`
2. Make your changes and ensure `go build ./...` and `go vet ./...` pass
3. Update `TODO.md` to mark the item complete (or add it if it wasn't listed)
4. Open a PR with a clear description of what the provider/scanner checks and which controls it covers

## Reporting security issues

Please do **not** open a public GitHub issue for security vulnerabilities in this project. Email the maintainers directly instead.
