# Deployment Guide

## What you're deploying

`tpt serve` starts a single process that serves both the **web UI** (HTMX + Tailwind + DaisyUI) and the **REST API** on the same port. There is no separate frontend build step — templates are embedded in the binary.

```
┌───────────────────────────────┐
│  Security engineer / CI job   │  runs: tpt scan, tpt audit, tpt import
└──────────────┬────────────────┘
               │ writes to
               ▼
┌───────────────────────────────┐
│   tpt.db (SQLite)             │  all jobs + findings
└──────────────┬────────────────┘
               │ served by
               ▼
┌───────────────────────────────┐
│   tpt serve (:4242)           │
│   ├── /          web UI       │  team browses at https://security.yourco.com/
│   ├── /api/      REST API     │  CI/CD, GRC integrations
│   └── /health    liveness     │
└───────────────────────────────┘
```

### Web UI features

| Page | What it shows |
|------|---------------|
| Dashboard (`/`) | All scan and audit jobs — stats bar (total scans, open findings, frameworks), job cards with severity counts and status |
| Job detail (`/jobs/{id}`) | Severity breakdown progress bars, filter tabs (All / Open / Remediated / Accepted / False Positive), findings table |
| Finding detail (inline) | Click any finding row to expand — evidence, remediation advice, control mappings, inline status dropdown (updates saved immediately via HTMX) |

Reports (HTML/PDF/JSON files) are still generated separately via `tpt report` for sharing with auditors. The web UI is for the security team's day-to-day workflow; reports are the deliverable.

---

## Things to be aware of before deploying

- **No built-in authentication** — the web UI and API have no login screen. Put `tpt serve` behind a VPN, IP allowlist, or an authenticating reverse proxy (see nginx config below) before exposing it to a network.
- **Single-file SQLite** — suitable for one team or one project. Not designed for high write concurrency from many simultaneous parallel scans.
- **Scans are CLI-initiated** — the web UI is a read/update interface. Scans and audits are still started from the CLI or CI/CD, not from the browser (a "trigger scan" button is a planned addition).

---

## Recommended business deployment (team of 2–20)

### What you need

- A small VPS or internal server (1 vCPU, 1 GB RAM is sufficient)
- Docker and Docker Compose installed
- A domain or internal DNS entry
- (Optional) An Anthropic or OpenAI API key for AI-enhanced reports

### Step 1 — Clone and configure

```bash
git clone https://github.com/tpt-security/tpt.git
cd tpt
cp .env.example .env   # if provided, or create manually
```

Edit `.env`:
```bash
ANTHROPIC_API_KEY=sk-ant-...   # optional but recommended
```

### Step 2 — Start the stack

```bash
docker compose up -d
```

This starts `tpt serve` on port 4242 with a persistent SQLite volume.

### Step 3 — Add nginx to serve reports

Create `/etc/nginx/sites-available/tpt`:

```nginx
server {
    listen 443 ssl http2;
    server_name security.yourcompany.com;

    ssl_certificate     /etc/letsencrypt/live/security.yourcompany.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/security.yourcompany.com/privkey.pem;

    # Restrict access — replace with your office IP range or use a VPN
    allow 203.0.113.0/24;
    deny all;

    # Serve generated HTML/PDF reports
    location /reports/ {
        alias /opt/tpt/reports/;
        autoindex on;
        autoindex_format html;
    }

    # Proxy the REST API
    location /api/ {
        proxy_pass http://127.0.0.1:4242;
    }

    location /health {
        proxy_pass http://127.0.0.1:4242;
    }
}
```

```bash
sudo ln -s /etc/nginx/sites-available/tpt /etc/nginx/sites-enabled/
sudo certbot --nginx -d security.yourcompany.com
sudo nginx -s reload
```

### Step 4 — Run your first scan

```bash
# SSH into the server (or use the docker exec approach below)
docker compose exec tpt-api tpt scan yourcompany.com \
  --db /data/tpt.db \
  --framework soc2,iso27001 \
  --scope web,network,tls,email

# Generate a report
docker compose exec tpt-api tpt report <job-id> \
  --db /data/tpt.db \
  --output /reports \
  --format html,pdf
```

The report is now at `https://security.yourcompany.com/reports/report-<job-id>.html`.

Share that link with your auditor or compliance team.

### Step 5 — Audit your infrastructure

```bash
# Audit your AWS account
docker compose exec tpt-api tpt audit \
  --provider aws \
  --aws-profile prod \
  --framework soc2,hipaa \
  --db /data/tpt.db

# Generate the audit report
docker compose exec tpt-api tpt report <job-id> \
  --db /data/tpt.db \
  --output /reports \
  --format html,pdf
```

---

## Automating scans (scheduled / CI)

### Weekly automated scan via cron

On the server, create `/opt/tpt/scan-weekly.sh`:

```bash
#!/bin/bash
set -e
DB=/data/tpt.db
REPORTS=/opt/tpt/reports
TARGET=yourcompany.com

docker compose -f /opt/tpt/docker-compose.yml exec -T tpt-api \
  tpt scan "$TARGET" --db "$DB" --framework soc2,iso27001 --scope web,network,tls,email

JOB_ID=$(docker compose -f /opt/tpt/docker-compose.yml exec -T tpt-api \
  tpt list --db "$DB" --json 2>/dev/null | python3 -c "import sys,json; print(json.load(sys.stdin)[0]['id'])")

docker compose -f /opt/tpt/docker-compose.yml exec -T tpt-api \
  tpt report "$JOB_ID" --db "$DB" --output "$REPORTS" --format html,pdf

echo "Report ready: https://security.yourcompany.com/reports/report-${JOB_ID}.html"
```

```bash
chmod +x /opt/tpt/scan-weekly.sh
# Run every Monday at 02:00
echo "0 2 * * 1 /opt/tpt/scan-weekly.sh >> /var/log/tpt-scan.log 2>&1" | crontab -
```

### GitHub Actions (scan on every release)

```yaml
name: Security Scan
on:
  release:
    types: [published]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod

      - run: CGO_ENABLED=0 go build -o tpt ./cmd/tpt

      - name: Scan
        run: |
          ./tpt scan ${{ vars.SCAN_TARGET }} \
            --framework soc2,iso27001 \
            --scope web,network,tls \
            --db scan.db

      - name: Report
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        run: |
          JOB=$(./tpt list --db scan.db --json | jq -r '.[0].id')
          ./tpt report "$JOB" --db scan.db --format html,pdf --output reports/

      - uses: actions/upload-artifact@v4
        with:
          name: security-report-${{ github.ref_name }}
          path: reports/
          retention-days: 90
```

---

## Sharing reports with auditors

Reports are self-contained files — no server or JavaScript dependencies required.

| Format | Best for |
|--------|---------|
| HTML | Sharing a link; browsers render it fully offline |
| PDF | Email attachments; formal documentation packages |
| JSON | Feeding into your GRC platform (Drata, Vanta, Secureframe, etc.) |

To email a report:
```bash
tpt report <job-id> --format pdf --output /tmp/
# Attach /tmp/report-<job-id>.pdf to your email
```

To upload to an S3 bucket for auditor access:
```bash
tpt report <job-id> --format html,pdf --output /tmp/reports/
aws s3 cp /tmp/reports/ s3://your-audit-bucket/$(date +%Y-%m)/ --recursive
```

---

## Storing audit evidence for SOC 2 / ISO 27001

For formal audits, you need evidence that controls were tested. The recommended approach:

1. Run `tpt scan` and `tpt audit` against each relevant system
2. Generate HTML + PDF + JSON reports with `tpt report`
3. Store reports in a versioned location (S3, SharePoint, Google Drive) organised by audit period
4. The JSON report includes full control mapping data that can be imported into GRC tools

Example folder structure:
```
audit-evidence/
  2026-Q1/
    network-scan-report-<id>.pdf
    aws-audit-report-<id>.pdf
    github-audit-report-<id>.pdf
  2026-Q2/
    ...
```

---

## Docker Compose reference

```yaml
version: "3.9"

services:
  tpt-api:
    build: .
    image: tpt-security/tpt:latest
    ports:
      - "127.0.0.1:4242:4242"   # bind to localhost only — nginx proxies externally
    volumes:
      - tpt-data:/data           # SQLite database
      - ./reports:/reports       # generated report files
      - ./mappings:/app/mappings:ro
      - ./templates:/app/templates:ro
    environment:
      - ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:-}
      - OPENAI_API_KEY=${OPENAI_API_KEY:-}
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://localhost:4242/health"]
      interval: 30s
      timeout: 5s
      retries: 3

volumes:
  tpt-data:
```

---

## Sizing guide

| Team size | Scans per week | Recommended setup |
|-----------|---------------|-------------------|
| 1–5 | < 10 | Single VPS, 1 vCPU / 1 GB RAM, Docker Compose |
| 5–20 | 10–50 | Single VPS, 2 vCPU / 2 GB RAM, Docker Compose + nginx |
| 20+ | 50+ | Dedicated server, separate DB volume, consider PostgreSQL migration |

The SQLite database handles concurrent **reads** well (used by `tpt serve`). If you need to run many parallel scans simultaneously writing to the same database, use separate `--db` paths per scan job and merge results manually, or wait for the PostgreSQL backend (planned).

---

## Prerequisites for external tools

Some scanners require tools installed in the scan environment:

| Tool | Install | Used by |
|------|---------|---------|
| `naabu` | `go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest` | `--scope network` |
| `gitleaks` | [GitHub releases](https://github.com/gitleaks/gitleaks/releases) | `--secrets-dir` |
| `govulncheck` | `go install golang.org/x/vuln/cmd/govulncheck@latest` | `--deps-dir` |
| `osv-scanner` | [GitHub releases](https://github.com/google/osv-scanner/releases) | `--deps-dir` |
| `dalfox` | `go install github.com/hahwul/dalfox/v2@latest` | `--scope web` |
| `kubectl` | Bundled with most k8s distributions | `--provider kubernetes` |
| `aws` CLI v2 | [AWS docs](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) | `--provider aws` |

The Docker image includes the Go-based tools. Add the others to your Dockerfile or CI environment as needed.
