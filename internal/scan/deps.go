package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// DepsScanner checks a project directory for known CVEs in dependencies using
// govulncheck (Go) and osv-scanner (multi-language). ScanTarget.Host is the path.
type DepsScanner struct {
	mapper *mapping.Mapper
}

func NewDepsScanner(mapper *mapping.Mapper) *DepsScanner {
	return &DepsScanner{mapper: mapper}
}

func (d *DepsScanner) Name() string { return "deps" }

func (d *DepsScanner) IsAvailable(_ context.Context) bool {
	_, govuln := exec.LookPath("govulncheck")
	_, osv := exec.LookPath("osv-scanner")
	return govuln == nil || osv == nil
}

// govulncheck JSON output structures (subset)
type govulnOutput struct {
	Finding *govulnFinding `json:"finding,omitempty"`
}

type govulnFinding struct {
	OSV   string           `json:"osv"`
	Trace []govulnFrame    `json:"trace"`
}

type govulnFrame struct {
	Module  string `json:"module"`
	Version string `json:"version"`
}

// osv-scanner JSON output structures (subset)
type osvOutput struct {
	Results []osvResult `json:"results"`
}

type osvResult struct {
	Source  osvSource   `json:"source"`
	Vulns   []osvVuln   `json:"vulns"`
}

type osvSource struct {
	Path string `json:"path"`
}

type osvVuln struct {
	ID      string   `json:"id"`
	Aliases []string `json:"aliases"`
	Summary string   `json:"summary"`
	Severity []osvSeverity `json:"severity"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

func (d *DepsScanner) Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error) {
	dir := target.Host

	var findings []db.Finding

	if _, err := exec.LookPath("govulncheck"); err == nil {
		f, err := d.runGovulncheck(ctx, dir, opts)
		if err != nil {
			fmt.Printf("  [warn] govulncheck: %v\n", err)
		}
		findings = append(findings, f...)
	}

	if _, err := exec.LookPath("osv-scanner"); err == nil {
		f, err := d.runOSVScanner(ctx, dir, opts)
		if err != nil {
			fmt.Printf("  [warn] osv-scanner: %v\n", err)
		}
		findings = append(findings, f...)
	}

	return findings, nil
}

func (d *DepsScanner) runGovulncheck(ctx context.Context, dir string, opts ScanOptions) ([]db.Finding, error) {
	cmd := exec.CommandContext(ctx, "govulncheck", "-format", "json", "./...")
	cmd.Dir = dir

	var stdout bytes.Buffer
	cmd.Stdout = &stdout

	_ = cmd.Run() // non-zero exit when vulns found is expected

	var findings []db.Finding
	scanner := bufio.NewScanner(&stdout)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)

	seen := map[string]bool{}
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var out govulnOutput
		if err := json.Unmarshal([]byte(line), &out); err != nil || out.Finding == nil {
			continue
		}
		if seen[out.Finding.OSV] {
			continue
		}
		seen[out.Finding.OSV] = true

		module := ""
		version := ""
		if len(out.Finding.Trace) > 0 {
			module = out.Finding.Trace[0].Module
			version = out.Finding.Trace[0].Version
		}

		sev := db.SeverityHigh
		controls := d.mapper.Map(db.CategoryDependency, sev, opts.Frameworks)
		controlsJSON, _ := json.Marshal(controls)

		findings = append(findings, db.Finding{
			ID:            fmt.Sprintf("deps-govuln-%s-%d", out.Finding.OSV, time.Now().UnixNano()),
			Title:         fmt.Sprintf("Vulnerable Dependency: %s (%s)", module, out.Finding.OSV),
			Severity:      sev,
			CVSS:          cvssFromSeverity(sev),
			CVE:           out.Finding.OSV,
			AffectedAsset: fmt.Sprintf("%s@%s", module, version),
			Category:      db.CategoryDependency,
			Evidence:      fmt.Sprintf("Module: %s %s\nVulnerability: %s", module, version, out.Finding.OSV),
			Remediation:   "Update the affected dependency to a patched version. Check the OSV advisory for the minimum safe version.",
			Scanner:       "govulncheck",
			Controls:      string(controlsJSON),
			Status:        db.StatusOpen,
			DiscoveredAt:  time.Now(),
		})
	}
	return findings, nil
}

func (d *DepsScanner) runOSVScanner(ctx context.Context, dir string, opts ScanOptions) ([]db.Finding, error) {
	cmd := exec.CommandContext(ctx, "osv-scanner", "--format", "json", "--recursive", dir)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	_ = cmd.Run()

	var out osvOutput
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		return nil, fmt.Errorf("parse osv-scanner output: %w", err)
	}

	var findings []db.Finding
	for _, result := range out.Results {
		for i, vuln := range result.Vulns {
			sev := db.SeverityMedium
			cve := ""
			for _, alias := range vuln.Aliases {
				if strings.HasPrefix(alias, "CVE-") {
					cve = alias
					break
				}
			}

			controls := d.mapper.Map(db.CategoryDependency, sev, opts.Frameworks)
			controlsJSON, _ := json.Marshal(controls)

			findings = append(findings, db.Finding{
				ID:            fmt.Sprintf("deps-osv-%s-%d-%d", vuln.ID, time.Now().UnixNano(), i),
				Title:         fmt.Sprintf("Vulnerable Dependency: %s", vuln.ID),
				Severity:      sev,
				CVSS:          cvssFromSeverity(sev),
				CVE:           cve,
				AffectedAsset: result.Source.Path,
				Category:      db.CategoryDependency,
				Evidence:      fmt.Sprintf("Source: %s\nVulnerability: %s\nSummary: %s", result.Source.Path, vuln.ID, vuln.Summary),
				Remediation:   "Update the affected dependency to a patched version. Check the OSV advisory for the minimum safe version.",
				Scanner:       "osv-scanner",
				Controls:      string(controlsJSON),
				Status:        db.StatusOpen,
				DiscoveredAt:  time.Now(),
			})
		}
	}
	return findings, nil
}
