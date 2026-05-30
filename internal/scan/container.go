package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"time"

	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// ContainerScanner runs Trivy against a container image, filesystem, or IaC directory.
// trivy must be installed: https://github.com/aquasecurity/trivy
type ContainerScanner struct {
	mapper *mapping.Mapper
}

func NewContainerScanner(mapper *mapping.Mapper) *ContainerScanner {
	return &ContainerScanner{mapper: mapper}
}

func (c *ContainerScanner) Name() string { return "trivy" }

func (c *ContainerScanner) IsAvailable(ctx context.Context) bool {
	return exec.CommandContext(ctx, "trivy", "--version").Run() == nil
}

// trivyReport is the top-level JSON output from trivy.
type trivyReport struct {
	Results []trivyResult `json:"Results"`
}

type trivyResult struct {
	Target          string         `json:"Target"`
	Type            string         `json:"Type"`
	Vulnerabilities []trivyVuln    `json:"Vulnerabilities"`
	Misconfigs      []trivyMisconf `json:"Misconfigurations"`
}

type trivyVuln struct {
	VulnerabilityID  string   `json:"VulnerabilityID"`
	PkgName          string   `json:"PkgName"`
	InstalledVersion string   `json:"InstalledVersion"`
	FixedVersion     string   `json:"FixedVersion"`
	Severity         string   `json:"Severity"` // CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN
	Title            string   `json:"Title"`
	Description      string   `json:"Description"`
	References       []string `json:"References"`
}

type trivyMisconf struct {
	ID          string `json:"ID"`
	Title       string `json:"Title"`
	Description string `json:"Description"`
	Message     string `json:"Message"`
	Severity    string `json:"Severity"`
	Resolution  string `json:"Resolution"`
}

func (c *ContainerScanner) Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error) {
	// target.Host is treated as an image name, directory, or IaC path.
	subject := target.Host
	if subject == "" {
		subject = "."
	}

	args := []string{
		"--quiet",
		"fs",
		"--format", "json",
		"--scanners", "vuln,misconfig,secret",
		subject,
	}

	out, err := exec.CommandContext(ctx, "trivy", args...).Output()
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("trivy: %w", err)
	}

	var report trivyReport
	if err := json.Unmarshal(out, &report); err != nil {
		return nil, fmt.Errorf("trivy parse: %w", err)
	}

	var findings []db.Finding
	for _, result := range report.Results {
		for i := range result.Vulnerabilities {
			f := c.vulnToFinding(&result.Vulnerabilities[i], result.Target, opts.Frameworks)
			findings = append(findings, f)
		}
		for i := range result.Misconfigs {
			f := c.misconfigToFinding(&result.Misconfigs[i], result.Target, opts.Frameworks)
			findings = append(findings, f)
		}
	}
	return findings, nil
}

func (c *ContainerScanner) vulnToFinding(v *trivyVuln, target string, frameworks []string) db.Finding {
	severity := mapTrivySeverity(v.Severity)
	category := db.CategoryDependency
	controls := c.mapper.Map(category, severity, frameworks)
	controlsJSON, _ := json.Marshal(controls)

	evidence := fmt.Sprintf("Package: %s\nInstalled: %s\nFixed in: %s\nCVE: %s\n\n%s",
		v.PkgName, v.InstalledVersion, v.FixedVersion, v.VulnerabilityID, v.Description)
	if len(v.References) > 0 {
		evidence += "\n\nReferences:\n" + v.References[0]
	}

	title := v.Title
	if title == "" {
		title = fmt.Sprintf("%s in %s %s", v.VulnerabilityID, v.PkgName, v.InstalledVersion)
	}

	return db.Finding{
		ID:            fmt.Sprintf("trivy-vuln-%s-%s-%d", v.VulnerabilityID, v.PkgName, time.Now().UnixNano()),
		Title:         title,
		Severity:      severity,
		CVSS:          cvssFromSeverity(severity),
		CVE:           v.VulnerabilityID,
		AffectedAsset: fmt.Sprintf("%s (%s)", target, v.PkgName),
		Category:      category,
		Evidence:      evidence,
		Scanner:       "trivy",
		Controls:      string(controlsJSON),
		Status:        db.StatusOpen,
		DiscoveredAt:  time.Now(),
	}
}

func (c *ContainerScanner) misconfigToFinding(m *trivyMisconf, target string, frameworks []string) db.Finding {
	severity := mapTrivySeverity(m.Severity)
	category := db.CategoryConfig
	controls := c.mapper.Map(category, severity, frameworks)
	controlsJSON, _ := json.Marshal(controls)

	evidence := fmt.Sprintf("Rule: %s\nMessage: %s\n\n%s", m.ID, m.Message, m.Description)
	if m.Resolution != "" {
		evidence += fmt.Sprintf("\n\nResolution: %s", m.Resolution)
	}

	return db.Finding{
		ID:            fmt.Sprintf("trivy-misconfig-%s-%d", m.ID, time.Now().UnixNano()),
		Title:         fmt.Sprintf("[%s] %s", m.ID, m.Title),
		Severity:      severity,
		CVSS:          cvssFromSeverity(severity),
		AffectedAsset: target,
		Category:      category,
		Evidence:      evidence,
		Scanner:       "trivy",
		Controls:      string(controlsJSON),
		Status:        db.StatusOpen,
		DiscoveredAt:  time.Now(),
	}
}

func mapTrivySeverity(s string) db.Severity {
	switch s {
	case "CRITICAL":
		return db.SeverityCritical
	case "HIGH":
		return db.SeverityHigh
	case "MEDIUM":
		return db.SeverityMedium
	case "LOW":
		return db.SeverityLow
	default:
		return db.SeverityInfo
	}
}
