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

// DalfoxScanner runs Dalfox for active XSS and open redirect detection.
type DalfoxScanner struct {
	mapper *mapping.Mapper
}

func NewDalfoxScanner(mapper *mapping.Mapper) *DalfoxScanner {
	return &DalfoxScanner{mapper: mapper}
}

func (d *DalfoxScanner) Name() string { return "dalfox" }

func (d *DalfoxScanner) IsAvailable(_ context.Context) bool {
	_, err := exec.LookPath("dalfox")
	return err == nil
}

type dalfoxResult struct {
	Type     string `json:"type"`
	InjectURL string `json:"inject_url"`
	Payload  string `json:"payload"`
	Evidence string `json:"evidence"`
	Severity string `json:"severity"`
	Line     string `json:"line"`
}

func (d *DalfoxScanner) Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error) {
	targetURL := buildURL(target)

	cmd := exec.CommandContext(ctx, "dalfox", "url", targetURL,
		"--format", "json",
		"--silence",
		"--no-color",
	)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	_ = cmd.Run() // non-zero when findings exist

	var findings []db.Finding
	scanner := bufio.NewScanner(&stdout)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] != '{' {
			continue
		}
		var r dalfoxResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			continue
		}

		sev := dalfoxSeverity(r.Severity, r.Type)
		controls := d.mapper.Map(db.CategoryWeb, sev, opts.Frameworks)
		controlsJSON, _ := json.Marshal(controls)

		title := dalfoxTitle(r.Type)
		evidence := fmt.Sprintf("Inject URL: %s\nPayload: %s", r.InjectURL, r.Payload)
		if r.Evidence != "" {
			evidence += "\nEvidence: " + r.Evidence
		}

		findings = append(findings, db.Finding{
			ID:            fmt.Sprintf("dalfox-%s-%d", r.Type, time.Now().UnixNano()),
			Title:         title,
			Severity:      sev,
			CVSS:          cvssFromSeverity(sev),
			AffectedAsset: r.InjectURL,
			Category:      db.CategoryWeb,
			Evidence:      evidence,
			Remediation:   dalfoxRemediation(r.Type),
			Scanner:       "dalfox",
			Controls:      string(controlsJSON),
			Status:        db.StatusOpen,
			DiscoveredAt:  time.Now(),
		})
	}

	return findings, nil
}

func dalfoxSeverity(sev, vulnType string) db.Severity {
	switch strings.ToLower(sev) {
	case "critical":
		return db.SeverityCritical
	case "high":
		return db.SeverityHigh
	case "medium":
		return db.SeverityMedium
	case "low":
		return db.SeverityLow
	}
	// Default by type
	if strings.Contains(vulnType, "redirect") {
		return db.SeverityMedium
	}
	return db.SeverityHigh
}

func dalfoxTitle(vulnType string) string {
	switch strings.ToLower(vulnType) {
	case "reflected":
		return "Cross-Site Scripting (Reflected)"
	case "stored":
		return "Cross-Site Scripting (Stored)"
	case "dom":
		return "Cross-Site Scripting (DOM-Based)"
	case "open_redirect", "openredirect":
		return "Open Redirect"
	case "bav":
		return "Blind XSS (BAV)"
	}
	return fmt.Sprintf("XSS / Injection (%s)", vulnType)
}

func dalfoxRemediation(vulnType string) string {
	if strings.Contains(strings.ToLower(vulnType), "redirect") {
		return "Validate and whitelist redirect URLs on the server side. Never redirect to user-supplied URLs without validation."
	}
	return "Encode all user-supplied output using context-appropriate escaping (HTML entity, JavaScript, URL). Implement a Content Security Policy (CSP) header."
}
