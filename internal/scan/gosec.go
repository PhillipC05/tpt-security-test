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

// GosecScanner runs gosec against a Go source directory to detect insecure code patterns.
// gosec must be installed: go install github.com/securego/gosec/v2/cmd/gosec@latest
type GosecScanner struct {
	mapper *mapping.Mapper
}

func NewGosecScanner(mapper *mapping.Mapper) *GosecScanner {
	return &GosecScanner{mapper: mapper}
}

func (g *GosecScanner) Name() string { return "gosec" }

func (g *GosecScanner) IsAvailable(ctx context.Context) bool {
	return exec.CommandContext(ctx, "gosec", "--version").Run() == nil
}

// gosecOutput is the top-level JSON output from gosec -fmt json
type gosecOutput struct {
	Issues []gosecIssue `json:"Issues"`
}

type gosecIssue struct {
	Severity   string `json:"severity"`   // HIGH / MEDIUM / LOW
	Confidence string `json:"confidence"` // HIGH / MEDIUM / LOW
	RuleID     string `json:"rule_id"`
	Details    string `json:"details"`
	File       string `json:"file"`
	Line       string `json:"line"`
	Code       string `json:"code"`
	CWE        struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	} `json:"cwe"`
}

func (g *GosecScanner) Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error) {
	// target.Host is treated as the source directory path for SAST scans.
	dir := target.Host
	if dir == "" {
		dir = "./..."
	}

	out, err := exec.CommandContext(ctx, "gosec", "-fmt", "json", "-quiet", dir).Output()
	// gosec exits non-zero when it finds issues — that is expected, not fatal.
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("gosec: %w", err)
	}

	var result gosecOutput
	if err := json.Unmarshal(out, &result); err != nil {
		return nil, fmt.Errorf("gosec parse: %w", err)
	}

	var findings []db.Finding
	for i := range result.Issues {
		f := g.issueToFinding(&result.Issues[i], opts.Frameworks)
		findings = append(findings, f)
	}
	return findings, nil
}

func (g *GosecScanner) issueToFinding(issue *gosecIssue, frameworks []string) db.Finding {
	severity := mapGosecSeverity(issue.Severity)
	category := db.CategoryConfig // SAST findings are code-level configuration issues
	controls := g.mapper.Map(category, severity, frameworks)
	controlsJSON, _ := json.Marshal(controls)

	evidence := fmt.Sprintf("File: %s (line %s)\nRule: %s\nCWE: %s\n\nCode:\n%s",
		issue.File, issue.Line, issue.RuleID, issue.CWE.ID, issue.Code)

	title := issue.Details
	if issue.RuleID != "" {
		title = fmt.Sprintf("[%s] %s", issue.RuleID, issue.Details)
	}

	return db.Finding{
		ID:            fmt.Sprintf("gosec-%s-%s-%d", issue.RuleID, issue.Line, time.Now().UnixNano()),
		Title:         title,
		Severity:      severity,
		CVSS:          cvssFromSeverity(severity),
		AffectedAsset: fmt.Sprintf("%s:%s", issue.File, issue.Line),
		Category:      category,
		Evidence:      evidence,
		Scanner:       "gosec",
		Controls:      string(controlsJSON),
		Status:        db.StatusOpen,
		DiscoveredAt:  time.Now(),
	}
}

func mapGosecSeverity(s string) db.Severity {
	switch s {
	case "HIGH":
		return db.SeverityHigh
	case "MEDIUM":
		return db.SeverityMedium
	default:
		return db.SeverityLow
	}
}
