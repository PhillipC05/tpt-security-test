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

// SecretsScanner runs Gitleaks to detect hardcoded secrets, API keys and credentials
// in the directory specified by ScanTarget.Host (treated as a filesystem path).
type SecretsScanner struct {
	mapper *mapping.Mapper
}

func NewSecretsScanner(mapper *mapping.Mapper) *SecretsScanner {
	return &SecretsScanner{mapper: mapper}
}

func (s *SecretsScanner) Name() string { return "secrets" }

func (s *SecretsScanner) IsAvailable(_ context.Context) bool {
	_, err := exec.LookPath("gitleaks")
	return err == nil
}

type gitleaksResult struct {
	Description string `json:"Description"`
	StartLine   int    `json:"StartLine"`
	File        string `json:"File"`
	Commit      string `json:"Commit"`
	Secret      string `json:"Secret"`
	Match       string `json:"Match"`
	RuleID      string `json:"RuleID"`
}

func (s *SecretsScanner) Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error) {
	dir := target.Host // treat Host as path for secrets scanning

	cmd := exec.CommandContext(ctx, "gitleaks", "detect",
		"--source", dir,
		"--report-format", "json",
		"--report-path", "/dev/stdout",
		"--no-git",
		"--exit-code", "0",
	)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil && stdout.Len() == 0 {
		return nil, fmt.Errorf("gitleaks: %w — stderr: %s", err, stderr.String())
	}

	var results []gitleaksResult
	scanner := bufio.NewScanner(&stdout)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)

	// Gitleaks may output one JSON array or newline-delimited objects.
	allBytes := stdout.Bytes()
	if err := json.Unmarshal(allBytes, &results); err != nil {
		// Try JSONL
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var r gitleaksResult
			if json.Unmarshal([]byte(line), &r) == nil {
				results = append(results, r)
			}
		}
	}

	var findings []db.Finding
	for i, r := range results {
		sev := db.SeverityHigh
		controls := s.mapper.Map(db.CategorySecrets, sev, opts.Frameworks)
		controlsJSON, _ := json.Marshal(controls)

		evidence := fmt.Sprintf("File: %s (line %d)\nRule: %s\nMatch: %s",
			r.File, r.StartLine, r.RuleID, redactSecret(r.Match))

		findings = append(findings, db.Finding{
			ID:            fmt.Sprintf("secrets-%s-%d-%d", r.RuleID, time.Now().UnixNano(), i),
			Title:         fmt.Sprintf("Hardcoded Secret: %s", r.Description),
			Severity:      sev,
			CVSS:          cvssFromSeverity(sev),
			AffectedAsset: r.File,
			Category:      db.CategorySecrets,
			Evidence:      evidence,
			Remediation:   "Remove the secret from source code. Rotate the credential immediately. Use environment variables or a secrets manager (e.g. HashiCorp Vault, AWS Secrets Manager).",
			Scanner:       "gitleaks",
			Controls:      string(controlsJSON),
			Status:        db.StatusOpen,
			DiscoveredAt:  time.Now(),
		})
	}
	return findings, nil
}

// redactSecret keeps the first and last 3 chars, masking the middle.
func redactSecret(s string) string {
	if len(s) <= 8 {
		return "***"
	}
	return s[:3] + strings.Repeat("*", len(s)-6) + s[len(s)-3:]
}
