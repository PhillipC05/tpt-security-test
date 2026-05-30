// Package ai provides an AI governance auditor that checks a local project path
// for evidence of controls required by NIST AI RMF and emerging ISO 42001 assessments.
package ai

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/tpt-security/tpt/internal/audit"
	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// AIGovernanceAuditor scans a local project path for AI governance evidence.
// It does not call any external API — all checks are file-system based.
type AIGovernanceAuditor struct {
	path   string
	mapper *mapping.Mapper
}

func NewAIGovernanceAuditor(path string, mapper *mapping.Mapper) *AIGovernanceAuditor {
	return &AIGovernanceAuditor{path: path, mapper: mapper}
}

func (a *AIGovernanceAuditor) Provider() string { return "ai-governance" }

func (a *AIGovernanceAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck

	for _, fn := range []func(audit.AuditOptions) audit.AuditCheck{
		a.checkKeyHardcoding,
		a.checkKeyIsolation,
		a.checkActionLogging,
		a.checkPolicyDocument,
		a.checkDataBoundary,
	} {
		checks = append(checks, fn(opts))
	}
	return checks, nil
}

// --- Hardcoded AI API keys ---

var aiKeyPatterns = []*regexp.Regexp{
	regexp.MustCompile(`sk-ant-[A-Za-z0-9\-_]{20,}`),          // Anthropic
	regexp.MustCompile(`sk-[A-Za-z0-9]{32,}`),                  // OpenAI
	regexp.MustCompile(`AIzaSy[A-Za-z0-9\-_]{33}`),             // Google AI
	regexp.MustCompile(`xai-[A-Za-z0-9]{32,}`),                 // Grok / xAI
	regexp.MustCompile(`or-v1-[A-Za-z0-9]{32,}`),               // OpenRouter
	regexp.MustCompile(`Bearer\s+ey[A-Za-z0-9\-_]{40,}`),       // generic JWT in source
}

// skip binary and large files
var skipExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".pdf": true, ".zip": true, ".gz": true, ".tar": true,
	".exe": true, ".bin": true, ".so": true, ".a": true,
	".woff": true, ".woff2": true, ".ttf": true, ".eot": true,
}

func (a *AIGovernanceAuditor) checkKeyHardcoding(opts audit.AuditOptions) audit.AuditCheck {
	controls := a.mapper.Map(db.CategoryAIGovernance, db.SeverityHigh, opts.Frameworks)

	var hits []string
	_ = filepath.WalkDir(a.path, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if d != nil && d.IsDir() && (d.Name() == ".git" || d.Name() == "vendor" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if skipExts[strings.ToLower(filepath.Ext(path))] {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer f.Close()
		scanner := bufio.NewScanner(f)
		lineNum := 0
		for scanner.Scan() {
			lineNum++
			line := scanner.Text()
			for _, re := range aiKeyPatterns {
				if re.MatchString(line) {
					rel, _ := filepath.Rel(a.path, path)
					hits = append(hits, fmt.Sprintf("%s:%d", rel, lineNum))
					break
				}
			}
			if len(hits) >= 10 {
				return filepath.SkipAll
			}
		}
		return nil
	})

	passed := len(hits) == 0
	evidence := "No hardcoded AI API keys found in source files."
	if !passed {
		evidence = fmt.Sprintf("Hardcoded AI API key patterns found in %d location(s):\n%s",
			len(hits), strings.Join(hits, "\n"))
	}

	return audit.AuditCheck{
		ID:          "ai-gov-key-hardcoding",
		Title:       "No hardcoded AI API keys in source",
		Description: "AI API keys must not appear in source files — use environment variables or a secrets manager",
		Passed:      passed,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryAIGovernance,
		Evidence:    evidence,
		Controls:    controls,
	}
}

// --- API key isolation (separate keys per role) ---

var aiKeyEnvPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(ANTHROPIC|OPENAI|GROK|XAI|OPENROUTER|GOOGLE_AI|GEMINI|COHERE|REPLICATE)_[A-Z_]*(?:KEY|TOKEN|SECRET)\s*[=:]`),
}

func (a *AIGovernanceAuditor) checkKeyIsolation(opts audit.AuditOptions) audit.AuditCheck {
	controls := a.mapper.Map(db.CategoryAIGovernance, db.SeverityMedium, opts.Frameworks)

	keyNames := map[string]struct{}{}
	envFiles := []string{".env.example", ".env.sample", "docker-compose.yml", "docker-compose.yaml", ".env.template"}
	for _, name := range envFiles {
		path := filepath.Join(a.path, name)
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			for _, re := range aiKeyEnvPatterns {
				m := re.FindString(scanner.Text())
				if m != "" {
					keyNames[strings.ToUpper(strings.TrimRight(m, " =:"))] = struct{}{}
				}
			}
		}
		f.Close()
	}

	passed := len(keyNames) >= 2
	var names []string
	for k := range keyNames {
		names = append(names, k)
	}

	evidence := fmt.Sprintf("Found %d distinct AI API key variable(s) in env/compose files: %v.", len(keyNames), names)
	if len(keyNames) == 0 {
		evidence = "No AI API key environment variable declarations found in .env.example / docker-compose files."
		passed = false
	} else if len(keyNames) == 1 {
		evidence += " Only one key found — consider separate credentials per agent role."
	}

	return audit.AuditCheck{
		ID:          "ai-gov-key-isolation",
		Title:       "Separate API keys declared per agent role",
		Description: "Each agent role should use its own AI API credential, not a single shared key",
		Passed:      passed,
		Severity:    db.SeverityMedium,
		Category:    db.CategoryAIGovernance,
		Evidence:    evidence,
		Controls:    controls,
	}
}

// --- Agent action logging ---

var loggingImports = []string{
	"go.uber.org/zap",
	"github.com/rs/zerolog",
	"github.com/sirupsen/logrus",
	"log/slog",
	`"log"`,
}

var loggingFileIndicators = []string{
	"agent_actions.log", "agent.log", "ai_actions.log",
	"audit.log", "actions.jsonl",
}

func (a *AIGovernanceAuditor) checkActionLogging(opts audit.AuditOptions) audit.AuditCheck {
	controls := a.mapper.Map(db.CategoryAIGovernance, db.SeverityHigh, opts.Frameworks)

	found := false
	evidence := ""

	// Check for log files in common locations
	for _, name := range loggingFileIndicators {
		candidates := []string{
			filepath.Join(a.path, name),
			filepath.Join(a.path, "logs", name),
			filepath.Join(a.path, "data", name),
		}
		for _, p := range candidates {
			if _, err := os.Stat(p); err == nil {
				rel, _ := filepath.Rel(a.path, p)
				evidence = fmt.Sprintf("Agent action log file found: %s", rel)
				found = true
				break
			}
		}
		if found {
			break
		}
	}

	// Check for structured logging library imports in Go source
	if !found {
		_ = filepath.WalkDir(a.path, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				if d != nil && d.IsDir() && (d.Name() == ".git" || d.Name() == "vendor") {
					return filepath.SkipDir
				}
				return nil
			}
			if filepath.Ext(path) != ".go" {
				return nil
			}
			content, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			src := string(content)
			for _, lib := range loggingImports {
				if strings.Contains(src, lib) {
					rel, _ := filepath.Rel(a.path, path)
					evidence = fmt.Sprintf("Structured logging library (%s) imported in %s.", lib, rel)
					found = true
					return filepath.SkipAll
				}
			}
			return nil
		})
	}

	if !found {
		evidence = "No evidence of structured agent action logging found. Add a logging library (slog, zap, zerolog) and log agent actions with structured fields."
	}

	return audit.AuditCheck{
		ID:          "ai-gov-action-log",
		Title:       "Agent actions are logged with structured output",
		Description: "All AI agent actions should be logged with timestamp, agent ID, action type, and resource",
		Passed:      found,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryAIGovernance,
		Evidence:    evidence,
		Controls:    controls,
	}
}

// --- AI usage policy document ---

var policyFileCandidates = []string{
	"AI_POLICY.md", "ai-policy.md", "AI-POLICY.md",
	"docs/ai-governance.md", "docs/AI_GOVERNANCE.md",
	"docs/ai-policy.md",
}

func (a *AIGovernanceAuditor) checkPolicyDocument(opts audit.AuditOptions) audit.AuditCheck {
	controls := a.mapper.Map(db.CategoryAIGovernance, db.SeverityMedium, opts.Frameworks)

	for _, name := range policyFileCandidates {
		path := filepath.Join(a.path, name)
		if _, err := os.Stat(path); err == nil {
			return audit.AuditCheck{
				ID:          "ai-gov-policy-doc",
				Title:       "AI usage policy document present",
				Description: "An AI governance policy document should describe agent access, data handling, and review procedures",
				Passed:      true,
				Severity:    db.SeverityMedium,
				Category:    db.CategoryAIGovernance,
				Evidence:    fmt.Sprintf("AI governance policy document found: %s", name),
				Controls:    controls,
			}
		}
	}

	// Also accept SECURITY.md that mentions AI
	secPath := filepath.Join(a.path, "SECURITY.md")
	if content, err := os.ReadFile(secPath); err == nil {
		lower := strings.ToLower(string(content))
		if strings.Contains(lower, "ai agent") || strings.Contains(lower, "artificial intelligence") || strings.Contains(lower, "llm") {
			return audit.AuditCheck{
				ID:          "ai-gov-policy-doc",
				Title:       "AI usage policy document present",
				Description: "An AI governance policy document should describe agent access, data handling, and review procedures",
				Passed:      true,
				Severity:    db.SeverityMedium,
				Category:    db.CategoryAIGovernance,
				Evidence:    "SECURITY.md contains AI governance content.",
				Controls:    controls,
			}
		}
	}

	return audit.AuditCheck{
		ID:          "ai-gov-policy-doc",
		Title:       "AI usage policy document present",
		Description: "An AI governance policy document should describe agent access, data handling, and review procedures",
		Passed:      false,
		Severity:    db.SeverityMedium,
		Category:    db.CategoryAIGovernance,
		Evidence:    "No AI governance policy document found. Create AI_POLICY.md or docs/ai-governance.md describing what agents can access, what data is sent to AI APIs, and how actions are reviewed.",
		Controls:    controls,
	}
}

// --- Data boundary documentation ---

var dataBoundaryTerms = []string{
	"redact", "pii", "personal data", "customer data",
	"data boundary", "sanitize", "scrub", "anonymize", "anonymise",
}

func (a *AIGovernanceAuditor) checkDataBoundary(opts audit.AuditOptions) audit.AuditCheck {
	controls := a.mapper.Map(db.CategoryAIGovernance, db.SeverityHigh, opts.Frameworks)

	found := false
	evidence := ""

	_ = filepath.WalkDir(a.path, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if d != nil && d.IsDir() && (d.Name() == ".git" || d.Name() == "vendor" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".go" && ext != ".md" && ext != ".ts" && ext != ".js" && ext != ".py" && ext != ".txt" {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		lower := strings.ToLower(string(content))
		for _, term := range dataBoundaryTerms {
			if strings.Contains(lower, term) {
				rel, _ := filepath.Rel(a.path, path)
				evidence = fmt.Sprintf("Data boundary term %q found in %s — evidence of data handling awareness.", term, rel)
				found = true
				return filepath.SkipAll
			}
		}
		return nil
	})

	if !found {
		evidence = "No evidence of data boundary controls found (no references to PII handling, redaction, or customer data sanitization near AI API calls). Document what data is and isn't sent to AI providers."
	}

	return audit.AuditCheck{
		ID:          "ai-gov-data-boundary",
		Title:       "AI data boundary documented or enforced in code",
		Description: "Code or documentation should identify what data is sent to AI APIs and what must be redacted",
		Passed:      found,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryAIGovernance,
		Evidence:    evidence,
		Controls:    controls,
	}
}
