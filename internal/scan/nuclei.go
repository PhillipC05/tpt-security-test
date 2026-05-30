package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	nucleiLib "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// NucleiScanner runs Nuclei templates against a target using the embedded Go library.
type NucleiScanner struct {
	mapper *mapping.Mapper
}

func NewNucleiScanner(mapper *mapping.Mapper) *NucleiScanner {
	return &NucleiScanner{mapper: mapper}
}

func (n *NucleiScanner) Name() string { return "nuclei" }

func (n *NucleiScanner) IsAvailable(_ context.Context) bool {
	// Nuclei is embedded — always available.
	return true
}

func (n *NucleiScanner) Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error) {
	url := buildURL(target)

	ne, err := nucleiLib.NewNucleiEngine(
		nucleiLib.WithTemplatesOrWorkflows(nucleiLib.TemplateSources{
			Templates: []string{opts.TemplateDir},
		}),
		nucleiLib.WithConcurrency(nucleiLib.Concurrency{
			TemplateConcurrency: max(opts.Concurrency, 5),
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("nuclei init: %w", err)
	}
	defer ne.Close()

	ne.LoadTargets([]string{url}, false)

	if err := ne.LoadAllTemplates(); err != nil {
		return nil, fmt.Errorf("nuclei load templates: %w", err)
	}

	var findings []db.Finding
	err = ne.ExecuteCallbackWithCtx(ctx, func(event *output.ResultEvent) {
		if event == nil {
			return
		}
		f := nucleiEventToFinding(event, opts.Frameworks, n.mapper)
		findings = append(findings, f)
	})
	if err != nil {
		return nil, fmt.Errorf("nuclei execute: %w", err)
	}
	return findings, nil
}

func nucleiEventToFinding(event *output.ResultEvent, frameworks []string, mapper *mapping.Mapper) db.Finding {
	severity := mapNucleiSeverity(event.Info.SeverityHolder.Severity.String())
	category := extractCategory(event)
	controls := mapper.Map(category, severity, frameworks)
	controlsJSON, _ := json.Marshal(controls)

	return db.Finding{
		ID:            fmt.Sprintf("nuclei-%s-%d", event.TemplateID, time.Now().UnixNano()),
		Title:         event.Info.Name,
		Severity:      severity,
		CVSS:          cvssFromSeverity(severity),
		AffectedAsset: event.Host,
		Category:      category,
		Evidence:      buildEvidence(event),
		Scanner:       "nuclei",
		Controls:      string(controlsJSON),
		Status:        db.StatusOpen,
		DiscoveredAt:  time.Now(),
	}
}

func mapNucleiSeverity(s string) db.Severity {
	switch s {
	case "critical":
		return db.SeverityCritical
	case "high":
		return db.SeverityHigh
	case "medium":
		return db.SeverityMedium
	case "low":
		return db.SeverityLow
	default:
		return db.SeverityInfo
	}
}

func cvssFromSeverity(s db.Severity) float64 {
	switch s {
	case db.SeverityCritical:
		return 9.0
	case db.SeverityHigh:
		return 7.5
	case db.SeverityMedium:
		return 5.0
	case db.SeverityLow:
		return 2.5
	default:
		return 0.0
	}
}

func extractCategory(event *output.ResultEvent) db.Category {
	// Derive category from template tags when present.
	for _, tag := range event.Info.Tags.ToSlice() {
		switch tag {
		case "crypto", "tls", "ssl", "hsts":
			return db.CategoryCrypto
		case "config", "misconfig", "misconfiguration":
			return db.CategoryConfig
		case "api", "graphql", "rest":
			return db.CategoryAPI
		case "network", "tcp", "udp", "port":
			return db.CategoryNetwork
		}
	}
	return db.CategoryWeb
}

func buildEvidence(event *output.ResultEvent) string {
	evidence := fmt.Sprintf("Template: %s\nMatcher: %s\n", event.TemplateID, event.MatcherName)
	if event.Request != "" {
		evidence += fmt.Sprintf("Request:\n%s\n", event.Request)
	}
	if event.Response != "" {
		// Truncate very long responses.
		resp := event.Response
		if len(resp) > 2000 {
			resp = resp[:2000] + "\n[truncated]"
		}
		evidence += fmt.Sprintf("Response:\n%s\n", resp)
	}
	return evidence
}

func buildURL(t ScanTarget) string {
	scheme := t.Scheme
	if scheme == "" {
		scheme = "https"
	}
	if t.Port > 0 {
		return fmt.Sprintf("%s://%s:%d", scheme, t.Host, t.Port)
	}
	return fmt.Sprintf("%s://%s", scheme, t.Host)
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
