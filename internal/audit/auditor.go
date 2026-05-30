// Package audit provides internal audit checks for identity providers,
// cloud platforms, and code repositories. Unlike external scans, audit
// checks use API credentials provided by the company running the tool
// against their own infrastructure.
package audit

import (
	"context"
	"time"

	"github.com/tpt-security/tpt/internal/db"
)

// AuditCheck represents a single compliance check performed by an auditor.
type AuditCheck struct {
	ID          string
	Title       string
	Description string
	// Passed is true when the control is in place.
	Passed   bool
	Severity db.Severity // severity if NOT passed
	Category db.Category
	Evidence string // what was observed (pass or fail)
	Controls []db.ControlMapping
}

// AuditOptions controls which frameworks to map findings against.
type AuditOptions struct {
	Frameworks []string // ["soc2", "iso27001"]
}

// Auditor is the interface all internal audit providers implement.
type Auditor interface {
	// Provider returns a short name (e.g. "okta", "aws", "github").
	Provider() string
	// Run executes all checks and returns a slice of AuditChecks.
	Run(ctx context.Context, opts AuditOptions) ([]AuditCheck, error)
}

// ChecksToFindings converts passing and failing AuditChecks into db.Finding
// records so they flow through the same report pipeline as scan findings.
// Passing checks are recorded as StatusAccepted (evidence of control in place).
// Failing checks are recorded as StatusOpen (control gap).
func ChecksToFindings(jobID string, checks []AuditCheck) []db.Finding {
	now := time.Now()
	findings := make([]db.Finding, 0, len(checks))
	for i := range checks {
		c := &checks[i]
		controlsJSON := marshalControls(c.Controls)

		severity := c.Severity
		status := db.StatusOpen
		if c.Passed {
			severity = db.SeverityInfo
			status = db.StatusAccepted // control is in place — evidence for auditor
		}

		findings = append(findings, db.Finding{
			ID:            c.ID,
			JobID:         jobID,
			Title:         c.Title,
			Severity:      severity,
			CVSS:          cvssFromSeverity(severity),
			AffectedAsset: c.Description,
			Category:      c.Category,
			Evidence:      c.Evidence,
			Scanner:       "audit",
			Controls:      controlsJSON,
			Status:        status,
			DiscoveredAt:  now,
		})
	}
	return findings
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

func marshalControls(controls []db.ControlMapping) string {
	if len(controls) == 0 {
		return "[]"
	}
	// Simple hand-rolled JSON to avoid import cycles.
	out := "["
	for i, c := range controls {
		if i > 0 {
			out += ","
		}
		out += `{"framework":"` + c.Framework + `","controlId":"` + c.ControlID +
			`","controlName":"` + c.ControlName + `","relevance":"` + c.Relevance + `"}`
	}
	return out + "]"
}
