package importer

import (
	"encoding/xml"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

type burpIssues struct {
	XMLName xml.Name    `xml:"issues"`
	Issues  []burpIssue `xml:"issue"`
}

type burpIssue struct {
	SerialNumber          string `xml:"serialNumber"`
	Type                  string `xml:"type"`
	Name                  string `xml:"name"`
	Host                  string `xml:"host"`
	Path                  string `xml:"path"`
	Location              string `xml:"location"`
	Severity              string `xml:"severity"`
	Confidence            string `xml:"confidence"`
	IssueBackground       string `xml:"issueBackground"`
	RemediationBackground string `xml:"remediationBackground"`
}

// ParseBurp parses a Burp Suite XML export and returns normalized findings.
func ParseBurp(path string, mapper *mapping.Mapper, frameworks []string) ([]db.Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read burp file: %w", err)
	}

	var issues burpIssues
	if err := xml.Unmarshal(data, &issues); err != nil {
		return nil, fmt.Errorf("parse burp xml: %w", err)
	}

	var findings []db.Finding
	for i, issue := range issues.Issues {
		sev := burpSeverityToSeverity(issue.Severity)
		cat := db.CategoryWeb
		controls := mapper.Map(cat, sev, frameworks)
		controlsJSON, _ := marshalControls(controls)

		asset := issue.Host
		if issue.Path != "" {
			asset = issue.Host + issue.Path
		}
		if issue.Location != "" {
			asset = issue.Location
		}

		// Strip HTML tags from description fields.
		desc := stripHTMLTags(issue.IssueBackground)
		remedy := stripHTMLTags(issue.RemediationBackground)

		findings = append(findings, db.Finding{
			ID:            fmt.Sprintf("burp-%s-%d", issue.SerialNumber, time.Now().UnixNano()+int64(i)),
			Title:         issue.Name,
			Severity:      sev,
			CVSS:          cvssFromSeverityVal(sev),
			AffectedAsset: asset,
			Category:      cat,
			Evidence:      fmt.Sprintf("Confidence: %s\n\n%s", issue.Confidence, desc),
			Remediation:   remedy,
			Scanner:       "burp",
			Controls:      controlsJSON,
			Status:        db.StatusOpen,
			DiscoveredAt:  time.Now(),
		})
	}
	return findings, nil
}

func burpSeverityToSeverity(s string) db.Severity {
	switch strings.ToLower(s) {
	case "high":
		return db.SeverityHigh
	case "medium":
		return db.SeverityMedium
	case "low":
		return db.SeverityLow
	case "information":
		return db.SeverityInfo
	default:
		return db.SeverityInfo
	}
}

func stripHTMLTags(s string) string {
	var b strings.Builder
	inTag := false
	for _, r := range s {
		switch {
		case r == '<':
			inTag = true
		case r == '>':
			inTag = false
		case !inTag:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}
