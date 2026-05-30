package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tpt-security/tpt/internal/db"
)

// Report is the structured data model for a completed scan report.
type Report struct {
	Job              *db.ScanJob
	Findings         []db.Finding
	Controls         []db.ControlMapping // unique controls covered
	GeneratedAt      time.Time
	SeverityCounts   map[string]int
	ExecutiveSummary string // populated by AI or static fallback
	MethodologyText  string // populated by MethodologyStatement()
}

// Build assembles a Report from a job and its findings.
func Build(job *db.ScanJob, findings []db.Finding) *Report {
	r := &Report{
		Job:           job,
		Findings:      findings,
		GeneratedAt:   time.Now(),
		SeverityCounts: make(map[string]int),
	}

	seen := map[string]bool{}
	for i := range findings {
		r.SeverityCounts[string(findings[i].Severity)]++
		for _, c := range decodedControls(findings[i].Controls) {
			key := c.Framework + "|" + c.ControlID
			if !seen[key] {
				r.Controls = append(r.Controls, c)
				seen[key] = true
			}
		}
	}

	sort.Slice(r.Controls, func(i, j int) bool {
		if r.Controls[i].Framework != r.Controls[j].Framework {
			return r.Controls[i].Framework < r.Controls[j].Framework
		}
		return r.Controls[i].ControlID < r.Controls[j].ControlID
	})
	return r
}

// WriteJSON writes a machine-readable JSON report to outDir.
func (r *Report) WriteJSON(outDir string) error {
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}
	path := filepath.Join(outDir, fmt.Sprintf("report-%s.json", r.Job.ID))
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// WriteHTML writes a self-contained HTML report to outDir.
func (r *Report) WriteHTML(outDir string) error {
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}
	path := filepath.Join(outDir, fmt.Sprintf("report-%s.html", r.Job.ID))
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	tmpl, err := template.New("report").Funcs(template.FuncMap{
		"upper":           strings.ToUpper,
		"severityColor":   severityColor,
		"decodedControls": decodedControls,
		"scopeList":       scopeList,
		"frameworkList":   frameworkList,
		"severityStr":     func(s db.Severity) string { return string(s) },
	}).Parse(htmlTemplate)
	if err != nil {
		return fmt.Errorf("parse template: %w", err)
	}
	return tmpl.Execute(f, r)
}

func decodedControls(raw string) []db.ControlMapping {
	if raw == "" {
		return nil
	}
	var controls []db.ControlMapping
	_ = json.Unmarshal([]byte(raw), &controls)
	return controls
}

func severityColor(s db.Severity) string {
	switch s {
	case db.SeverityCritical:
		return "#dc2626"
	case db.SeverityHigh:
		return "#ea580c"
	case db.SeverityMedium:
		return "#d97706"
	case db.SeverityLow:
		return "#2563eb"
	default:
		return "#6b7280"
	}
}

func scopeList(raw string) string {
	var s []string
	_ = json.Unmarshal([]byte(raw), &s)
	return strings.Join(s, ", ")
}

func frameworkList(raw string) string {
	var s []string
	_ = json.Unmarshal([]byte(raw), &s)
	return strings.ToUpper(strings.Join(s, ", "))
}

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Assessment Report — {{.Job.Target}}</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #1f2937; background: #f9fafb; line-height: 1.5; }
  .page { max-width: 960px; margin: 0 auto; padding: 40px 24px; }
  h1 { font-size: 2rem; font-weight: 700; margin-bottom: 4px; }
  h2 { font-size: 1.25rem; font-weight: 600; margin: 32px 0 12px; border-bottom: 2px solid #e5e7eb; padding-bottom: 6px; }
  h3 { font-size: 1rem; font-weight: 600; margin-bottom: 6px; }
  .meta { color: #6b7280; font-size: 0.875rem; margin-bottom: 32px; }
  .badge { display: inline-block; padding: 2px 10px; border-radius: 9999px; font-size: 0.75rem; font-weight: 600; color: #fff; }
  .summary-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 32px; }
  .summary-card { background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 16px; text-align: center; }
  .summary-card .count { font-size: 2rem; font-weight: 700; }
  .summary-card .label { font-size: 0.75rem; color: #6b7280; text-transform: uppercase; letter-spacing: 0.05em; }
  table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; overflow: hidden; margin-bottom: 16px; }
  th { background: #f3f4f6; text-align: left; padding: 10px 14px; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; color: #6b7280; }
  td { padding: 10px 14px; border-top: 1px solid #f3f4f6; font-size: 0.875rem; vertical-align: top; }
  .finding { background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; margin-bottom: 16px; overflow: hidden; }
  .finding-header { padding: 14px 16px; display: flex; align-items: flex-start; gap: 12px; }
  .finding-body { padding: 0 16px 16px; }
  .finding-body pre { background: #f3f4f6; padding: 12px; border-radius: 6px; font-size: 0.78rem; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }
  .controls-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .control-tag { background: #eff6ff; color: #1d4ed8; padding: 2px 8px; border-radius: 4px; font-size: 0.75rem; font-weight: 500; }
  .methodology { background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 20px; font-size: 0.875rem; color: #374151; }
  footer { text-align: center; color: #9ca3af; font-size: 0.75rem; margin-top: 40px; }
</style>
</head>
<body>
<div class="page">

  <h1>Security Assessment Report</h1>
  <div class="meta">
    Target: <strong>{{.Job.Target}}</strong> &nbsp;|&nbsp;
    Scope: {{scopeList .Job.Scope}} &nbsp;|&nbsp;
    Frameworks: {{frameworkList .Job.Frameworks}} &nbsp;|&nbsp;
    Generated: {{.GeneratedAt.Format "2006-01-02 15:04 UTC"}}
  </div>

  <h2>Executive Summary</h2>
  {{if .ExecutiveSummary}}<p style="margin-bottom:20px;color:#374151;line-height:1.7">{{.ExecutiveSummary}}</p>{{end}}
  <div class="summary-grid">
    <div class="summary-card">
      <div class="count" style="color:#dc2626">{{index .SeverityCounts "critical"}}</div>
      <div class="label">Critical</div>
    </div>
    <div class="summary-card">
      <div class="count" style="color:#ea580c">{{index .SeverityCounts "high"}}</div>
      <div class="label">High</div>
    </div>
    <div class="summary-card">
      <div class="count" style="color:#d97706">{{index .SeverityCounts "medium"}}</div>
      <div class="label">Medium</div>
    </div>
    <div class="summary-card">
      <div class="count" style="color:#2563eb">{{index .SeverityCounts "low"}}</div>
      <div class="label">Low</div>
    </div>
    <div class="summary-card">
      <div class="count" style="color:#6b7280">{{index .SeverityCounts "info"}}</div>
      <div class="label">Info</div>
    </div>
  </div>

  <h2>Compliance Control Coverage</h2>
  {{if .Controls}}
  <table>
    <thead>
      <tr><th>Framework</th><th>Control ID</th><th>Control Name</th><th>Relevance</th></tr>
    </thead>
    <tbody>
      {{range .Controls}}
      <tr>
        <td><span class="badge" style="background:#6366f1">{{upper .Framework}}</span></td>
        <td><strong>{{.ControlID}}</strong></td>
        <td>{{.ControlName}}</td>
        <td>{{.Relevance}}</td>
      </tr>
      {{end}}
    </tbody>
  </table>
  {{else}}
  <p style="color:#6b7280">No controls mapped. Ensure frameworks are configured and findings exist.</p>
  {{end}}

  <h2>Findings ({{len .Findings}})</h2>
  {{range .Findings}}
  <div class="finding">
    <div class="finding-header">
      <span class="badge" style="background:{{severityColor .Severity}}">{{severityStr .Severity | upper}}</span>
      <div>
        <h3>{{.Title}}</h3>
        <div style="color:#6b7280;font-size:0.8rem">{{.AffectedAsset}} &nbsp;|&nbsp; Scanner: {{.Scanner}} &nbsp;|&nbsp; CVSS: {{printf "%.1f" .CVSS}} &nbsp;|&nbsp; Status: {{.Status}}</div>
        {{if .CVE}}<div style="font-size:0.8rem;margin-top:2px">CVE: <a href="https://nvd.nist.gov/vuln/detail/{{.CVE}}">{{.CVE}}</a></div>{{end}}
        <div class="controls-list">
          {{range decodedControls .Controls}}<span class="control-tag">{{.Framework | upper}}: {{.ControlID}}</span>{{end}}
        </div>
      </div>
    </div>
    {{if .Evidence}}
    <div class="finding-body">
      <strong style="font-size:0.8rem;color:#6b7280;text-transform:uppercase;letter-spacing:.05em">Evidence</strong>
      <pre>{{.Evidence}}</pre>
    </div>
    {{end}}
    {{if .Remediation}}
    <div class="finding-body">
      <strong style="font-size:0.8rem;color:#6b7280;text-transform:uppercase;letter-spacing:.05em">Remediation</strong>
      <p style="margin-top:6px">{{.Remediation}}</p>
    </div>
    {{end}}
  </div>
  {{else}}
  <p style="color:#6b7280">No findings recorded.</p>
  {{end}}

  <h2>Methodology</h2>
  <div class="methodology">
  {{if .MethodologyText}}
    <div style="white-space:pre-wrap">{{.MethodologyText}}</div>
  {{else}}
    <p>This assessment was conducted using the <strong>TPT Security Platform</strong> following the
    Penetration Testing Execution Standard (PTES) and OWASP Testing Guide methodologies.
    Findings are rated using the Common Vulnerability Scoring System (CVSS v3.1)
    and mapped to the applicable compliance controls above.</p>
    <p style="margin-top:12px">Scan start: {{.Job.StartedAt.Format "2006-01-02 15:04:05 UTC"}} &nbsp;|&nbsp;
    {{if .Job.CompletedAt}}Completed: {{.Job.CompletedAt.Format "2006-01-02 15:04:05 UTC"}}{{end}}</p>
  {{end}}
  </div>

  <footer>Generated by <a href="https://github.com/tpt-security/tpt">TPT Security Platform</a> — MIT License</footer>
</div>
</body>
</html>`
