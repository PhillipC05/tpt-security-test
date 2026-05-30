// Package web serves the TPT Security Platform web UI.
// Templates are embedded into the binary — no external files required at runtime.
package web

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/tpt-security/tpt/internal/db"
)

//go:embed templates
var templateFS embed.FS

var funcMap = template.FuncMap{
	"severityBadge":  severityBadge,
	"statusBadge":    statusBadge,
	"frameworkBadge": frameworkBadge,
	"fmtTime":        fmtTime,
	"upper":          strings.ToUpper,
	"pct":            pct,
	"selected":       selectedAttr,
	"sevStr":         func(s db.Severity) string { return string(s) },
	"statusStr":      func(s db.FindingStatus) string { return string(s) },
}

// --- Template data types ---

type DashboardData struct {
	Jobs          []JobSummary
	TotalOpen     int
	AllFrameworks []string
}

type JobSummary struct {
	db.ScanJob
	FindingCount int
	OpenCount    int
	Frameworks   []string
}

type JobDetailData struct {
	Job        db.ScanJob
	Rows       []FindingRowData
	Frameworks []string
	BySeverity map[string]int
	Total      int
	Filter     string
}

type FindingDetailData struct {
	db.Finding
	JobID    string
	Controls []db.ControlMapping
}

type FindingRowData struct {
	db.Finding
	JobID string
}

// --- Handler ---

type WebHandler struct {
	store     *db.Store
	templates map[string]*template.Template
}

func NewWebHandler(store *db.Store) (*WebHandler, error) {
	h := &WebHandler{
		store:     store,
		templates: make(map[string]*template.Template),
	}

	pages := map[string][]string{
		"dashboard":      {"templates/layout.html", "templates/dashboard.html"},
		"job":            {"templates/layout.html", "templates/job.html", "templates/partials/finding_row.html"},
		"finding_detail": {"templates/partials/finding_detail.html"},
		"finding_row":    {"templates/partials/finding_row.html"},
	}

	for name, files := range pages {
		t, err := template.New("root").Funcs(funcMap).ParseFS(templateFS, files...)
		if err != nil {
			return nil, fmt.Errorf("parse template %s: %w", name, err)
		}
		h.templates[name] = t
	}
	return h, nil
}

func (h *WebHandler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", h.dashboard)
	mux.HandleFunc("GET /jobs/{id}", h.jobDetail)
	mux.HandleFunc("GET /jobs/{id}/findings/{fid}", h.findingDetail)
	mux.HandleFunc("PATCH /jobs/{id}/findings/{fid}/status", h.updateStatus)
}

// --- Handlers ---

func (h *WebHandler) dashboard(w http.ResponseWriter, r *http.Request) {
	jobs, err := h.store.ListJobs()
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}

	data := DashboardData{}
	fwSet := map[string]struct{}{}

	for _, j := range jobs {
		findings, _ := h.store.GetFindingsByJob(j.ID)
		open := 0
		for _, f := range findings {
			if f.Status == db.StatusOpen {
				open++
				data.TotalOpen++
			}
		}
		fws := parseFrameworks(j.Frameworks)
		for _, fw := range fws {
			fwSet[fw] = struct{}{}
		}
		data.Jobs = append(data.Jobs, JobSummary{
			ScanJob:      j,
			FindingCount: len(findings),
			OpenCount:    open,
			Frameworks:   fws,
		})
	}

	for fw := range fwSet {
		data.AllFrameworks = append(data.AllFrameworks, fw)
	}
	sort.Strings(data.AllFrameworks)

	h.render(w, "dashboard", "layout", data)
}

func (h *WebHandler) jobDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	job, err := h.store.GetJob(id)
	if err != nil {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}

	findings, err := h.store.GetFindingsByJob(id)
	if err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}

	filter := r.URL.Query().Get("status")
	bySev := map[string]int{}
	var rows []FindingRowData

	for _, f := range findings {
		bySev[string(f.Severity)]++
		if filter == "" || string(f.Status) == filter {
			rows = append(rows, FindingRowData{Finding: f, JobID: id})
		}
	}

	data := JobDetailData{
		Job:        *job,
		Rows:       rows,
		Frameworks: parseFrameworks(job.Frameworks),
		BySeverity: bySev,
		Total:      len(findings),
		Filter:     filter,
	}

	h.render(w, "job", "layout", data)
}

func (h *WebHandler) findingDetail(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("id")
	fid := r.PathValue("fid")

	f, err := h.store.GetFinding(fid)
	if err != nil {
		http.Error(w, "finding not found", http.StatusNotFound)
		return
	}

	data := FindingDetailData{
		Finding:  *f,
		JobID:    jobID,
		Controls: parseControls(f.Controls),
	}

	h.render(w, "finding_detail", "finding_detail", data)
}

func (h *WebHandler) updateStatus(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("id")
	fid := r.PathValue("fid")

	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	status := db.FindingStatus(r.FormValue("status"))
	switch status {
	case db.StatusOpen, db.StatusRemediated, db.StatusAccepted, db.StatusFalsePositive:
	default:
		http.Error(w, "invalid status", http.StatusBadRequest)
		return
	}

	if err := h.store.UpdateFindingStatus(fid, status); err != nil {
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}

	f, err := h.store.GetFinding(fid)
	if err != nil {
		http.Error(w, "finding not found", http.StatusNotFound)
		return
	}

	h.render(w, "finding_row", "finding_row", FindingRowData{Finding: *f, JobID: jobID})
}

// --- Render helper ---

func (h *WebHandler) render(w http.ResponseWriter, tmpl, name string, data any) {
	var buf bytes.Buffer
	if err := h.templates[tmpl].ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, fmt.Sprintf("render error: %v", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	buf.WriteTo(w)
}

// --- Template helper functions ---

func severityBadge(s db.Severity) string {
	switch s {
	case db.SeverityCritical:
		return "badge-error"
	case db.SeverityHigh:
		return "badge-warning"
	case db.SeverityMedium:
		return "badge-info"
	case db.SeverityLow:
		return "badge-success"
	default:
		return "badge-ghost"
	}
}

func statusBadge(s db.FindingStatus) string {
	switch s {
	case db.StatusOpen:
		return "badge-error"
	case db.StatusRemediated:
		return "badge-success"
	case db.StatusAccepted:
		return "badge-info"
	case db.StatusFalsePositive:
		return "badge-ghost"
	default:
		return "badge-ghost"
	}
}

func frameworkBadge(fw string) string {
	switch strings.ToLower(fw) {
	case "soc2":
		return "badge-primary"
	case "iso27001":
		return "badge-secondary"
	case "hipaa":
		return "badge-accent"
	default:
		return "badge-neutral"
	}
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Format("02 Jan 2006 15:04")
}

func pct(count, total int) int {
	if total == 0 {
		return 0
	}
	return count * 100 / total
}

func selectedAttr(current db.FindingStatus, value string) template.HTMLAttr {
	if string(current) == value {
		return "selected"
	}
	return ""
}

// --- Data helpers ---

func parseFrameworks(s string) []string {
	var fws []string
	json.Unmarshal([]byte(s), &fws) //nolint:errcheck — display helper, invalid JSON yields empty slice
	return fws
}

func parseControls(s string) []db.ControlMapping {
	var controls []db.ControlMapping
	json.Unmarshal([]byte(s), &controls) //nolint:errcheck — display helper
	return controls
}
