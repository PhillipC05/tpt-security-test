package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/report"
	"github.com/tpt-security/tpt/internal/web"
)

// Server is the TPT REST API server.
type Server struct {
	store  *db.Store
	mux    *http.ServeMux
	addr   string
}

func New(store *db.Store, addr string) (*Server, error) {
	s := &Server{store: store, addr: addr}
	s.mux = http.NewServeMux()
	if err := s.routes(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) routes() error {
	s.mux.HandleFunc("GET /api/jobs", s.listJobs)
	s.mux.HandleFunc("GET /api/jobs/{id}", s.getJob)
	s.mux.HandleFunc("GET /api/jobs/{id}/findings", s.listFindings)
	s.mux.HandleFunc("GET /api/jobs/{id}/report", s.getReport)
	s.mux.HandleFunc("PATCH /api/findings/{id}/status", s.updateFindingStatus)
	s.mux.HandleFunc("GET /health", s.health)

	wh, err := web.NewWebHandler(s.store)
	if err != nil {
		return fmt.Errorf("web handler: %w", err)
	}
	wh.RegisterRoutes(s.mux)
	return nil
}

// ListenAndServe starts the HTTP server. It shuts down cleanly when ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{
		Addr:    s.addr,
		Handler: s.mux,
		BaseContext: func(_ net.Listener) context.Context { return ctx },
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()

	select {
	case <-ctx.Done():
		return srv.Shutdown(context.Background())
	case err := <-errCh:
		return err
	}
}

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := s.store.ListJobs()
	if err != nil {
		jsonErr(w, err, 500)
		return
	}
	jsonOK(w, jobs)
}

func (s *Server) getJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	job, err := s.store.GetJob(id)
	if err != nil {
		jsonErr(w, fmt.Errorf("job not found"), 404)
		return
	}
	jsonOK(w, job)
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	findings, err := s.store.GetFindingsByJob(id)
	if err != nil {
		jsonErr(w, err, 500)
		return
	}
	jsonOK(w, findings)
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	job, err := s.store.GetJob(id)
	if err != nil {
		jsonErr(w, fmt.Errorf("job not found"), 404)
		return
	}
	findings, err := s.store.GetFindingsByJob(id)
	if err != nil {
		jsonErr(w, err, 500)
		return
	}
	rep := report.Build(job, findings)
	jsonOK(w, rep)
}

func (s *Server) updateFindingStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonErr(w, fmt.Errorf("invalid request body"), 400)
		return
	}

	status := db.FindingStatus(strings.ToLower(body.Status))
	switch status {
	case db.StatusOpen, db.StatusRemediated, db.StatusAccepted, db.StatusFalsePositive:
	default:
		jsonErr(w, fmt.Errorf("invalid status %q", body.Status), 400)
		return
	}

	if err := s.store.UpdateFindingStatus(id, status); err != nil {
		jsonErr(w, err, 500)
		return
	}
	jsonOK(w, map[string]string{"id": id, "status": string(status)})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, map[string]string{"status": "ok"})
}

func jsonOK(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func jsonErr(w http.ResponseWriter, err error, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}
