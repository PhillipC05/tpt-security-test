package scan

import (
	"context"

	"github.com/tpt-security/tpt/internal/db"
)

// ScanTarget holds what to scan.
type ScanTarget struct {
	Host   string // hostname or IP
	Port   int    // 0 = all common ports
	Scheme string // "http" | "https" | "" (auto-detect)
}

// ScanOptions controls scan behaviour.
type ScanOptions struct {
	TemplateDir string   // path to Nuclei templates directory
	Frameworks  []string // ["soc2", "iso27001"]
	Scope       []string // ["network", "web", "api"]
	Concurrency int      // parallel goroutines; 0 = default
}

// Scanner is the common interface all scanner adapters implement.
type Scanner interface {
	Name() string
	// IsAvailable returns true if the scanner can run (binary present, etc.)
	IsAvailable(ctx context.Context) bool
	Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error)
}
