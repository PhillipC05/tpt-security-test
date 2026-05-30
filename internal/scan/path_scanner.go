package scan

import (
	"context"

	"github.com/tpt-security/tpt/internal/db"
)

// PathScanner wraps any Scanner and overrides ScanTarget.Host with a fixed
// filesystem path — used for secrets and dependency scanners.
type PathScanner struct {
	inner Scanner
	path  string
}

func NewPathScanner(inner Scanner, path string) *PathScanner {
	return &PathScanner{inner: inner, path: path}
}

func (p *PathScanner) Name() string { return p.inner.Name() }

func (p *PathScanner) IsAvailable(ctx context.Context) bool { return p.inner.IsAvailable(ctx) }

func (p *PathScanner) Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error) {
	target.Host = p.path
	return p.inner.Scan(ctx, target, opts)
}
