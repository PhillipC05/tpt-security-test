package scan

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"time"

	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// TLSScanner performs a deep TLS inspection: cert chain validity, expiry,
// weak cipher suites, and legacy protocol version detection.
type TLSScanner struct {
	mapper *mapping.Mapper
}

func NewTLSScanner(mapper *mapping.Mapper) *TLSScanner {
	return &TLSScanner{mapper: mapper}
}

func (t *TLSScanner) Name() string { return "tls" }

func (t *TLSScanner) IsAvailable(_ context.Context) bool { return true }

func (t *TLSScanner) Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error) {
	host := target.Host
	port := "443"
	if target.Port > 0 {
		port = fmt.Sprintf("%d", target.Port)
	}
	addr := net.JoinHostPort(host, port)

	var findings []db.Finding

	// --- Probe with minimum TLS version set to TLS 1.0 to detect legacy support ---
	for _, check := range []struct {
		ver  uint16
		name string
	}{
		{tls.VersionTLS10, "TLS 1.0"},
		{tls.VersionTLS11, "TLS 1.1"},
	} {
		if f := t.probeVersion(ctx, addr, target, check.ver, check.name, opts); f != nil {
			findings = append(findings, *f)
		}
	}

	// --- Full inspection with modern TLS ---
	conn, err := t.dial(ctx, addr, tls.VersionTLS12)
	if err != nil {
		// Host may not support TLS at all — not a finding, just skip.
		return findings, nil
	}
	defer conn.Close()

	state := conn.ConnectionState()

	// Cert expiry checks
	for _, cert := range state.PeerCertificates {
		if f := t.checkCertExpiry(cert.NotAfter, cert.Subject.CommonName, addr, target, opts); f != nil {
			findings = append(findings, *f)
		}
	}

	// Weak cipher suite
	if f := t.checkCipherSuite(state.CipherSuite, addr, target, opts); f != nil {
		findings = append(findings, *f)
	}

	return findings, nil
}

func (t *TLSScanner) dial(ctx context.Context, addr string, minVersion uint16) (*tls.Conn, error) {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config: &tls.Config{
			MinVersion:         minVersion,
			InsecureSkipVerify: true, //nolint:gosec — intentional for vulnerability probing
		},
	}
	c, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return c.(*tls.Conn), nil
}

func (t *TLSScanner) probeVersion(ctx context.Context, addr string, target ScanTarget, maxVer uint16, verName string, opts ScanOptions) *db.Finding {
	cfg := &tls.Config{
		MinVersion:         maxVer,
		MaxVersion:         maxVer,
		InsecureSkipVerify: true, //nolint:gosec — intentional
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 8 * time.Second},
		Config:    cfg,
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil // server rejected the version — good
	}
	conn.Close()

	sev := db.SeverityMedium
	if maxVer == tls.VersionTLS10 {
		sev = db.SeverityHigh
	}
	controls := t.mapper.Map(db.CategoryCrypto, sev, opts.Frameworks)
	controlsJSON, _ := json.Marshal(controls)

	return &db.Finding{
		ID:            fmt.Sprintf("tls-legacy-%d-%d", maxVer, time.Now().UnixNano()),
		Title:         fmt.Sprintf("Legacy %s Supported", verName),
		Severity:      sev,
		CVSS:          cvssFromSeverity(sev),
		AffectedAsset: addr,
		Category:      db.CategoryCrypto,
		Evidence:      fmt.Sprintf("Server accepted a %s handshake on %s", verName, addr),
		Remediation:   fmt.Sprintf("Disable %s in the server TLS configuration. Require TLS 1.2 minimum, prefer TLS 1.3.", verName),
		Scanner:       "tls",
		Controls:      string(controlsJSON),
		Status:        db.StatusOpen,
		DiscoveredAt:  time.Now(),
	}
}

func (t *TLSScanner) checkCertExpiry(notAfter time.Time, cn, addr string, target ScanTarget, opts ScanOptions) *db.Finding {
	now := time.Now()
	daysLeft := int(notAfter.Sub(now).Hours() / 24)

	var sev db.Severity
	var title string
	switch {
	case now.After(notAfter):
		sev = db.SeverityCritical
		title = fmt.Sprintf("TLS Certificate Expired (CN=%s)", cn)
	case daysLeft <= 14:
		sev = db.SeverityHigh
		title = fmt.Sprintf("TLS Certificate Expires in %d Days (CN=%s)", daysLeft, cn)
	case daysLeft <= 30:
		sev = db.SeverityMedium
		title = fmt.Sprintf("TLS Certificate Expires in %d Days (CN=%s)", daysLeft, cn)
	default:
		return nil
	}

	controls := t.mapper.Map(db.CategoryCrypto, sev, opts.Frameworks)
	controlsJSON, _ := json.Marshal(controls)

	return &db.Finding{
		ID:            fmt.Sprintf("tls-cert-expiry-%d", time.Now().UnixNano()),
		Title:         title,
		Severity:      sev,
		CVSS:          cvssFromSeverity(sev),
		AffectedAsset: addr,
		Category:      db.CategoryCrypto,
		Evidence:      fmt.Sprintf("Certificate CN=%s expires %s (%d days remaining)", cn, notAfter.Format("2006-01-02"), daysLeft),
		Remediation:   "Renew the TLS certificate before expiry. Consider automating renewal with ACME/Let's Encrypt.",
		Scanner:       "tls",
		Controls:      string(controlsJSON),
		Status:        db.StatusOpen,
		DiscoveredAt:  time.Now(),
	}
}

// weakCipherSuites lists cipher suites considered weak by modern standards.
var weakCipherSuites = map[uint16]string{
	tls.TLS_RSA_WITH_RC4_128_SHA:                "TLS_RSA_WITH_RC4_128_SHA",
	tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:           "TLS_RSA_WITH_3DES_EDE_CBC_SHA (SWEET32)",
	tls.TLS_RSA_WITH_AES_128_CBC_SHA:            "TLS_RSA_WITH_AES_128_CBC_SHA (no PFS)",
	tls.TLS_RSA_WITH_AES_256_CBC_SHA:            "TLS_RSA_WITH_AES_256_CBC_SHA (no PFS)",
	tls.TLS_RSA_WITH_AES_128_CBC_SHA256:         "TLS_RSA_WITH_AES_128_CBC_SHA256 (no PFS)",
	tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA:          "TLS_ECDHE_RSA_WITH_RC4_128_SHA (RC4)",
	tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA:        "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA (RC4)",
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256:         "TLS_RSA_WITH_AES_128_GCM_SHA256 (no PFS)",
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384:         "TLS_RSA_WITH_AES_256_GCM_SHA384 (no PFS)",
}

func (t *TLSScanner) checkCipherSuite(suite uint16, addr string, target ScanTarget, opts ScanOptions) *db.Finding {
	name, weak := weakCipherSuites[suite]
	if !weak {
		return nil
	}

	sev := db.SeverityMedium
	controls := t.mapper.Map(db.CategoryCrypto, sev, opts.Frameworks)
	controlsJSON, _ := json.Marshal(controls)

	return &db.Finding{
		ID:            fmt.Sprintf("tls-weak-cipher-%d", time.Now().UnixNano()),
		Title:         "Weak TLS Cipher Suite Negotiated",
		Severity:      sev,
		CVSS:          cvssFromSeverity(sev),
		AffectedAsset: addr,
		Category:      db.CategoryCrypto,
		Evidence:      fmt.Sprintf("Negotiated cipher: %s (0x%04x)", name, suite),
		Remediation:   "Configure the server to prefer ECDHE+AES-GCM or ChaCha20-Poly1305 cipher suites and disable RC4 and 3DES.",
		Scanner:       "tls",
		Controls:      string(controlsJSON),
		Status:        db.StatusOpen,
		DiscoveredAt:  time.Now(),
	}
}
