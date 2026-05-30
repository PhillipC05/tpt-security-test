package scan

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// NaabuScanner wraps the naabu port scanner binary via exec.
// The naabu API is not stable enough to embed as a library yet.
type NaabuScanner struct {
	mapper *mapping.Mapper
}

func NewNaabuScanner(mapper *mapping.Mapper) *NaabuScanner {
	return &NaabuScanner{mapper: mapper}
}

func (n *NaabuScanner) Name() string { return "naabu" }

func (n *NaabuScanner) IsAvailable(ctx context.Context) bool {
	cmd := exec.CommandContext(ctx, "naabu", "-version")
	return cmd.Run() == nil
}

func (n *NaabuScanner) Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error) {
	args := []string{
		"-host", target.Host,
		"-json",
		"-silent",
		"-top-ports", "1000",
	}
	if opts.Concurrency > 0 {
		args = append(args, "-c", fmt.Sprintf("%d", opts.Concurrency))
	}

	cmd := exec.CommandContext(ctx, "naabu", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("naabu pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("naabu start: %w", err)
	}

	type naabuResult struct {
		Host string `json:"host"`
		IP   string `json:"ip"`
		Port int    `json:"port"`
	}

	var findings []db.Finding
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var r naabuResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			continue
		}
		f := n.portToFinding(r.Host, r.IP, r.Port, opts.Frameworks)
		findings = append(findings, f)
	}

	if err := cmd.Wait(); err != nil {
		// naabu exits non-zero when no ports found — not a fatal error.
		if len(findings) == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return findings, nil
}

func (n *NaabuScanner) portToFinding(host, ip string, port int, frameworks []string) db.Finding {
	severity := portSeverity(port)
	category := db.CategoryNetwork
	controls := n.mapper.Map(category, severity, frameworks)
	controlsJSON, _ := json.Marshal(controls)

	asset := host
	if ip != "" && ip != host {
		asset = fmt.Sprintf("%s (%s)", host, ip)
	}

	return db.Finding{
		ID:            fmt.Sprintf("naabu-%s-%d-%d", host, port, time.Now().UnixNano()),
		Title:         fmt.Sprintf("Open port %d on %s", port, host),
		Severity:      severity,
		CVSS:          cvssFromSeverity(severity),
		AffectedAsset: asset,
		Category:      category,
		Evidence:      fmt.Sprintf("Port %d is open and accepting connections on %s", port, asset),
		Scanner:       "naabu",
		Controls:      string(controlsJSON),
		Status:        db.StatusOpen,
		DiscoveredAt:  time.Now(),
	}
}

// portSeverity assigns a base severity to a port finding.
// High-risk ports are scored higher; common service ports are info.
func portSeverity(port int) db.Severity {
	switch port {
	case 21, 23, 69, 135, 137, 138, 139, 445, 512, 513, 514, 1433, 3306, 5432, 6379, 27017:
		// FTP, Telnet, TFTP, SMB, NetBIOS, MSSQL, MySQL, Postgres, Redis, MongoDB
		return db.SeverityHigh
	case 22, 25, 53, 80, 110, 143, 443, 587, 993, 995, 3389, 5900, 8080, 8443:
		// SSH, SMTP, DNS, HTTP, POP3, IMAP, HTTPS, RDP, VNC
		return db.SeverityMedium
	default:
		return db.SeverityInfo
	}
}
