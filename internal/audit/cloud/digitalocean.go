package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/tpt-security/tpt/internal/audit"
	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// DigitalOceanAuditor audits a DigitalOcean account via the v2 API.
type DigitalOceanAuditor struct {
	token  string
	mapper *mapping.Mapper
}

func NewDigitalOceanAuditor(token string, mapper *mapping.Mapper) *DigitalOceanAuditor {
	return &DigitalOceanAuditor{token: token, mapper: mapper}
}

func (d *DigitalOceanAuditor) Provider() string { return "digitalocean" }

func (d *DigitalOceanAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck
	checks = append(checks, d.checkDropletFirewalls(ctx, opts))
	checks = append(checks, d.checkPublicDatabases(ctx, opts))
	return checks, nil
}

func (d *DigitalOceanAuditor) checkDropletFirewalls(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityHigh

	// Get all droplets
	var dropletsResp struct {
		Droplets []struct {
			ID   int    `json:"id"`
			Name string `json:"name"`
		} `json:"droplets"`
	}
	if err := d.get(ctx, "/v2/droplets?per_page=200", &dropletsResp); err != nil {
		return d.errCheck("do-droplet-firewalls", "Droplet Firewall Coverage", err, sev, opts)
	}

	// Get firewalls and which droplets they cover
	var fwResp struct {
		Firewalls []struct {
			Name     string `json:"name"`
			DropletIDs []int `json:"droplet_ids"`
		} `json:"firewalls"`
	}
	if err := d.get(ctx, "/v2/firewalls?per_page=200", &fwResp); err != nil {
		return d.errCheck("do-droplet-firewalls", "Droplet Firewall Coverage", err, sev, opts)
	}

	coveredIDs := map[int]bool{}
	for _, fw := range fwResp.Firewalls {
		for _, id := range fw.DropletIDs {
			coveredIDs[id] = true
		}
	}

	var unprotected []string
	for _, droplet := range dropletsResp.Droplets {
		if !coveredIDs[droplet.ID] {
			unprotected = append(unprotected, fmt.Sprintf("%s (id: %d)", droplet.Name, droplet.ID))
		}
	}

	passed := len(unprotected) == 0
	evidence := fmt.Sprintf("Checked %d droplet(s) against %d firewall(s).", len(dropletsResp.Droplets), len(fwResp.Firewalls))
	if len(unprotected) > 0 {
		evidence += "\nDroplets without a Cloud Firewall:\n" + strings.Join(unprotected, "\n")
	}

	return audit.AuditCheck{
		ID: "do-droplet-firewalls", Title: "All Droplets Protected by Cloud Firewall",
		Description: "Every DigitalOcean Droplet should be associated with at least one Cloud Firewall",
		Passed: passed, Severity: sev, Category: db.CategoryNetwork,
		Evidence: evidence,
		Controls: d.mapper.Map(db.CategoryNetwork, sev, opts.Frameworks),
	}
}

func (d *DigitalOceanAuditor) checkPublicDatabases(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityHigh

	var dbResp struct {
		Databases []struct {
			Name          string `json:"name"`
			Engine        string `json:"engine"`
			PrivateNetwork bool   `json:"private_network_uuid"` // non-empty means private
			Connection    struct {
				Host string `json:"host"`
			} `json:"connection"`
		} `json:"databases"`
	}
	if err := d.get(ctx, "/v2/databases?per_page=200", &dbResp); err != nil {
		return d.errCheck("do-public-databases", "Managed Database Public Exposure", err, sev, opts)
	}

	var public []string
	for _, database := range dbResp.Databases {
		// If connection host is not a private IP range, it's public
		host := database.Connection.Host
		if host != "" && !isPrivateHostname(host) {
			public = append(public, fmt.Sprintf("%s (%s) — %s", database.Name, database.Engine, host))
		}
	}

	passed := len(public) == 0
	evidence := fmt.Sprintf("Checked %d managed database(s).", len(dbResp.Databases))
	if len(public) > 0 {
		evidence += "\nDatabases with public endpoints:\n" + strings.Join(public, "\n")
	}

	return audit.AuditCheck{
		ID: "do-public-databases", Title: "Managed Databases Not Publicly Accessible",
		Description: "DigitalOcean managed databases should use private networking only",
		Passed: passed, Severity: sev, Category: db.CategoryNetwork,
		Evidence: evidence,
		Controls: d.mapper.Map(db.CategoryNetwork, sev, opts.Frameworks),
	}
}

func isPrivateHostname(host string) bool {
	private := []string{"private", "db.", ".internal", "10.", "172.", "192.168."}
	for _, p := range private {
		if strings.Contains(host, p) {
			return true
		}
	}
	return false
}

func (d *DigitalOceanAuditor) get(ctx context.Context, path string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.digitalocean.com"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+d.token)
	req.Header.Set("Content-Type", "application/json")

	hc := &http.Client{Timeout: 20 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("GET %s: HTTP %d — %s", path, resp.StatusCode, string(body))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (d *DigitalOceanAuditor) errCheck(id, title string, err error, sev db.Severity, opts audit.AuditOptions) audit.AuditCheck {
	return audit.AuditCheck{
		ID: id, Title: title,
		Passed: false, Severity: sev, Category: db.CategoryNetwork,
		Evidence: fmt.Sprintf("Check failed: %v", err),
		Controls: d.mapper.Map(db.CategoryNetwork, sev, opts.Frameworks),
	}
}
