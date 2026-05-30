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

// HetznerAuditor audits a Hetzner Cloud project via the API.
type HetznerAuditor struct {
	token  string
	mapper *mapping.Mapper
}

func NewHetznerAuditor(token string, mapper *mapping.Mapper) *HetznerAuditor {
	return &HetznerAuditor{token: token, mapper: mapper}
}

func (h *HetznerAuditor) Provider() string { return "hetzner" }

func (h *HetznerAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck
	checks = append(checks, h.checkServerFirewalls(ctx, opts))
	checks = append(checks, h.checkPrivateNetworks(ctx, opts))
	checks = append(checks, h.checkSSHKeyAge(ctx, opts))
	checks = append(checks, h.checkServerBackups(ctx, opts))
	return checks, nil
}

func (h *HetznerAuditor) checkServerFirewalls(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityHigh

	var serversResp struct {
		Servers []struct {
			ID   int    `json:"id"`
			Name string `json:"name"`
			PublicNet struct {
				IPv4 struct{ IP string `json:"ip"` } `json:"ipv4"`
			} `json:"public_net"`
		} `json:"servers"`
	}
	if err := h.get(ctx, "/v1/servers?per_page=50", &serversResp); err != nil {
		return h.errCheck("hetzner-firewalls", "Server Firewall Coverage", err, sev, opts)
	}

	var fwResp struct {
		Firewalls []struct {
			AppliedTo []struct {
				Server struct{ ID int `json:"id"` } `json:"server"`
			} `json:"applied_to"`
		} `json:"firewalls"`
	}
	h.get(ctx, "/v1/firewalls?per_page=50", &fwResp)

	coveredIDs := map[int]bool{}
	for _, fw := range fwResp.Firewalls {
		for _, target := range fw.AppliedTo {
			coveredIDs[target.Server.ID] = true
		}
	}

	var unprotected []string
	for _, s := range serversResp.Servers {
		if !coveredIDs[s.ID] {
			unprotected = append(unprotected, fmt.Sprintf("%s (id: %d, ip: %s)", s.Name, s.ID, s.PublicNet.IPv4.IP))
		}
	}

	passed := len(unprotected) == 0
	evidence := fmt.Sprintf("Checked %d server(s).", len(serversResp.Servers))
	if len(unprotected) > 0 {
		evidence += "\nServers without a Firewall:\n" + strings.Join(unprotected, "\n")
	}

	return audit.AuditCheck{
		ID: "hetzner-firewalls", Title: "All Servers Have a Firewall Applied",
		Description: "Every Hetzner Cloud server should have a Firewall applied",
		Passed: passed, Severity: sev, Category: db.CategoryNetwork,
		Evidence: evidence,
		Controls: h.mapper.Map(db.CategoryNetwork, sev, opts.Frameworks),
	}
}

func (h *HetznerAuditor) checkPrivateNetworks(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityMedium

	var serversResp struct {
		Servers []struct {
			Name        string        `json:"name"`
			PrivateNet  []interface{} `json:"private_net"`
		} `json:"servers"`
	}
	if err := h.get(ctx, "/v1/servers?per_page=50", &serversResp); err != nil {
		return h.errCheck("hetzner-private-net", "Private Network Usage", err, sev, opts)
	}

	var noPrivateNet []string
	for _, s := range serversResp.Servers {
		if len(s.PrivateNet) == 0 {
			noPrivateNet = append(noPrivateNet, s.Name)
		}
	}

	passed := len(noPrivateNet) == 0
	evidence := fmt.Sprintf("Checked %d server(s) for private network attachment.", len(serversResp.Servers))
	if len(noPrivateNet) > 0 {
		evidence += "\nServers not in any private network:\n" + strings.Join(noPrivateNet, "\n")
	}

	return audit.AuditCheck{
		ID: "hetzner-private-net", Title: "Servers Use Private Networking",
		Description: "Servers should communicate via private networks rather than public IPs",
		Passed: passed, Severity: sev, Category: db.CategoryNetwork,
		Evidence: evidence,
		Controls: h.mapper.Map(db.CategoryNetwork, sev, opts.Frameworks),
	}
}

func (h *HetznerAuditor) checkSSHKeyAge(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityMedium

	var keysResp struct {
		SSHKeys []struct {
			Name    string    `json:"name"`
			Created time.Time `json:"created"`
		} `json:"ssh_keys"`
	}
	if err := h.get(ctx, "/v1/ssh_keys?per_page=50", &keysResp); err != nil {
		return h.errCheck("hetzner-ssh-key-age", "SSH Key Age", err, sev, opts)
	}

	var old []string
	threshold := time.Now().AddDate(-1, 0, 0)
	for _, k := range keysResp.SSHKeys {
		if k.Created.Before(threshold) {
			old = append(old, fmt.Sprintf("%s (created: %s)", k.Name, k.Created.Format("2006-01-02")))
		}
	}

	passed := len(old) == 0
	evidence := fmt.Sprintf("Checked %d SSH key(s) for age >365 days.", len(keysResp.SSHKeys))
	if len(old) > 0 {
		evidence += "\nOld SSH keys:\n" + strings.Join(old, "\n")
	}

	return audit.AuditCheck{
		ID: "hetzner-ssh-key-age", Title: "SSH Keys Not Older Than 365 Days",
		Description: "SSH keys older than one year should be rotated",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: h.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (h *HetznerAuditor) checkServerBackups(ctx context.Context, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityMedium

	var serversResp struct {
		Servers []struct {
			Name              string `json:"name"`
			BackupWindow      string `json:"backup_window"`
		} `json:"servers"`
	}
	if err := h.get(ctx, "/v1/servers?per_page=50", &serversResp); err != nil {
		return h.errCheck("hetzner-backups", "Server Backup Configuration", err, sev, opts)
	}

	var noBackup []string
	for _, s := range serversResp.Servers {
		if s.BackupWindow == "" {
			noBackup = append(noBackup, s.Name)
		}
	}

	passed := len(noBackup) == 0
	evidence := fmt.Sprintf("Checked %d server(s) for backup configuration.", len(serversResp.Servers))
	if len(noBackup) > 0 {
		evidence += "\nServers with backups disabled:\n" + strings.Join(noBackup, "\n")
	}

	return audit.AuditCheck{
		ID: "hetzner-backups", Title: "Server Backups Enabled",
		Description: "All production servers should have automated backups enabled",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: h.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

func (h *HetznerAuditor) get(ctx context.Context, path string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.hetzner.cloud"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+h.token)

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

func (h *HetznerAuditor) errCheck(id, title string, err error, sev db.Severity, opts audit.AuditOptions) audit.AuditCheck {
	return audit.AuditCheck{
		ID: id, Title: title,
		Passed: false, Severity: sev, Category: db.CategoryNetwork,
		Evidence: fmt.Sprintf("Check failed: %v", err),
		Controls: h.mapper.Map(db.CategoryNetwork, sev, opts.Frameworks),
	}
}
