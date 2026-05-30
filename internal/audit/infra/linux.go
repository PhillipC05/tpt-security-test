package infra

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tpt-security/tpt/internal/audit"
	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// LinuxAuditor connects to a Linux server via SSH and runs CIS-aligned hardening checks.
type LinuxAuditor struct {
	host     string // host:port
	user     string
	keyPath  string
	password string
	mapper   *mapping.Mapper
}

func NewLinuxAuditor(host, user, keyPath, password string, mapper *mapping.Mapper) *LinuxAuditor {
	if !strings.Contains(host, ":") {
		host = host + ":22"
	}
	return &LinuxAuditor{host: host, user: user, keyPath: keyPath, password: password, mapper: mapper}
}

func (l *LinuxAuditor) Provider() string { return "linux" }

func (l *LinuxAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	client, err := l.connect()
	if err != nil {
		return nil, fmt.Errorf("ssh connect to %s: %w", l.host, err)
	}
	defer client.Close()

	var checks []audit.AuditCheck
	for _, fn := range []func(*ssh.Client, audit.AuditOptions) audit.AuditCheck{
		l.checkSSHConfig,
		l.checkSysctl,
		l.checkFirewall,
		l.checkUnattendedUpgrades,
		l.checkFail2ban,
		l.checkWorldWritableEtc,
	} {
		checks = append(checks, fn(client, opts))
	}
	return checks, nil
}

func (l *LinuxAuditor) connect() (*ssh.Client, error) {
	var authMethods []ssh.AuthMethod

	if l.keyPath != "" {
		key, err := os.ReadFile(l.keyPath)
		if err != nil {
			return nil, fmt.Errorf("read key %s: %w", l.keyPath, err)
		}
		signer, err := ssh.ParsePrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("parse key: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}
	if l.password != "" {
		authMethods = append(authMethods, ssh.Password(l.password))
	}

	cfg := &ssh.ClientConfig{
		User:            l.user,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec — audit tool, known host
		Timeout:         15 * time.Second,
	}
	return ssh.Dial("tcp", l.host, cfg)
}

func (l *LinuxAuditor) run(client *ssh.Client, cmd string) string {
	session, err := client.NewSession()
	if err != nil {
		return ""
	}
	defer session.Close()
	out, _ := session.Output(cmd)
	return strings.TrimSpace(string(out))
}

func (l *LinuxAuditor) checkSSHConfig(client *ssh.Client, opts audit.AuditOptions) audit.AuditCheck {
	cfg := l.run(client, "grep -E '^(PermitRootLogin|PasswordAuthentication|Protocol)' /etc/ssh/sshd_config 2>/dev/null")

	permitRoot := !strings.Contains(cfg, "PermitRootLogin no")
	passwordAuth := !strings.Contains(strings.ToLower(cfg), "passwordauthentication no")

	passed := !permitRoot && !passwordAuth
	sev := db.SeverityHigh
	evidence := fmt.Sprintf("sshd_config relevant lines:\n%s", cfg)
	if cfg == "" {
		evidence = "Could not read /etc/ssh/sshd_config"
		passed = false
	}
	if permitRoot {
		evidence += "\n⚠ PermitRootLogin is not set to 'no'"
	}
	if passwordAuth {
		evidence += "\n⚠ PasswordAuthentication is not set to 'no'"
	}

	return audit.AuditCheck{
		ID:       "linux-ssh-config",
		Title:    "SSH Server Hardening",
		Description: "PermitRootLogin=no and PasswordAuthentication=no should be set in sshd_config",
		Passed:   passed,
		Severity: sev,
		Category: db.CategoryInfrastructure,
		Evidence: evidence,
		Controls: l.mapper.Map(db.CategoryInfrastructure, sev, opts.Frameworks),
	}
}

func (l *LinuxAuditor) checkSysctl(client *ssh.Client, opts audit.AuditOptions) audit.AuditCheck {
	checks := map[string]string{
		"net.ipv4.ip_forward":                 "0",
		"net.ipv4.conf.all.accept_redirects":  "0",
		"net.ipv4.conf.all.send_redirects":    "0",
		"kernel.dmesg_restrict":               "1",
	}

	var failures []string
	for key, want := range checks {
		val := l.run(client, fmt.Sprintf("sysctl -n %s 2>/dev/null", key))
		if strings.TrimSpace(val) != want {
			failures = append(failures, fmt.Sprintf("%s = %q (expected %q)", key, val, want))
		}
	}

	passed := len(failures) == 0
	sev := db.SeverityMedium
	evidence := "sysctl hardening check"
	if len(failures) > 0 {
		evidence = "Insecure sysctl values found:\n" + strings.Join(failures, "\n")
	} else {
		evidence = "All checked sysctl values are correctly hardened."
	}

	return audit.AuditCheck{
		ID:       "linux-sysctl",
		Title:    "Kernel sysctl Hardening",
		Description: "Key sysctl parameters should be set to prevent IP forwarding and ICMP redirect attacks",
		Passed:   passed,
		Severity: sev,
		Category: db.CategoryInfrastructure,
		Evidence: evidence,
		Controls: l.mapper.Map(db.CategoryInfrastructure, sev, opts.Frameworks),
	}
}

func (l *LinuxAuditor) checkFirewall(client *ssh.Client, opts audit.AuditOptions) audit.AuditCheck {
	ufwStatus := l.run(client, "ufw status 2>/dev/null | head -1")
	iptables := l.run(client, "iptables -L INPUT -n 2>/dev/null | wc -l")
	firewalld := l.run(client, "firewall-cmd --state 2>/dev/null")

	active := strings.Contains(ufwStatus, "active") ||
		(iptables != "" && iptables != "0" && iptables != "1" && iptables != "2") ||
		strings.Contains(firewalld, "running")

	sev := db.SeverityHigh
	evidence := fmt.Sprintf("ufw: %s | iptables INPUT rules: %s | firewalld: %s", ufwStatus, iptables, firewalld)

	return audit.AuditCheck{
		ID:       "linux-firewall",
		Title:    "Host Firewall Active",
		Description: "A host-based firewall (ufw, iptables, or firewalld) should be active and configured",
		Passed:   active,
		Severity: sev,
		Category: db.CategoryInfrastructure,
		Evidence: evidence,
		Controls: l.mapper.Map(db.CategoryInfrastructure, sev, opts.Frameworks),
	}
}

func (l *LinuxAuditor) checkUnattendedUpgrades(client *ssh.Client, opts audit.AuditOptions) audit.AuditCheck {
	// Debian/Ubuntu
	dpkg := l.run(client, "dpkg -l unattended-upgrades 2>/dev/null | grep '^ii'")
	// RHEL/CentOS/Fedora
	dnf := l.run(client, "rpm -q dnf-automatic 2>/dev/null")
	yum := l.run(client, "rpm -q yum-cron 2>/dev/null")

	installed := dpkg != "" || (!strings.Contains(dnf, "not installed") && dnf != "") ||
		(!strings.Contains(yum, "not installed") && yum != "")

	sev := db.SeverityMedium
	evidence := fmt.Sprintf("unattended-upgrades: %q | dnf-automatic: %q | yum-cron: %q",
		dpkg != "", dnf != "", yum != "")

	return audit.AuditCheck{
		ID:       "linux-auto-updates",
		Title:    "Automatic Security Updates Enabled",
		Description: "unattended-upgrades (Debian/Ubuntu) or dnf-automatic/yum-cron (RHEL) should be installed",
		Passed:   installed,
		Severity: sev,
		Category: db.CategoryInfrastructure,
		Evidence: evidence,
		Controls: l.mapper.Map(db.CategoryInfrastructure, sev, opts.Frameworks),
	}
}

func (l *LinuxAuditor) checkFail2ban(client *ssh.Client, opts audit.AuditOptions) audit.AuditCheck {
	f2b := l.run(client, "systemctl is-active fail2ban 2>/dev/null")
	sshguard := l.run(client, "systemctl is-active sshguard 2>/dev/null")

	active := f2b == "active" || sshguard == "active"
	sev := db.SeverityMedium
	evidence := fmt.Sprintf("fail2ban: %s | sshguard: %s", f2b, sshguard)

	return audit.AuditCheck{
		ID:       "linux-fail2ban",
		Title:    "Brute Force Protection Active (fail2ban / sshguard)",
		Description: "fail2ban or sshguard should be active to block repeated authentication failures",
		Passed:   active,
		Severity: sev,
		Category: db.CategoryInfrastructure,
		Evidence: evidence,
		Controls: l.mapper.Map(db.CategoryInfrastructure, sev, opts.Frameworks),
	}
}

func (l *LinuxAuditor) checkWorldWritableEtc(client *ssh.Client, opts audit.AuditOptions) audit.AuditCheck {
	files := l.run(client, "find /etc -maxdepth 2 -perm -o+w -type f 2>/dev/null | head -20")

	passed := files == ""
	sev := db.SeverityHigh
	evidence := "No world-writable files found in /etc."
	if files != "" {
		evidence = "World-writable files found in /etc:\n" + files
	}

	return audit.AuditCheck{
		ID:       "linux-world-writable-etc",
		Title:    "No World-Writable Files in /etc",
		Description: "Configuration files in /etc should not be writable by all users",
		Passed:   passed,
		Severity: sev,
		Category: db.CategoryInfrastructure,
		Evidence: evidence,
		Controls: l.mapper.Map(db.CategoryInfrastructure, sev, opts.Frameworks),
	}
}

// Ensure net is used (imported for future use if needed — keep import tidy)
var _ = net.JoinHostPort
