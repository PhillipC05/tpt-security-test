package importer

import (
	"bufio"
	"encoding/json"
	"os"
	"strconv"
	"strings"

	"github.com/tpt-security/tpt/internal/db"
)

func marshalControls(controls []db.ControlMapping) (string, error) {
	b, err := json.Marshal(controls)
	return string(b), err
}

func cvssFromSeverityVal(s db.Severity) float64 {
	switch s {
	case db.SeverityCritical:
		return 9.0
	case db.SeverityHigh:
		return 7.5
	case db.SeverityMedium:
		return 5.0
	case db.SeverityLow:
		return 2.5
	default:
		return 0.0
	}
}

func parseCVSS(s string) float64 {
	v, _ := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return v
}

// guessCategory infers a finding category from the service name or port string.
func guessCategory(svcName, port string) db.Category {
	svc := strings.ToLower(svcName)
	p := strings.ToLower(port)

	switch {
	case strings.Contains(svc, "ssl") || strings.Contains(svc, "tls") || strings.Contains(p, "443"):
		return db.CategoryCrypto
	case strings.Contains(svc, "http") || strings.Contains(p, "80") || strings.Contains(p, "8080"):
		return db.CategoryWeb
	case strings.Contains(svc, "api") || strings.Contains(p, "8443"):
		return db.CategoryAPI
	}
	return db.CategoryNetwork
}

// probeXMLKind reads the first few hundred bytes to detect Burp vs OpenVAS XML.
func probeXMLKind(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 4096)
	lines := 0
	for scanner.Scan() && lines < 10 {
		line := strings.ToLower(scanner.Text())
		if strings.Contains(line, "<issues") {
			return "burp", nil
		}
		if strings.Contains(line, "<report") && (strings.Contains(line, "gvmd") || strings.Contains(line, "openvas")) {
			return "openvas", nil
		}
		if strings.Contains(line, "<results>") || strings.Contains(line, "<result ") {
			return "openvas", nil
		}
		lines++
	}
	return "unknown", nil
}
