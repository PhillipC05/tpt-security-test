package importer

import (
	"encoding/xml"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

type openvasReport struct {
	XMLName xml.Name        `xml:"report"`
	Results openvasResults  `xml:"results"`
}

type openvasResults struct {
	Results []openvasResult `xml:"result"`
}

type openvasResult struct {
	ID          string      `xml:"id,attr"`
	Name        string      `xml:"name"`
	Severity    string      `xml:"severity"`
	Threat      string      `xml:"threat"`
	Description string      `xml:"description"`
	Host        openvasHost `xml:"host"`
	Port        string      `xml:"port"`
	NVT         openvasNVT  `xml:"nvt"`
}

type openvasHost struct {
	IP string `xml:"ip"`
}

type openvasNVT struct {
	OID  string `xml:"oid,attr"`
	Name string `xml:"name"`
	CVE  string `xml:"cve"`
}

// ParseOpenVAS parses an OpenVAS/GVM XML results export and returns normalized findings.
func ParseOpenVAS(path string, mapper *mapping.Mapper, frameworks []string) ([]db.Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read openvas file: %w", err)
	}

	var report openvasReport
	if err := xml.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parse openvas xml: %w", err)
	}

	var findings []db.Finding
	for i, r := range report.Results.Results {
		sev := openvasThreatToSeverity(r.Threat)
		if sev == db.SeverityInfo {
			continue
		}
		cvss, _ := strconv.ParseFloat(strings.TrimSpace(r.Severity), 64)
		if cvss == 0 {
			cvss = cvssFromSeverityVal(sev)
		}

		asset := r.Host.IP
		if r.Port != "" && r.Port != "general/tcp" {
			asset = r.Host.IP + ":" + r.Port
		}

		cat := guessCategory("", r.Port)
		controls := mapper.Map(cat, sev, frameworks)
		controlsJSON, _ := marshalControls(controls)

		cve := r.NVT.CVE
		if cve == "NOCVE" {
			cve = ""
		}

		findings = append(findings, db.Finding{
			ID:            fmt.Sprintf("openvas-%s-%d", r.ID, time.Now().UnixNano()+int64(i)),
			Title:         r.Name,
			Severity:      sev,
			CVSS:          cvss,
			CVE:           cve,
			AffectedAsset: asset,
			Category:      cat,
			Evidence:      r.Description,
			Scanner:       "openvas",
			Controls:      controlsJSON,
			Status:        db.StatusOpen,
			DiscoveredAt:  time.Now(),
		})
	}
	return findings, nil
}

func openvasThreatToSeverity(threat string) db.Severity {
	switch strings.ToLower(threat) {
	case "critical":
		return db.SeverityCritical
	case "high":
		return db.SeverityHigh
	case "medium":
		return db.SeverityMedium
	case "low":
		return db.SeverityLow
	default:
		return db.SeverityInfo
	}
}
