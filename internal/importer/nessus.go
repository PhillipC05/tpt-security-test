package importer

import (
	"encoding/xml"
	"fmt"
	"os"
	"time"

	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

type nessusReport struct {
	XMLName xml.Name      `xml:"NessusClientData_v2"`
	Reports []nessusBlock `xml:"Report"`
}

type nessusBlock struct {
	Hosts []nessusHost `xml:"ReportHost"`
}

type nessusHost struct {
	Name  string        `xml:"name,attr"`
	Items []nessusItem  `xml:"ReportItem"`
}

type nessusItem struct {
	Port        string `xml:"port,attr"`
	Protocol    string `xml:"protocol,attr"`
	SvcName     string `xml:"svc_name,attr"`
	Severity    int    `xml:"severity,attr"`
	PluginName  string `xml:"pluginName,attr"`
	PluginID    string `xml:"pluginID,attr"`
	Description string `xml:"description"`
	Solution    string `xml:"solution"`
	CVSSBase    string `xml:"cvss_base_score"`
	CVSSv3      string `xml:"cvss3_base_score"`
	CVE         string `xml:"cve"`
	RiskFactor  string `xml:"risk_factor"`
}

// ParseNessus parses a .nessus XML export and returns normalized findings.
func ParseNessus(path string, mapper *mapping.Mapper, frameworks []string) ([]db.Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read nessus file: %w", err)
	}

	var report nessusReport
	if err := xml.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parse nessus xml: %w", err)
	}

	var findings []db.Finding
	for _, block := range report.Reports {
		for _, host := range block.Hosts {
			for i, item := range host.Items {
				if item.Severity == 0 {
					continue // skip informational
				}
				sev := nessusIntToSeverity(item.Severity)
				cat := guessCategory(item.SvcName, item.Port)
				controls := mapper.Map(cat, sev, frameworks)

				cvss := parseCVSS(item.CVSSv3)
				if cvss == 0 {
					cvss = parseCVSS(item.CVSSBase)
				}
				if cvss == 0 {
					cvss = cvssFromSeverityVal(sev)
				}

				asset := host.Name
				if item.Port != "0" {
					asset = fmt.Sprintf("%s:%s/%s", host.Name, item.Port, item.Protocol)
				}

				f := makeNessusFinding(host.Name, i, item, sev, cat, cvss, asset, controls, frameworks)
				findings = append(findings, f)
			}
		}
	}
	return findings, nil
}

func makeNessusFinding(host string, idx int, item nessusItem, sev db.Severity, cat db.Category, cvss float64, asset string, controls []db.ControlMapping, frameworks []string) db.Finding {
	import_json, _ := marshalControls(controls)
	return db.Finding{
		ID:            fmt.Sprintf("nessus-%s-%s-%d", host, item.PluginID, time.Now().UnixNano()+int64(idx)),
		Title:         item.PluginName,
		Severity:      sev,
		CVSS:          cvss,
		CVE:           item.CVE,
		AffectedAsset: asset,
		Category:      cat,
		Evidence:      item.Description,
		Remediation:   item.Solution,
		Scanner:       "nessus",
		Controls:      import_json,
		Status:        db.StatusOpen,
		DiscoveredAt:  time.Now(),
	}
}

func nessusIntToSeverity(n int) db.Severity {
	switch n {
	case 4:
		return db.SeverityCritical
	case 3:
		return db.SeverityHigh
	case 2:
		return db.SeverityMedium
	case 1:
		return db.SeverityLow
	default:
		return db.SeverityInfo
	}
}
