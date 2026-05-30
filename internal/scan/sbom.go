package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"time"

	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// SBOMScanner generates a Software Bill of Materials using syft and surfaces
// any license or supply-chain findings.
// syft must be installed: https://github.com/anchore/syft
type SBOMScanner struct {
	mapper *mapping.Mapper
}

func NewSBOMScanner(mapper *mapping.Mapper) *SBOMScanner {
	return &SBOMScanner{mapper: mapper}
}

func (s *SBOMScanner) Name() string { return "syft" }

func (s *SBOMScanner) IsAvailable(ctx context.Context) bool {
	return exec.CommandContext(ctx, "syft", "version").Run() == nil
}

// syftCycloneDX is a minimal representation of the CycloneDX JSON output from syft.
type syftCycloneDX struct {
	Metadata struct {
		Component struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"component"`
	} `json:"metadata"`
	Components []syftComponent `json:"components"`
}

type syftComponent struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Type     string `json:"type"` // library, framework, container, etc.
	Licenses []struct {
		Expression string `json:"expression"`
	} `json:"licenses"`
}

// restrictiveLicenses lists licenses that may require legal review before use.
var restrictiveLicenses = map[string]bool{
	"GPL-2.0":         true,
	"GPL-3.0":         true,
	"AGPL-3.0":        true,
	"LGPL-2.0":        true,
	"LGPL-2.1":        true,
	"LGPL-3.0":        true,
	"SSPL-1.0":        true,
	"Commons Clause":  true,
	"BUSL-1.1":        true,
}

func (s *SBOMScanner) Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error) {
	dir := target.Host
	if dir == "" {
		dir = "."
	}

	out, err := exec.CommandContext(ctx, "syft", dir, "-o", "cyclonedx-json").Output()
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("syft: %w", err)
	}

	var bom syftCycloneDX
	if err := json.Unmarshal(out, &bom); err != nil {
		return nil, fmt.Errorf("syft parse: %w", err)
	}

	var findings []db.Finding

	// Surface components with no license (supply chain risk) or restrictive licenses.
	for i := range bom.Components {
		comp := &bom.Components[i]

		if len(comp.Licenses) == 0 {
			findings = append(findings, s.noLicenseFinding(comp, opts.Frameworks))
			continue
		}
		for _, lic := range comp.Licenses {
			if restrictiveLicenses[lic.Expression] {
				findings = append(findings, s.restrictiveLicenseFinding(comp, lic.Expression, opts.Frameworks))
				break
			}
		}
	}

	// Always emit one informational SBOM summary finding so auditors can see
	// that a full inventory was produced.
	findings = append(findings, s.sbomSummaryFinding(len(bom.Components), dir, opts.Frameworks))

	return findings, nil
}

func (s *SBOMScanner) noLicenseFinding(comp *syftComponent, frameworks []string) db.Finding {
	severity := db.SeverityLow
	category := db.CategoryDependency
	controls := s.mapper.Map(category, severity, frameworks)
	controlsJSON, _ := json.Marshal(controls)

	return db.Finding{
		ID:            fmt.Sprintf("syft-nolicense-%s-%d", comp.Name, time.Now().UnixNano()),
		Title:         fmt.Sprintf("Dependency with no license: %s %s", comp.Name, comp.Version),
		Severity:      severity,
		CVSS:          cvssFromSeverity(severity),
		AffectedAsset: fmt.Sprintf("%s@%s", comp.Name, comp.Version),
		Category:      category,
		Evidence:      fmt.Sprintf("Component %s %s (%s) has no declared license. Review before distribution.", comp.Name, comp.Version, comp.Type),
		Scanner:       "syft",
		Controls:      string(controlsJSON),
		Status:        db.StatusOpen,
		DiscoveredAt:  time.Now(),
	}
}

func (s *SBOMScanner) restrictiveLicenseFinding(comp *syftComponent, license string, frameworks []string) db.Finding {
	severity := db.SeverityMedium
	category := db.CategoryDependency
	controls := s.mapper.Map(category, severity, frameworks)
	controlsJSON, _ := json.Marshal(controls)

	return db.Finding{
		ID:            fmt.Sprintf("syft-license-%s-%d", comp.Name, time.Now().UnixNano()),
		Title:         fmt.Sprintf("Restrictive license dependency: %s %s (%s)", comp.Name, comp.Version, license),
		Severity:      severity,
		CVSS:          cvssFromSeverity(severity),
		AffectedAsset: fmt.Sprintf("%s@%s", comp.Name, comp.Version),
		Category:      category,
		Evidence:      fmt.Sprintf("Component %s %s uses license %s which may restrict distribution or commercial use. Legal review recommended.", comp.Name, comp.Version, license),
		Scanner:       "syft",
		Controls:      string(controlsJSON),
		Status:        db.StatusOpen,
		DiscoveredAt:  time.Now(),
	}
}

func (s *SBOMScanner) sbomSummaryFinding(count int, path string, frameworks []string) db.Finding {
	category := db.CategoryDependency
	controls := s.mapper.Map(category, db.SeverityInfo, frameworks)
	controlsJSON, _ := json.Marshal(controls)

	return db.Finding{
		ID:            fmt.Sprintf("syft-sbom-summary-%d", time.Now().UnixNano()),
		Title:         fmt.Sprintf("SBOM generated: %d components inventoried", count),
		Severity:      db.SeverityInfo,
		CVSS:          0,
		AffectedAsset: path,
		Category:      category,
		Evidence:      fmt.Sprintf("Software Bill of Materials (CycloneDX) generated for %s. %d components inventoried. SBOM available as audit evidence for supply chain controls.", path, count),
		Scanner:       "syft",
		Controls:      string(controlsJSON),
		Status:        db.StatusOpen,
		DiscoveredAt:  time.Now(),
	}
}
