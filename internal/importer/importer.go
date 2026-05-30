package importer

import (
	"fmt"
	"strings"

	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// Import parses a scan export file and returns normalized findings.
// Supported formats are detected by file extension: .nessus, .xml (Burp or OpenVAS).
func Import(path string, mapper *mapping.Mapper, frameworks []string) ([]db.Finding, string, error) {
	lower := strings.ToLower(path)

	switch {
	case strings.HasSuffix(lower, ".nessus"):
		findings, err := ParseNessus(path, mapper, frameworks)
		return findings, "nessus", err

	case strings.HasSuffix(lower, ".xml"):
		// Probe the file to determine whether it's Burp or OpenVAS.
		kind, err := probeXMLKind(path)
		if err != nil {
			return nil, "", err
		}
		switch kind {
		case "burp":
			findings, err := ParseBurp(path, mapper, frameworks)
			return findings, "burp", err
		case "openvas":
			findings, err := ParseOpenVAS(path, mapper, frameworks)
			return findings, "openvas", err
		default:
			return nil, "", fmt.Errorf("unrecognised XML format in %s", path)
		}

	default:
		return nil, "", fmt.Errorf("unsupported file type: %s (supported: .nessus, .xml)", path)
	}
}
