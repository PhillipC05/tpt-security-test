package mapping

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/tpt-security/tpt/internal/db"
	"gopkg.in/yaml.v3"
)

type mappingRule struct {
	Category string   `yaml:"category"`
	Severity []string `yaml:"severity"`
	Controls []ruleControl `yaml:"controls"`
}

type ruleControl struct {
	ID        string `yaml:"id"`
	Name      string `yaml:"name"`
	Relevance string `yaml:"relevance"`
}

type Mapper struct {
	rules map[string][]mappingRule // keyed by framework name
}

// Load reads all *.yaml files from dir and builds the mapping table.
// dir is typically the "mappings/" directory at the project root.
func Load(dir string) (*Mapper, error) {
	m := &Mapper{rules: make(map[string][]mappingRule)}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read mapping dir %q: %w", dir, err)
	}

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		framework := strings.TrimSuffix(e.Name(), ".yaml")
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", e.Name(), err)
		}
		var rules []mappingRule
		if err := yaml.Unmarshal(data, &rules); err != nil {
			return nil, fmt.Errorf("parse %s: %w", e.Name(), err)
		}
		m.rules[framework] = rules
	}
	return m, nil
}

// Map returns all control mappings for a finding category and severity
// across the requested frameworks.
func (m *Mapper) Map(category db.Category, severity db.Severity, frameworks []string) []db.ControlMapping {
	var out []db.ControlMapping
	for _, fw := range frameworks {
		rules, ok := m.rules[fw]
		if !ok {
			continue
		}
		for _, rule := range rules {
			if rule.Category != string(category) {
				continue
			}
			if !containsSeverity(rule.Severity, severity) {
				continue
			}
			for _, c := range rule.Controls {
				out = append(out, db.ControlMapping{
					Framework:   fw,
					ControlID:   c.ID,
					ControlName: c.Name,
					Relevance:   c.Relevance,
				})
			}
		}
	}
	return out
}

func containsSeverity(severities []string, s db.Severity) bool {
	for _, sv := range severities {
		if sv == string(s) {
			return true
		}
	}
	return false
}
