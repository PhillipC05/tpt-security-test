package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// ZAPScanner calls a running OWASP ZAP instance via its REST API.
type ZAPScanner struct {
	ZAPURL string // e.g. "http://localhost:8080"
	APIKey string
	mapper *mapping.Mapper
}

func NewZAPScanner(zapURL, apiKey string, mapper *mapping.Mapper) *ZAPScanner {
	if zapURL == "" {
		zapURL = "http://localhost:8080"
	}
	return &ZAPScanner{ZAPURL: zapURL, APIKey: apiKey, mapper: mapper}
}

func (z *ZAPScanner) Name() string { return "zap" }

func (z *ZAPScanner) IsAvailable(ctx context.Context) bool {
	resp, err := http.Get(z.ZAPURL + "/JSON/core/view/version/")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == 200
}

func (z *ZAPScanner) Scan(ctx context.Context, target ScanTarget, opts ScanOptions) ([]db.Finding, error) {
	targetURL := buildURL(target)

	if err := z.spider(ctx, targetURL); err != nil {
		return nil, fmt.Errorf("zap spider: %w", err)
	}

	alerts, err := z.fetchAlerts(targetURL)
	if err != nil {
		return nil, fmt.Errorf("zap fetch alerts: %w", err)
	}

	var findings []db.Finding
	for _, a := range alerts {
		f := z.alertToFinding(a, opts.Frameworks)
		findings = append(findings, f)
	}
	return findings, nil
}

func (z *ZAPScanner) spider(ctx context.Context, targetURL string) error {
	scanID, err := z.zapAction("spider/action/scan", map[string]string{"url": targetURL})
	if err != nil {
		return err
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
		status, err := z.zapView("spider/view/status", map[string]string{"scanId": scanID})
		if err != nil {
			return err
		}
		pct, _ := strconv.Atoi(status["status"].(string))
		if pct >= 100 {
			return nil
		}
	}
}

func (z *ZAPScanner) fetchAlerts(baseURL string) ([]zapAlert, error) {
	params := map[string]string{"baseurl": baseURL, "start": "0", "count": "5000"}
	data, err := z.zapView("core/view/alerts", params)
	if err != nil {
		return nil, err
	}

	raw, ok := data["alerts"]
	if !ok {
		return nil, nil
	}
	b, _ := json.Marshal(raw)
	var alerts []zapAlert
	json.Unmarshal(b, &alerts)
	return alerts, nil
}

func (z *ZAPScanner) zapAction(path string, params map[string]string) (string, error) {
	resp, err := z.zapCall("JSON/"+path+"/", params)
	if err != nil {
		return "", err
	}
	id, _ := resp["scan"].(string)
	return id, nil
}

func (z *ZAPScanner) zapView(path string, params map[string]string) (map[string]interface{}, error) {
	return z.zapCall("JSON/"+path+"/", params)
}

func (z *ZAPScanner) zapCall(path string, params map[string]string) (map[string]interface{}, error) {
	u, _ := url.Parse(z.ZAPURL + "/" + path)
	q := u.Query()
	if z.APIKey != "" {
		q.Set("apikey", z.APIKey)
	}
	for k, v := range params {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()

	resp, err := http.Get(u.String())
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("zap response: %w", err)
	}
	return result, nil
}

type zapAlert struct {
	Alert      string `json:"alert"`
	RiskCode   string `json:"riskcode"`
	Confidence string `json:"confidence"`
	Desc       string `json:"description"`
	URL        string `json:"url"`
	Solution   string `json:"solution"`
	CWEID      string `json:"cweid"`
	Evidence   string `json:"evidence"`
	Reference  string `json:"reference"`
}

func (z *ZAPScanner) alertToFinding(a zapAlert, frameworks []string) db.Finding {
	severity := zapRiskToSeverity(a.RiskCode)
	category := zapCategoryFromCWE(a.CWEID)
	controls := z.mapper.Map(category, severity, frameworks)
	controlsJSON, _ := json.Marshal(controls)

	evidence := fmt.Sprintf("URL: %s\nCWE: %s\nConfidence: %s", a.URL, a.CWEID, a.Confidence)
	if a.Evidence != "" {
		evidence += "\nEvidence: " + a.Evidence
	}

	return db.Finding{
		ID:            fmt.Sprintf("zap-%s-%d", strings.ReplaceAll(a.Alert, " ", "-"), time.Now().UnixNano()),
		Title:         a.Alert,
		Severity:      severity,
		CVSS:          cvssFromSeverity(severity),
		AffectedAsset: a.URL,
		Category:      category,
		Evidence:      evidence,
		Remediation:   a.Solution,
		Scanner:       "zap",
		Controls:      string(controlsJSON),
		Status:        db.StatusOpen,
		DiscoveredAt:  time.Now(),
	}
}

func zapRiskToSeverity(riskCode string) db.Severity {
	switch riskCode {
	case "3":
		return db.SeverityHigh
	case "2":
		return db.SeverityMedium
	case "1":
		return db.SeverityLow
	default:
		return db.SeverityInfo
	}
}

func zapCategoryFromCWE(cwe string) db.Category {
	// Map common CWE IDs to categories.
	switch cwe {
	case "79", "80", "86", "87": // XSS
		return db.CategoryWeb
	case "89", "564": // SQLi
		return db.CategoryWeb
	case "311", "319", "326", "327": // Crypto
		return db.CategoryCrypto
	case "16", "209", "693": // Config
		return db.CategoryConfig
	}
	return db.CategoryWeb
}
