package cloud

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/tpt-security/tpt/internal/audit"
	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// WasabiAuditor audits Wasabi object storage via the S3-compatible API.
type WasabiAuditor struct {
	accessKey string
	secretKey string
	region    string
	mapper    *mapping.Mapper
}

func NewWasabiAuditor(accessKey, secretKey, region string, mapper *mapping.Mapper) *WasabiAuditor {
	if region == "" {
		region = "us-east-1"
	}
	return &WasabiAuditor{accessKey: accessKey, secretKey: secretKey, region: region, mapper: mapper}
}

func (w *WasabiAuditor) Provider() string { return "wasabi" }

func (w *WasabiAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	buckets, err := w.listBuckets(ctx)
	if err != nil {
		return nil, fmt.Errorf("wasabi: list buckets: %w", err)
	}

	var checks []audit.AuditCheck
	checks = append(checks, w.checkPublicBuckets(ctx, buckets, opts))
	return checks, nil
}

type wasabiBucket struct {
	Name         string
	CreationDate time.Time
}

type wasabiListBucketsResult struct {
	XMLName xml.Name `xml:"ListAllMyBucketsResult"`
	Buckets []struct {
		Name         string    `xml:"Name"`
		CreationDate time.Time `xml:"CreationDate"`
	} `xml:"Buckets>Bucket"`
}

func (w *WasabiAuditor) listBuckets(ctx context.Context) ([]wasabiBucket, error) {
	endpoint := fmt.Sprintf("https://s3.%s.wasabisys.com/", w.region)
	resp, err := w.signedGet(ctx, endpoint, "/")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	var result wasabiListBucketsResult
	if err := xml.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("parse bucket list: %w", err)
	}

	buckets := make([]wasabiBucket, len(result.Buckets))
	for i, b := range result.Buckets {
		buckets[i] = wasabiBucket{Name: b.Name, CreationDate: b.CreationDate}
	}
	return buckets, nil
}

type wasabiACLResult struct {
	XMLName xml.Name `xml:"AccessControlPolicy"`
	Grants  []struct {
		Grantee struct {
			URI string `xml:"URI"`
		} `xml:"Grantee"`
		Permission string `xml:"Permission"`
	} `xml:"AccessControlList>Grant"`
}

func (w *WasabiAuditor) checkPublicBuckets(ctx context.Context, buckets []wasabiBucket, opts audit.AuditOptions) audit.AuditCheck {
	sev := db.SeverityHigh

	var publicBuckets []string
	for _, bucket := range buckets {
		endpoint := fmt.Sprintf("https://s3.%s.wasabisys.com/", w.region)
		resp, err := w.signedGet(ctx, endpoint, fmt.Sprintf("/%s?acl", bucket.Name))
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		var acl wasabiACLResult
		if err := xml.Unmarshal(body, &acl); err != nil {
			continue
		}
		for _, grant := range acl.Grants {
			if strings.Contains(grant.Grantee.URI, "AllUsers") || strings.Contains(grant.Grantee.URI, "AuthenticatedUsers") {
				publicBuckets = append(publicBuckets, fmt.Sprintf("%s (grant: %s to %s)", bucket.Name, grant.Permission, grant.Grantee.URI))
				break
			}
		}
	}

	passed := len(publicBuckets) == 0
	evidence := fmt.Sprintf("Checked ACLs for %d bucket(s).", len(buckets))
	if len(publicBuckets) > 0 {
		evidence += "\nPublicly accessible buckets:\n" + strings.Join(publicBuckets, "\n")
	}

	return audit.AuditCheck{
		ID: "wasabi-public-buckets", Title: "No Public Wasabi Buckets",
		Description: "Wasabi buckets should not grant access to AllUsers or AuthenticatedUsers",
		Passed: passed, Severity: sev, Category: db.CategoryConfig,
		Evidence: evidence,
		Controls: w.mapper.Map(db.CategoryConfig, sev, opts.Frameworks),
	}
}

// signedGet performs an AWS Signature Version 4 signed GET request against Wasabi.
func (w *WasabiAuditor) signedGet(ctx context.Context, endpoint, path string) (*http.Response, error) {
	now := time.Now().UTC()
	dateStr := now.Format("20060102")
	datetimeStr := now.Format("20060102T150405Z")

	url := endpoint + strings.TrimPrefix(path, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("x-amz-date", datetimeStr)
	req.Header.Set("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
	req.Header.Set("host", req.URL.Host)

	// Canonical request
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := fmt.Sprintf("GET\n%s\n%s\nhost:%s\nx-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nx-amz-date:%s\n\n%s\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		req.URL.Path, req.URL.RawQuery, req.URL.Host, datetimeStr, signedHeaders)

	credentialScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStr, w.region)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s",
		datetimeStr, credentialScope, hexSHA256([]byte(canonicalRequest)))

	signingKey := hmacSHA256(hmacSHA256(hmacSHA256(hmacSHA256(
		[]byte("AWS4"+w.secretKey), []byte(dateStr)),
		[]byte(w.region)), []byte("s3")), []byte("aws4_request"))
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s,SignedHeaders=%s,Signature=%s",
		w.accessKey, credentialScope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)

	hc := &http.Client{Timeout: 20 * time.Second}
	return hc.Do(req)
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func hexSHA256(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
