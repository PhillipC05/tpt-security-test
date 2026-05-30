// Package cloud contains auditors for cloud providers.
package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/tpt-security/tpt/internal/audit"
	"github.com/tpt-security/tpt/internal/db"
	"github.com/tpt-security/tpt/internal/mapping"
)

// AWSAuditor checks key security controls in an AWS account using the AWS CLI.
// The AWS CLI must be installed and configured (profile, region) before running.
// Checks: root MFA, IAM password policy, CloudTrail, public S3 buckets, security groups.
type AWSAuditor struct {
	profile string
	region  string
	mapper  *mapping.Mapper
}

func NewAWSAuditor(profile, region string, mapper *mapping.Mapper) *AWSAuditor {
	if profile == "" {
		profile = "default"
	}
	if region == "" {
		region = "us-east-1"
	}
	return &AWSAuditor{profile: profile, region: region, mapper: mapper}
}

func (a *AWSAuditor) Provider() string { return "aws" }

func (a *AWSAuditor) Run(ctx context.Context, opts audit.AuditOptions) ([]audit.AuditCheck, error) {
	var checks []audit.AuditCheck

	runners := []func(context.Context, []string) ([]audit.AuditCheck, error){
		a.checkRootMFA,
		a.checkIAMPasswordPolicy,
		a.checkCloudTrail,
		a.checkPublicS3Buckets,
		a.checkOpenSecurityGroups,
	}

	for _, run := range runners {
		c, err := run(ctx, opts.Frameworks)
		if err != nil {
			// Non-fatal: log as a failed check rather than aborting.
			checks = append(checks, audit.AuditCheck{
				ID:       "aws-check-error",
				Title:    "AWS check error",
				Passed:   false,
				Severity: db.SeverityInfo,
				Category: db.CategoryConfig,
				Evidence: err.Error(),
			})
			continue
		}
		checks = append(checks, c...)
	}
	return checks, nil
}

// --- Root MFA ---

func (a *AWSAuditor) checkRootMFA(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	out, err := a.cli(ctx, "iam", "get-account-summary")
	if err != nil {
		return nil, fmt.Errorf("iam get-account-summary: %w", err)
	}

	var result struct {
		SummaryMap struct {
			AccountMFAEnabled int `json:"AccountMFAEnabled"`
		} `json:"SummaryMap"`
	}
	if err := json.Unmarshal(out, &result); err != nil {
		return nil, err
	}

	controls := a.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)
	passed := result.SummaryMap.AccountMFAEnabled == 1
	evidence := "Root account MFA: disabled. This is a critical security risk."
	if passed {
		evidence = "Root account MFA: enabled."
	}

	return []audit.AuditCheck{{
		ID:          "aws-root-mfa",
		Title:       "AWS root account has MFA enabled",
		Description: "IAM root account MFA status",
		Passed:      passed,
		Severity:    db.SeverityCritical,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- IAM Password Policy ---

func (a *AWSAuditor) checkIAMPasswordPolicy(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	out, err := a.cli(ctx, "iam", "get-account-password-policy")
	if err != nil {
		controls := a.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)
		return []audit.AuditCheck{{
			ID:          "aws-iam-password-policy",
			Title:       "AWS IAM password policy configured",
			Description: "IAM account password policy",
			Passed:      false,
			Severity:    db.SeverityHigh,
			Category:    db.CategoryConfig,
			Evidence:    "No IAM password policy is set for this account.",
			Controls:    controls,
		}}, nil
	}

	var result struct {
		PasswordPolicy struct {
			MinimumPasswordLength  int  `json:"MinimumPasswordLength"`
			RequireUppercaseChars  bool `json:"RequireUppercaseCharacters"`
			RequireLowercaseChars  bool `json:"RequireLowercaseCharacters"`
			RequireNumbers         bool `json:"RequireNumbers"`
			RequireSymbols         bool `json:"RequireSymbols"`
			MaxPasswordAge         int  `json:"MaxPasswordAge"`
			PasswordReusePrevention int `json:"PasswordReusePrevention"`
		} `json:"PasswordPolicy"`
	}
	if err := json.Unmarshal(out, &result); err != nil {
		return nil, err
	}

	p := result.PasswordPolicy
	compliant := p.MinimumPasswordLength >= 8 && p.RequireUppercaseChars && p.RequireLowercaseChars && p.RequireNumbers
	controls := a.mapper.Map(db.CategoryConfig, db.SeverityMedium, frameworks)
	evidence := fmt.Sprintf("Min length: %d, Uppercase: %v, Lowercase: %v, Numbers: %v, Symbols: %v, Max age: %d days, History: %d.",
		p.MinimumPasswordLength, p.RequireUppercaseChars, p.RequireLowercaseChars,
		p.RequireNumbers, p.RequireSymbols, p.MaxPasswordAge, p.PasswordReusePrevention)

	return []audit.AuditCheck{{
		ID:          "aws-iam-password-policy",
		Title:       "AWS IAM password policy meets minimum requirements",
		Description: "IAM account password policy",
		Passed:      compliant,
		Severity:    db.SeverityMedium,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- CloudTrail ---

func (a *AWSAuditor) checkCloudTrail(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	out, err := a.cli(ctx, "cloudtrail", "describe-trails")
	if err != nil {
		return nil, fmt.Errorf("cloudtrail describe-trails: %w", err)
	}

	var result struct {
		TrailList []struct {
			Name                 string `json:"Name"`
			IsMultiRegionTrail   bool   `json:"IsMultiRegionTrail"`
			LogFileValidation    bool   `json:"LogFileValidationEnabled"`
		} `json:"trailList"`
	}
	if err := json.Unmarshal(out, &result); err != nil {
		return nil, err
	}

	controls := a.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)

	hasMultiRegion := false
	for _, t := range result.TrailList {
		if t.IsMultiRegionTrail {
			hasMultiRegion = true
		}
	}

	evidence := fmt.Sprintf("%d CloudTrail trail(s) found. Multi-region trail: %v.", len(result.TrailList), hasMultiRegion)
	if len(result.TrailList) == 0 {
		evidence = "No CloudTrail trails configured. Audit logging is not enabled."
	}

	return []audit.AuditCheck{{
		ID:          "aws-cloudtrail-enabled",
		Title:       "AWS CloudTrail enabled with multi-region logging",
		Description: "CloudTrail audit log coverage",
		Passed:      hasMultiRegion,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Public S3 Buckets ---

func (a *AWSAuditor) checkPublicS3Buckets(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	out, err := a.cli(ctx, "s3api", "list-buckets")
	if err != nil {
		return nil, fmt.Errorf("s3api list-buckets: %w", err)
	}

	var bucketList struct {
		Buckets []struct {
			Name string `json:"Name"`
		} `json:"Buckets"`
	}
	if err := json.Unmarshal(out, &bucketList); err != nil {
		return nil, err
	}

	controls := a.mapper.Map(db.CategoryConfig, db.SeverityHigh, frameworks)
	var publicBuckets []string

	for _, b := range bucketList.Buckets {
		aclOut, err := a.cli(ctx, "s3api", "get-bucket-acl", "--bucket", b.Name)
		if err != nil {
			continue
		}
		if strings.Contains(string(aclOut), "http://acs.amazonaws.com/groups/global/AllUsers") {
			publicBuckets = append(publicBuckets, b.Name)
		}
	}

	passed := len(publicBuckets) == 0
	evidence := fmt.Sprintf("Checked %d S3 buckets. Public (AllUsers ACL): %d.", len(bucketList.Buckets), len(publicBuckets))
	if !passed {
		evidence += fmt.Sprintf("\nPublic buckets: %v", publicBuckets)
	}

	return []audit.AuditCheck{{
		ID:          "aws-s3-public-buckets",
		Title:       "No S3 buckets with public (AllUsers) ACL",
		Description: "S3 bucket public access review",
		Passed:      passed,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryConfig,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- Unrestricted Security Groups ---

func (a *AWSAuditor) checkOpenSecurityGroups(ctx context.Context, frameworks []string) ([]audit.AuditCheck, error) {
	out, err := a.cli(ctx, "ec2", "describe-security-groups")
	if err != nil {
		return nil, fmt.Errorf("ec2 describe-security-groups: %w", err)
	}

	var result struct {
		SecurityGroups []struct {
			GroupID     string `json:"GroupId"`
			GroupName   string `json:"GroupName"`
			IpPermissions []struct {
				FromPort   int    `json:"FromPort"`
				IpProtocol string `json:"IpProtocol"`
				IpRanges   []struct {
					CidrIp string `json:"CidrIp"`
				} `json:"IpRanges"`
			} `json:"IpPermissions"`
		} `json:"SecurityGroups"`
	}
	if err := json.Unmarshal(out, &result); err != nil {
		return nil, err
	}

	controls := a.mapper.Map(db.CategoryNetwork, db.SeverityHigh, frameworks)
	var openGroups []string
	checkedAt := time.Now()
	_ = checkedAt

	for _, sg := range result.SecurityGroups {
		for _, perm := range sg.IpPermissions {
			for _, r := range perm.IpRanges {
				if r.CidrIp == "0.0.0.0/0" && perm.IpProtocol == "-1" {
					openGroups = append(openGroups, fmt.Sprintf("%s (%s)", sg.GroupName, sg.GroupID))
				}
			}
		}
	}

	passed := len(openGroups) == 0
	evidence := fmt.Sprintf("Checked %d security groups. Unrestricted (0.0.0.0/0 all traffic): %d.", len(result.SecurityGroups), len(openGroups))
	if !passed {
		evidence += fmt.Sprintf("\nOpen groups: %v", openGroups)
	}

	return []audit.AuditCheck{{
		ID:          "aws-open-security-groups",
		Title:       "No security groups with unrestricted inbound access",
		Description: "EC2 security group review",
		Passed:      passed,
		Severity:    db.SeverityHigh,
		Category:    db.CategoryNetwork,
		Evidence:    evidence,
		Controls:    controls,
	}}, nil
}

// --- AWS CLI helper ---

func (a *AWSAuditor) cli(ctx context.Context, service string, args ...string) ([]byte, error) {
	cmdArgs := append([]string{service}, args...)
	cmdArgs = append(cmdArgs, "--output", "json", "--profile", a.profile, "--region", a.region)
	out, err := exec.CommandContext(ctx, "aws", cmdArgs...).Output()
	if err != nil {
		return nil, fmt.Errorf("aws %s %s: %w", service, strings.Join(args[:min(2, len(args))], " "), err)
	}
	return out, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
