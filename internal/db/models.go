package db

import (
	"time"
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

type Category string

const (
	CategoryNetwork    Category = "network"
	CategoryWeb        Category = "web"
	CategoryAPI        Category = "api"
	CategoryConfig     Category = "config"
	CategoryCrypto     Category = "crypto"
	CategoryEmail          Category = "email"
	CategorySecrets        Category = "secrets"
	CategoryDependency     Category = "dependency"
	CategoryInfrastructure Category = "infrastructure"
	CategoryKubernetes     Category = "kubernetes"
	CategoryAIGovernance   Category = "ai_governance"
)

type FindingStatus string

const (
	StatusOpen          FindingStatus = "open"
	StatusRemediated    FindingStatus = "remediated"
	StatusAccepted      FindingStatus = "accepted"
	StatusFalsePositive FindingStatus = "false_positive"
)

type JobStatus string

const (
	JobQueued   JobStatus = "queued"
	JobRunning  JobStatus = "running"
	JobComplete JobStatus = "complete"
	JobFailed   JobStatus = "failed"
)

type ControlMapping struct {
	Framework   string `json:"framework"`
	ControlID   string `json:"controlId"`
	ControlName string `json:"controlName"`
	Relevance   string `json:"relevance"` // "direct" | "supporting"
}

type Finding struct {
	ID            string        `json:"id" gorm:"primaryKey"`
	JobID         string        `json:"jobId" gorm:"index"`
	Title         string        `json:"title"`
	Severity      Severity      `json:"severity"`
	CVSS          float64       `json:"cvss"`
	CVE           string        `json:"cve,omitempty"`
	AffectedAsset string        `json:"affectedAsset"`
	Category      Category      `json:"category"`
	Evidence      string        `json:"evidence"`
	Scanner       string        `json:"scanner"`
	Controls      string        `json:"controls" gorm:"type:text"` // JSON-encoded []ControlMapping
	Remediation   string        `json:"remediation,omitempty"`
	Status        FindingStatus `json:"status"`
	DiscoveredAt  time.Time     `json:"discoveredAt"`
}

type ScanJob struct {
	ID          string     `json:"id" gorm:"primaryKey"`
	Target      string     `json:"target"`
	Scope       string     `json:"scope" gorm:"type:text"`      // JSON-encoded []string
	Frameworks  string     `json:"frameworks" gorm:"type:text"` // JSON-encoded []string
	Status      JobStatus  `json:"status"`
	Error       string     `json:"error,omitempty"`
	StartedAt   time.Time  `json:"startedAt"`
	CompletedAt *time.Time `json:"completedAt,omitempty"`
}
