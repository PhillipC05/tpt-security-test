// Package ai provides optional LLM-powered enhancements to scan findings.
// It activates automatically when any supported API key is set in the environment.
// No key required — falls back gracefully to static remediation templates.
package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	anthropic "github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
	"github.com/tpt-security/tpt/internal/db"
)

// Provider identifies which LLM backend to use.
type Provider string

const (
	ProviderAnthropic  Provider = "anthropic"
	ProviderOpenAI     Provider = "openai"
	ProviderGrok       Provider = "grok"
	ProviderOpenRouter Provider = "openrouter"
)

// Client is the AI enhancement client. Use New() to create one.
type Client struct {
	provider Provider
	apiKey   string
	model    string
	baseURL  string // for OpenAI-compatible endpoints
}

// New detects available API keys and returns a Client, or nil if none are set.
// Priority: Anthropic → Grok → OpenRouter → OpenAI.
func New() *Client {
	if key := os.Getenv("ANTHROPIC_API_KEY"); key != "" {
		return &Client{provider: ProviderAnthropic, apiKey: key, model: "claude-haiku-4-5-20251001"}
	}
	if key := os.Getenv("GROK_API_KEY"); key != "" {
		return &Client{
			provider: ProviderGrok,
			apiKey:   key,
			model:    "grok-3-mini",
			baseURL:  "https://api.x.ai/v1",
		}
	}
	if key := os.Getenv("OPENROUTER_API_KEY"); key != "" {
		return &Client{
			provider: ProviderOpenRouter,
			apiKey:   key,
			model:    "anthropic/claude-haiku-4-5",
			baseURL:  "https://openrouter.ai/api/v1",
		}
	}
	if key := os.Getenv("OPENAI_API_KEY"); key != "" {
		return &Client{
			provider: ProviderOpenAI,
			apiKey:   key,
			model:    "gpt-4o-mini",
			baseURL:  "https://api.openai.com/v1",
		}
	}
	return nil
}

// Available returns true if an API key was detected.
func (c *Client) Available() bool { return c != nil }

// Provider returns the provider name as a string (for display).
func (c *Client) Provider() string { return string(c.provider) }

// StaticExecutiveSummary is a package-level helper so callers don't need to
// construct a nil Client just to get the static fallback text.
func StaticExecutiveSummary(findings []db.Finding, target string) string {
	return staticExecutiveSummary(findings, target)
}

// EnhanceFinding adds AI-generated remediation advice to a finding.
func (c *Client) EnhanceFinding(ctx context.Context, f *db.Finding) error {
	if c == nil {
		return nil
	}
	prompt := buildRemediationPrompt(f)
	response, err := c.complete(ctx, prompt)
	if err != nil {
		return err
	}
	f.Remediation = strings.TrimSpace(response)
	return nil
}

// ExecutiveSummary generates a concise business-risk narrative for a set of findings.
func (c *Client) ExecutiveSummary(ctx context.Context, findings []db.Finding, target string) (string, error) {
	if c == nil {
		return staticExecutiveSummary(findings, target), nil
	}
	prompt := buildSummaryPrompt(findings, target)
	return c.complete(ctx, prompt)
}

// TriageFalsePositive scores the likelihood (0.0–1.0) that a finding is a false positive.
func (c *Client) TriageFalsePositive(ctx context.Context, f *db.Finding) (float64, error) {
	if c == nil {
		return 0.5, nil
	}
	prompt := buildTriagePrompt(f)
	resp, err := c.complete(ctx, prompt)
	if err != nil {
		return 0.5, err
	}
	// Parse a simple float from the response.
	var score float64
	if _, err := fmt.Sscanf(strings.TrimSpace(resp), "%f", &score); err != nil {
		return 0.5, nil
	}
	if score < 0 {
		score = 0
	}
	if score > 1 {
		score = 1
	}
	return score, nil
}

// complete calls the appropriate backend and returns the text response.
func (c *Client) complete(ctx context.Context, prompt string) (string, error) {
	switch c.provider {
	case ProviderAnthropic:
		return c.completeAnthropic(ctx, prompt)
	default:
		// Grok, OpenRouter, OpenAI all use the OpenAI-compatible Chat Completions API.
		return c.completeOpenAICompat(ctx, prompt)
	}
}

func (c *Client) completeAnthropic(ctx context.Context, prompt string) (string, error) {
	client := anthropic.NewClient(option.WithAPIKey(c.apiKey))
	msg, err := client.Messages.New(ctx, anthropic.MessageNewParams{
		Model:     anthropic.Model(c.model),
		MaxTokens: 512,
		Messages: []anthropic.MessageParam{
			anthropic.NewUserMessage(anthropic.NewTextBlock(prompt)),
		},
	})
	if err != nil {
		return "", fmt.Errorf("anthropic: %w", err)
	}
	if len(msg.Content) == 0 {
		return "", fmt.Errorf("anthropic: empty response")
	}
	return msg.Content[0].Text, nil
}

// openAIRequest is the minimal Chat Completions request body.
type openAIRequest struct {
	Model    string              `json:"model"`
	Messages []openAIMessage     `json:"messages"`
	MaxTokens int               `json:"max_tokens"`
}

type openAIMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAIResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func (c *Client) completeOpenAICompat(ctx context.Context, prompt string) (string, error) {
	reqBody := openAIRequest{
		Model:     c.model,
		MaxTokens: 512,
		Messages:  []openAIMessage{{Role: "user", Content: prompt}},
	}
	data, _ := json.Marshal(reqBody)

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.baseURL+"/chat/completions",
		strings.NewReader(string(data)))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	if c.provider == ProviderOpenRouter {
		httpReq.Header.Set("HTTP-Referer", "https://github.com/tpt-security/tpt")
		httpReq.Header.Set("X-Title", "TPT Security Platform")
	}

	hc := &http.Client{Timeout: 30 * time.Second}
	resp, err := hc.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("%s request: %w", c.provider, err)
	}
	defer resp.Body.Close()

	var result openAIResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", fmt.Errorf("%s decode: %w", c.provider, err)
	}
	if result.Error != nil {
		return "", fmt.Errorf("%s api error: %s", c.provider, result.Error.Message)
	}
	if len(result.Choices) == 0 {
		return "", fmt.Errorf("%s: empty response", c.provider)
	}
	return strings.TrimSpace(result.Choices[0].Message.Content), nil
}

func buildRemediationPrompt(f *db.Finding) string {
	return fmt.Sprintf(`You are a security engineer writing remediation advice for an audit report.

Finding: %s
Severity: %s
Affected asset: %s
Category: %s
Evidence: %s

Write 2-3 sentences of clear, actionable remediation advice for a developer or sysadmin.
Be specific. Do not include preamble or headers. Plain text only.`,
		f.Title, f.Severity, f.AffectedAsset, f.Category, truncate(f.Evidence, 500))
}

func buildSummaryPrompt(findings []db.Finding, target string) string {
	counts := map[string]int{}
	for _, f := range findings {
		counts[string(f.Severity)]++
	}
	return fmt.Sprintf(`You are a security consultant writing the executive summary of a penetration test report.

Target: %s
Total findings: %d (Critical: %d, High: %d, Medium: %d, Low: %d)

Write a 3-4 sentence executive summary for a non-technical audience describing the overall security posture,
the highest-risk issues, and the urgency of remediation. Plain text, no headers or bullet points.`,
		target, len(findings),
		counts["critical"], counts["high"], counts["medium"], counts["low"])
}

func buildTriagePrompt(f *db.Finding) string {
	return fmt.Sprintf(`You are a security analyst reviewing automated scan results for false positives.

Finding: %s
Severity: %s
Category: %s
Evidence: %s

Rate the likelihood this is a false positive on a scale from 0.0 (definitely real) to 1.0 (definitely false positive).
Reply with only a single decimal number between 0.0 and 1.0. Nothing else.`,
		f.Title, f.Severity, f.Category, truncate(f.Evidence, 300))
}

func staticExecutiveSummary(findings []db.Finding, target string) string {
	counts := map[string]int{}
	for _, f := range findings {
		counts[string(f.Severity)]++
	}
	return fmt.Sprintf(
		"Automated security assessment of %s identified %d finding(s): %d critical, %d high, %d medium, %d low. "+
			"Set ANTHROPIC_API_KEY, GROK_API_KEY, OPENROUTER_API_KEY, or OPENAI_API_KEY to generate an AI-written executive summary.",
		target, len(findings),
		counts["critical"], counts["high"], counts["medium"], counts["low"],
	)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
