package aitriage

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/aiprompt"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// =============================================================================
// Output Validation - Validates LLM responses
// =============================================================================

// TriageOutputValidator validates LLM triage output for security and correctness.
type TriageOutputValidator struct {
	maxSummaryLength       int
	maxJustificationLength int
	maxSteps               int
	maxRelatedItems        int
	validSeverities        map[string]bool
	validExploitabilities  map[string]bool
}

// NewTriageOutputValidator creates a new validator with default settings.
func NewTriageOutputValidator() *TriageOutputValidator {
	return &TriageOutputValidator{
		maxSummaryLength:       2000,
		maxJustificationLength: 5000,
		maxSteps:               20,
		maxRelatedItems:        50,
		validSeverities: map[string]bool{
			"critical": true, "high": true, riskLevelMedium: true, "low": true, "info": true,
		},
		validExploitabilities: map[string]bool{
			"high": true, riskLevelMedium: true, "low": true, "theoretical": true,
		},
	}
}

// errAnswerIncomplete: a part is missing without which an analysis is no answer.
var errAnswerIncomplete = errors.New("the AI's answer is incomplete")

// severity is the one the model gave, "" when that is none of ours.
func (v *TriageOutputValidator) severity(raw map[string]any) string {
	s, _ := raw["severity_assessment"].(string)
	if s = strings.ToLower(strings.TrimSpace(s)); v.validSeverities[s] {
		return s
	}
	return ""
}

// complete reports whether a stored result has all of it. An older one can hold a
// severity that was filled in; what the model wrote tells.
func (v *TriageOutputValidator) complete(r *aitriagedom.TriageResult) bool {
	return r.AnalysisSummary() != "" && r.SeverityJustification() != "" && v.severity(r.RawResponse()) != ""
}

// ValidateAndSanitize validates and sanitizes the LLM output.
// Returns a sanitized analysis or an error if validation fails.
func (v *TriageOutputValidator) ValidateAndSanitize(content string) (*aitriagedom.TriageAnalysis, error) {
	// Parse JSON
	var raw map[string]any
	if err := json.Unmarshal([]byte(content), &raw); err != nil {
		return nil, fmt.Errorf("invalid JSON response: %w", err)
	}

	analysis := &aitriagedom.TriageAnalysis{
		RawResponse: raw,
	}
	if aiprompt.SuspiciousAnswer(raw) {
		analysis.ValidationWarnings = append(analysis.ValidationWarnings, suspiciousAnswerWarning)
	}

	// SECURITY: a severity the model did not give is never filled in: a finding's
	// own text can bring a model to leave it out or to write something else.
	analysis.SeverityAssessment = v.severity(raw)

	// Validate severity_justification (sanitize and truncate)
	if justification, ok := raw["severity_justification"].(string); ok {
		analysis.SeverityJustification = v.sanitizeText(justification, v.maxJustificationLength)
	}

	// Validate risk_score (must be 0-100)
	if score, ok := raw["risk_score"].(float64); ok {
		if score < 0 {
			score = 0
		}
		if score > 100 {
			score = 100
		}
		analysis.RiskScore = score
	}

	// Validate exploitability. Out-of-set values from the LLM
	// are flagged so downstream code can require human review before
	// they affect priority ranking or auto-remediation actions.
	if exploitability, ok := raw["exploitability"].(string); ok {
		clean := strings.ToLower(strings.TrimSpace(exploitability))
		if !v.validExploitabilities[clean] {
			analysis.ValidationWarnings = append(analysis.ValidationWarnings,
				fmt.Sprintf("exploitability %q is not in the validated set; defaulted to %q — flag for human review", exploitability, riskLevelMedium))
			clean = riskLevelMedium
		}
		analysis.Exploitability = aitriagedom.Exploitability(clean)
	}

	// Validate exploitability_details
	if details, ok := raw["exploitability_details"].(string); ok {
		analysis.ExploitabilityDetails = v.sanitizeText(details, v.maxJustificationLength)
	}

	// Validate business_impact
	if impact, ok := raw["business_impact"].(string); ok {
		analysis.BusinessImpact = v.sanitizeText(impact, v.maxJustificationLength)
	}

	// Validate priority_rank (must be 1-100)
	if rank, ok := raw["priority_rank"].(float64); ok {
		rankInt := int(rank)
		if rankInt < 1 {
			rankInt = 1
		}
		if rankInt > 100 {
			rankInt = 100
		}
		analysis.PriorityRank = rankInt
	} else {
		analysis.PriorityRank = 50 // Default middle priority
	}

	// Validate false_positive_likelihood (must be 0-1)
	if likelihood, ok := raw["false_positive_likelihood"].(float64); ok {
		if likelihood < 0 {
			likelihood = 0
		}
		if likelihood > 1 {
			likelihood = 1
		}
		analysis.FalsePositiveLikelihood = likelihood
	}

	// Validate false_positive_reason
	if reason, ok := raw["false_positive_reason"].(string); ok {
		analysis.FalsePositiveReason = v.sanitizeText(reason, v.maxJustificationLength)
	}

	// Validate summary
	if summary, ok := raw["summary"].(string); ok {
		analysis.Summary = v.sanitizeText(summary, v.maxSummaryLength)
	}

	switch {
	case analysis.SeverityAssessment == "":
		return nil, fmt.Errorf("%w: severity_assessment", errAnswerIncomplete)
	case analysis.SeverityJustification == "":
		return nil, fmt.Errorf("%w: severity_justification", errAnswerIncomplete)
	case analysis.Summary == "":
		return nil, fmt.Errorf("%w: summary", errAnswerIncomplete)
	}

	// Validate remediation_steps
	if steps, ok := raw["remediation_steps"].([]any); ok {
		analysis.RemediationSteps = v.validateRemediationSteps(steps)
	}

	// Validate related_cves
	if cves, ok := raw["related_cves"].([]any); ok {
		analysis.RelatedCVEs = v.validateCVEs(cves)
	}

	// Validate related_cwes
	if cwes, ok := raw["related_cwes"].([]any); ok {
		analysis.RelatedCWEs = v.validateCWEs(cwes)
	}

	return analysis, nil
}

// suspiciousAnswerWarning keeps an answer that itself gives orders advisory.
const suspiciousAnswerWarning = "the AI's answer contained prompt-injection markers or hidden text; analysis is advisory only"

// sanitizeText sanitizes and truncates text.
func (v *TriageOutputValidator) sanitizeText(text string, maxLen int) string {
	// Remove potential script injection
	text, _ = safetext.CleanForModel(text)
	text = strings.TrimSpace(text)

	// Remove HTML/script tags (basic protection)
	text = stripHTMLTags(text)

	// Truncate if too long
	if len(text) > maxLen {
		text = safetext.TruncateBytes(text, maxLen) + "..."
	}

	return text
}

// validateRemediationSteps validates and sanitizes remediation steps.
func (v *TriageOutputValidator) validateRemediationSteps(steps []any) []aitriagedom.RemediationStep {
	result := make([]aitriagedom.RemediationStep, 0, len(steps))

	validEfforts := map[string]bool{"low": true, riskLevelMedium: true, "high": true}

	for i, s := range steps {
		if i >= v.maxSteps {
			break
		}

		stepMap, ok := s.(map[string]any)
		if !ok {
			continue
		}

		step := aitriagedom.RemediationStep{
			Step: i + 1,
		}

		if stepNum, ok := stepMap["step"].(float64); ok {
			step.Step = int(stepNum)
		}

		if desc, ok := stepMap["description"].(string); ok {
			step.Description = v.sanitizeText(desc, 1000)
		}

		if effort, ok := stepMap["effort"].(string); ok {
			effort = strings.ToLower(strings.TrimSpace(effort))
			if validEfforts[effort] {
				step.Effort = effort
			} else {
				step.Effort = riskLevelMedium
			}
		}

		if step.Description != "" {
			result = append(result, step)
		}
	}

	return result
}

// validateCVEs validates CVE identifiers.
func (v *TriageOutputValidator) validateCVEs(cves []any) []string {
	cvePattern := regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	result := make([]string, 0)

	for _, c := range cves {
		if len(result) >= v.maxRelatedItems {
			break
		}
		if cve, ok := c.(string); ok {
			cve = strings.TrimSpace(strings.ToUpper(cve))
			if cvePattern.MatchString(cve) {
				result = append(result, cve)
			}
		}
	}

	return result
}

// validateCWEs validates CWE identifiers.
func (v *TriageOutputValidator) validateCWEs(cwes []any) []string {
	cwePattern := regexp.MustCompile(`^CWE-\d+$`)
	result := make([]string, 0)

	for _, c := range cwes {
		if len(result) >= v.maxRelatedItems {
			break
		}
		if cwe, ok := c.(string); ok {
			cwe = strings.TrimSpace(strings.ToUpper(cwe))
			if cwePattern.MatchString(cwe) {
				result = append(result, cwe)
			}
		}
	}

	return result
}

// stripHTMLTags removes HTML tags from text (basic XSS protection).
func stripHTMLTags(s string) string {
	// Remove HTML tags
	re := regexp.MustCompile(`<[^>]*>`)
	s = re.ReplaceAllString(s, "")

	// Remove script-like patterns
	scriptPatterns := []string{
		`javascript:`,
		`data:text/html`,
		`vbscript:`,
		`on\w+\s*=`,
	}

	for _, pattern := range scriptPatterns {
		re := regexp.MustCompile(`(?i)` + pattern)
		s = re.ReplaceAllString(s, "")
	}

	return s
}

// =============================================================================
// Token Limit Checker
// =============================================================================

// TokenLimitError is returned when token limit is exceeded.
type TokenLimitError struct {
	Used  int
	Limit int
}

func (e *TokenLimitError) Error() string {
	return fmt.Sprintf("monthly token limit exceeded: used %d of %d", e.Used, e.Limit)
}

// CheckTokenLimit checks if a tenant has exceeded their monthly token limit.
// Returns nil if within limit, TokenLimitError if exceeded.
func CheckTokenLimit(usedTokens, limitTokens int) error {
	if limitTokens <= 0 {
		// No limit set
		return nil
	}

	if usedTokens >= limitTokens {
		return &TokenLimitError{
			Used:  usedTokens,
			Limit: limitTokens,
		}
	}

	return nil
}
