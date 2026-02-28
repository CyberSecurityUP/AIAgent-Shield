// Package decision defines the decision types and result structures for policy evaluation.
// This is a leaf package with zero internal dependencies.
package decision

import (
	"fmt"
	"time"
)

// Decision represents the outcome of a policy evaluation.
// Higher numeric values take priority when merging multiple results.
type Decision int

const (
	Allow     Decision = 0 // Let it through unchanged
	Sanitize  Decision = 1 // Let it through after modification/redaction
	Challenge Decision = 2 // Pause and require human/MFA confirmation
	Deny      Decision = 3 // Block entirely
)

func (d Decision) String() string {
	switch d {
	case Allow:
		return "ALLOW"
	case Sanitize:
		return "SANITIZE"
	case Challenge:
		return "CHALLENGE"
	case Deny:
		return "DENY"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", int(d))
	}
}

// IsTerminal returns true if this decision blocks further processing.
func (d Decision) IsTerminal() bool {
	return d == Deny
}

// Severity indicates the severity level of a playbook or rule match.
type Severity int

const (
	SeverityInfo     Severity = 0
	SeverityLow      Severity = 1
	SeverityMedium   Severity = 2
	SeverityHigh     Severity = 3
	SeverityCritical Severity = 4
)

func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "INFO"
	case SeverityLow:
		return "LOW"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityHigh:
		return "HIGH"
	case SeverityCritical:
		return "CRITICAL"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", int(s))
	}
}

// Result is the output of evaluating one or more playbooks against an interception context.
type Result struct {
	// The final merged decision.
	Decision Decision

	// All playbooks that fired (for audit).
	FiredRules []FiredRule

	// For SANITIZE: the modifications to apply.
	Sanitizations []SanitizationAction

	// For CHALLENGE: the challenge to issue.
	Challenge *ChallengeAction

	// For DENY: the reason.
	DenyReason string
	ErrorCode  string

	// Timing.
	EvaluatedAt time.Time
	LatencyNs   int64
}

// Allowed returns true if the decision permits the request to proceed
// (either unchanged or after sanitization).
func (r *Result) Allowed() bool {
	return r.Decision == Allow || r.Decision == Sanitize
}

// FiredRule records a single playbook that matched during evaluation.
type FiredRule struct {
	PlaybookID  string
	PlaybookVer string
	Decision    Decision
	Severity    Severity
	Evidence    []Evidence

	// Populated from the playbook's ActionSpec for downstream processing.
	SanitizerName   string
	SanitizerConfig map[string]interface{}
	DenyReason      string
	ErrorCode       string
}

// Evidence records what a rule matched.
type Evidence struct {
	MatchType string // "regex", "contains", "metadata", "semantic"
	Snippet   string // redacted/truncated snippet of what matched
	Location  string // where in the content the match was found
}

// SanitizationAction describes a sanitization to apply.
type SanitizationAction struct {
	SanitizerName string
	Config        map[string]interface{}
}

// ChallengeAction describes a challenge to issue to the user.
type ChallengeAction struct {
	Type    string // "confirm", "mfa", "captcha", "approval"
	Message string
	TTL     time.Duration
}

// MergeConfig controls how multiple rule results are merged.
type MergeConfig struct {
	// ShortCircuitCriticalDeny stops evaluation immediately when a CRITICAL-severity
	// DENY is encountered.
	ShortCircuitCriticalDeny bool
}

// DefaultMergeConfig returns the default merge configuration.
func DefaultMergeConfig() *MergeConfig {
	return &MergeConfig{
		ShortCircuitCriticalDeny: true,
	}
}

// Merge combines results from multiple fired rules into a single Result.
//
// Rules:
//  1. The decision with the highest numeric value wins (DENY > CHALLENGE > SANITIZE > ALLOW).
//  2. Within the same decision level, severity breaks ties for deny reason / challenge.
//  3. All fired rules are preserved in FiredRules (complete audit trail).
//  4. For SANITIZE: all sanitization actions are collected and applied in order.
//  5. For CHALLENGE: the highest-severity challenge is used.
//  6. For DENY: the highest-severity deny reason is used.
func Merge(fired []FiredRule, cfg *MergeConfig) *Result {
	if cfg == nil {
		cfg = DefaultMergeConfig()
	}

	result := &Result{
		Decision:    Allow,
		FiredRules:  fired,
		EvaluatedAt: time.Now(),
	}

	if len(fired) == 0 {
		return result
	}

	var (
		highestDenySeverity      Severity = -1
		highestChallengeSeverity Severity = -1
	)

	for _, fr := range fired {
		// Update the overall decision (highest wins).
		if fr.Decision > result.Decision {
			result.Decision = fr.Decision
		}

		switch fr.Decision {
		case Sanitize:
			// Collect all sanitization actions.
			name := fr.SanitizerName
			if name == "" {
				name = fr.PlaybookID // fallback
			}
			result.Sanitizations = append(result.Sanitizations, SanitizationAction{
				SanitizerName: name,
				Config:        fr.SanitizerConfig,
			})

		case Challenge:
			if fr.Severity > highestChallengeSeverity {
				highestChallengeSeverity = fr.Severity
			}

		case Deny:
			if fr.Severity > highestDenySeverity {
				highestDenySeverity = fr.Severity
				if fr.DenyReason != "" {
					result.DenyReason = fr.DenyReason
				} else {
					result.DenyReason = fmt.Sprintf("blocked by rule %s", fr.PlaybookID)
				}
				if fr.ErrorCode != "" {
					result.ErrorCode = fr.ErrorCode
				} else {
					result.ErrorCode = fr.PlaybookID
				}
			}
		}
	}

	return result
}

// AllowResult returns a simple ALLOW result with no fired rules.
func AllowResult() *Result {
	return &Result{
		Decision:    Allow,
		EvaluatedAt: time.Now(),
	}
}

// DenyResult returns a DENY result with the given error code and reason.
func DenyResult(errorCode, reason string) *Result {
	return &Result{
		Decision:    Deny,
		DenyReason:  reason,
		ErrorCode:   errorCode,
		EvaluatedAt: time.Now(),
	}
}
