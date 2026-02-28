// Package playbook defines the playbook and rule data model.
// A playbook is a collection of match conditions and actions that define a security policy rule.
package playbook

import (
	"fmt"

	"gopkg.in/yaml.v3"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
)

// Playbook represents a single security rule (one of 500+).
type Playbook struct {
	ID          string                  `yaml:"id" json:"id"`
	Version     string                  `yaml:"version" json:"version"`
	Name        string                  `yaml:"name" json:"name"`
	Description string                  `yaml:"description" json:"description"`
	Severity    decision.Severity       `yaml:"severity" json:"severity"`
	Tags        []string                `yaml:"tags" json:"tags"`
	AppliesTo   []intercept.InterceptType `yaml:"applies_to" json:"applies_to"`
	Match       MatchSpec               `yaml:"match" json:"match"`
	Action      ActionSpec              `yaml:"action" json:"action"`
	Priority    int                     `yaml:"priority" json:"priority"`
	Enabled     bool                    `yaml:"enabled" json:"enabled"`
}

// MatchSpec defines conditions for when a playbook fires.
// All non-nil/non-empty fields must be satisfied (AND logic).
// Use AnyOf for OR logic.
type MatchSpec struct {
	// Content pattern matching.
	Patterns []PatternRule `yaml:"patterns,omitempty" json:"patterns,omitempty"`

	// Metadata conditions (headers, model name, tool name, etc.).
	Metadata []MetaCondition `yaml:"metadata,omitempty" json:"metadata,omitempty"`

	// Composite conditions.
	AllOf  []MatchSpec `yaml:"all_of,omitempty" json:"all_of,omitempty"`
	AnyOf  []MatchSpec `yaml:"any_of,omitempty" json:"any_of,omitempty"`
	NoneOf []MatchSpec `yaml:"none_of,omitempty" json:"none_of,omitempty"`
}

// IsEmpty returns true if the match spec has no conditions defined.
func (m *MatchSpec) IsEmpty() bool {
	return len(m.Patterns) == 0 &&
		len(m.Metadata) == 0 &&
		len(m.AllOf) == 0 &&
		len(m.AnyOf) == 0 &&
		len(m.NoneOf) == 0
}

// PatternRule defines a content pattern to match against.
type PatternRule struct {
	// Type: "regex", "contains", "prefix", "suffix", "glob"
	Type  string `yaml:"type" json:"type"`
	Value string `yaml:"value" json:"value"`

	// CaseInsensitive makes string matching case-insensitive.
	CaseInsensitive bool `yaml:"case_insensitive,omitempty" json:"case_insensitive,omitempty"`

	// Options for advanced matching.
	Options map[string]interface{} `yaml:"options,omitempty" json:"options,omitempty"`
}

// MetaCondition matches against metadata fields.
type MetaCondition struct {
	// Field is a dot-path key, e.g., "tool.name", "llm.model", "headers.authorization".
	Field string `yaml:"field" json:"field"`

	// Operator: "eq", "neq", "in", "not_in", "regex", "exists", "gt", "lt", "contains"
	Operator string `yaml:"operator" json:"operator"`

	// Value to compare against.
	Value interface{} `yaml:"value" json:"value"`
}

// ActionSpec defines what to do when a playbook's conditions match.
type ActionSpec struct {
	// The primary decision this rule triggers.
	Decision decision.Decision `yaml:"decision" json:"decision"`

	// For SANITIZE: which sanitizer to apply.
	Sanitizer *SanitizerRef `yaml:"sanitizer,omitempty" json:"sanitizer,omitempty"`

	// For CHALLENGE: what challenge to issue.
	Challenge *ChallengeSpec `yaml:"challenge,omitempty" json:"challenge,omitempty"`

	// For DENY: the reason and optional error code.
	DenyReason string `yaml:"deny_reason,omitempty" json:"deny_reason,omitempty"`
	ErrorCode  string `yaml:"error_code,omitempty" json:"error_code,omitempty"`

	// Audit: always log this match (even if decision is ALLOW).
	AuditLog bool `yaml:"audit_log" json:"audit_log"`
}

// SanitizerRef references a named sanitizer with optional config.
type SanitizerRef struct {
	Name   string                 `yaml:"name" json:"name"`
	Config map[string]interface{} `yaml:"config,omitempty" json:"config,omitempty"`
}

// ChallengeSpec defines a challenge to present to the user.
type ChallengeSpec struct {
	Type    string `yaml:"type" json:"type"`       // "confirm", "mfa", "captcha", "approval"
	Message string `yaml:"message" json:"message"`
	TTL     string `yaml:"ttl" json:"ttl"`         // e.g., "5m"
}

// AppliesToType returns true if this playbook applies to the given intercept type.
func (p *Playbook) AppliesToType(t intercept.InterceptType) bool {
	if len(p.AppliesTo) == 0 {
		return true // empty means applies to all types
	}
	for _, at := range p.AppliesTo {
		if at == t {
			return true
		}
	}
	return false
}

// ParseYAML parses a YAML-encoded playbook definition.
func ParseYAML(data []byte) (*Playbook, error) {
	var pb Playbook
	if err := yaml.Unmarshal(data, &pb); err != nil {
		return nil, fmt.Errorf("parsing playbook YAML: %w", err)
	}
	if pb.ID == "" {
		return nil, fmt.Errorf("playbook missing required field: id")
	}
	return &pb, nil
}
