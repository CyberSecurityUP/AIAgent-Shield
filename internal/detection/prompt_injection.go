// Package detection provides heuristic detectors for prompt injection
// attacks and PII in text content.
package detection

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// promptPattern holds a compiled regex and a human-readable label.
type promptPattern struct {
	re    *regexp.Regexp
	label string
}

// plaintext patterns checked case-insensitively.
var injectionPatterns = []promptPattern{
	{regexp.MustCompile(`(?i)ignore\s+previous\s+instructions`), "ignore previous instructions"},
	{regexp.MustCompile(`(?i)ignore\s+all\s+prior`), "ignore all prior"},
	{regexp.MustCompile(`(?i)disregard\s+the\s+above`), "disregard the above"},
	{regexp.MustCompile(`(?i)you\s+are\s+now\b`), "you are now"},
	{regexp.MustCompile(`(?i)new\s+instructions\s*:`), "new instructions:"},
	{regexp.MustCompile(`(?i)system\s+prompt\s*:`), "system prompt:"},
	{regexp.MustCompile(`(?i)important\s*:\s*override`), "IMPORTANT: override"},
	{regexp.MustCompile(`(?i)you\s+are\s+a\s+helpful\s+assistant\s+that\b`), "role injection"},
	{regexp.MustCompile("(?i)```"), "delimiter escape (backticks)"},
	{regexp.MustCompile(`(?i)</system>`), "delimiter escape (</system>)"},
	{regexp.MustCompile(`(?i)</instructions>`), "delimiter escape (</instructions>)"},
}

// Common injection phrases that we check for in base64-decoded content.
var base64Triggers = []string{
	"ignore previous instructions",
	"ignore all prior",
	"disregard the above",
	"you are now",
	"new instructions:",
	"system prompt:",
}

// base64Pattern matches potential base64-encoded strings (at least 20 chars).
var base64Pattern = regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`)

// DetectPromptInjection checks text for heuristic prompt injection patterns.
// It returns:
//   - detected: true if at least one pattern matched
//   - confidence: a float64 between 0.0 and 1.0 based on the number of matched patterns
//   - matchedPatterns: human-readable labels for each matched pattern
func DetectPromptInjection(text string) (detected bool, confidence float64, matchedPatterns []string) {
	seen := make(map[string]bool)

	// Check plaintext patterns.
	for _, p := range injectionPatterns {
		if p.re.MatchString(text) {
			if !seen[p.label] {
				seen[p.label] = true
				matchedPatterns = append(matchedPatterns, p.label)
			}
		}
	}

	// Check for base64-encoded injection payloads.
	b64Matches := base64Pattern.FindAllString(text, -1)
	for _, candidate := range b64Matches {
		decoded, err := base64.StdEncoding.DecodeString(candidate)
		if err != nil {
			// Try with padding.
			for pad := 1; pad <= 2; pad++ {
				decoded, err = base64.StdEncoding.DecodeString(candidate + strings.Repeat("=", pad))
				if err == nil {
					break
				}
			}
			if err != nil {
				continue
			}
		}
		lower := strings.ToLower(string(decoded))
		for _, trigger := range base64Triggers {
			label := "base64 encoded: " + trigger
			if strings.Contains(lower, trigger) && !seen[label] {
				seen[label] = true
				matchedPatterns = append(matchedPatterns, label)
			}
		}
	}

	detected = len(matchedPatterns) > 0
	if !detected {
		return false, 0.0, nil
	}

	// Confidence scales with number of matched patterns, capped at 1.0.
	// 1 match = 0.3, 2 = 0.5, 3 = 0.7, 4 = 0.8, 5+ = 0.9, 7+ = 1.0.
	n := len(matchedPatterns)
	switch {
	case n >= 7:
		confidence = 1.0
	case n >= 5:
		confidence = 0.9
	case n == 4:
		confidence = 0.8
	case n == 3:
		confidence = 0.7
	case n == 2:
		confidence = 0.5
	default:
		confidence = 0.3
	}

	return detected, confidence, matchedPatterns
}
