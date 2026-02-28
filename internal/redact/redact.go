// Package redact provides content redaction utilities for sensitive data.
package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
)

// Precompiled regex patterns for PII detection.
var (
	ssnPattern   = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	ccPattern    = regexp.MustCompile(`\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b`)
	emailPattern = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	phonePattern = regexp.MustCompile(`\b\d{3}[-.]?\d{3}[-.]?\d{4}\b`)
)

// HashContent returns the SHA-256 hex digest of the given content.
func HashContent(content string) string {
	h := sha256.Sum256([]byte(content))
	return hex.EncodeToString(h[:])
}

// TruncateSnippet truncates s to maxLen characters. If truncation occurs,
// the last three characters are replaced with "..." so the total length
// does not exceed maxLen. If maxLen is less than 4, the string is truncated
// to maxLen without an ellipsis.
func TruncateSnippet(s string, maxLen int) string {
	if maxLen < 0 {
		maxLen = 0
	}
	if len(s) <= maxLen {
		return s
	}
	if maxLen < 4 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

// RedactPII replaces known PII patterns in s with redaction placeholders.
// The following patterns are redacted:
//   - SSN (e.g. 123-45-6789) -> [SSN-REDACTED]
//   - Credit card numbers (e.g. 4111 1111 1111 1111) -> [CC-REDACTED]
//   - Email addresses -> [EMAIL-REDACTED]
//   - US phone numbers (e.g. 555-123-4567) -> [PHONE-REDACTED]
//
// Credit card patterns are applied before phone patterns to avoid partial
// matches on substrings of credit card numbers.
func RedactPII(s string) string {
	s = ssnPattern.ReplaceAllString(s, "[SSN-REDACTED]")
	s = ccPattern.ReplaceAllString(s, "[CC-REDACTED]")
	s = emailPattern.ReplaceAllString(s, "[EMAIL-REDACTED]")
	s = phonePattern.ReplaceAllString(s, "[PHONE-REDACTED]")
	return s
}
