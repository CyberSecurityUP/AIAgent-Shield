package telemetry

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

// maxSnippetLength is the maximum length of any snippet after redaction.
const maxSnippetLength = 200

// PII detection patterns.
var (
	ssnPattern   = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	ccPattern    = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)
	emailPattern = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	phonePattern = regexp.MustCompile(`\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}\b`)
)

// piiPatterns is the ordered list of patterns used for PII detection and redaction.
var piiPatterns = []*regexp.Regexp{
	ssnPattern,
	ccPattern,
	emailPattern,
	phonePattern,
}

// RawEvent contains all fields of Event plus raw, unredacted data that must
// never appear in telemetry output. It is the input to the Redactor.
type RawEvent struct {
	EventID       string
	TenantID      string
	InterceptType string
	Decision      string
	RuleName      string
	LatencyNs     int64

	// RawContent is the original content that will be hashed but never stored.
	RawContent string

	// RawMetadata is additional metadata that may contain PII and is stripped.
	RawMetadata map[string]string
}

// Redactor strips PII, hashes content, and truncates snippets to produce
// safe telemetry events.
type Redactor struct{}

// NewRedactor creates a new Redactor.
func NewRedactor() *Redactor {
	return &Redactor{}
}

// RedactEvent transforms a RawEvent into a safe Event suitable for telemetry
// emission. It hashes the raw content using SHA-256, strips PII from all
// string fields, and truncates snippets to maxSnippetLength.
func (r *Redactor) RedactEvent(input *RawEvent) *Event {
	if input == nil {
		return nil
	}

	// Hash raw content — never include the raw content in the output.
	contentHash := hashContent(input.RawContent)

	event := &Event{
		EventID:       redactAndTruncate(input.EventID),
		TenantID:      redactAndTruncate(input.TenantID),
		InterceptType: redactAndTruncate(input.InterceptType),
		Decision:      redactAndTruncate(input.Decision),
		RuleName:      redactAndTruncate(input.RuleName),
		ContentHash:   contentHash,
		ContentLength: len(input.RawContent),
		LatencyNs:     input.LatencyNs,
	}

	return event
}

// ContainsPII performs a quick check for common PII patterns in the given text.
// It returns true if any SSN, credit card, email, or phone number pattern is found.
func ContainsPII(text string) bool {
	for _, p := range piiPatterns {
		if p.MatchString(text) {
			return true
		}
	}
	return false
}

// hashContent returns the hex-encoded SHA-256 hash of the given content.
func hashContent(content string) string {
	h := sha256.Sum256([]byte(content))
	return hex.EncodeToString(h[:])
}

// redactPII replaces all PII patterns in text with [REDACTED].
func redactPII(text string) string {
	result := text
	for _, p := range piiPatterns {
		result = p.ReplaceAllString(result, "[REDACTED]")
	}
	return result
}

// truncate limits text to maxSnippetLength characters.
func truncate(text string) string {
	if len(text) > maxSnippetLength {
		return text[:maxSnippetLength]
	}
	return text
}

// redactAndTruncate applies PII redaction and then truncation.
func redactAndTruncate(text string) string {
	return truncate(redactPII(text))
}

// IsHexHash checks whether a string is a valid hex-encoded SHA-256 hash.
func IsHexHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range strings.ToLower(s) {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
