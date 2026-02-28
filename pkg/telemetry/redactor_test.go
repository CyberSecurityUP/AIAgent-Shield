package telemetry

import (
	"strings"
	"testing"
)

// TestPrivacyAudit_NoPIIInEmittedEvents is a critical privacy audit test.
// It generates events from PII-containing inputs and asserts that zero PII
// appears in the resulting emitted events.
func TestPrivacyAudit_NoPIIInEmittedEvents(t *testing.T) {
	r := NewRedactor()

	piiInputs := []struct {
		name       string
		rawContent string
		metadata   map[string]string
	}{
		{
			name:       "SSN in content",
			rawContent: "User SSN is 123-45-6789 and more data here",
			metadata:   map[string]string{"note": "SSN: 987-65-4321"},
		},
		{
			name:       "email in content",
			rawContent: "Contact alice@example.com for details",
			metadata:   map[string]string{"email": "bob@test.org"},
		},
		{
			name:       "credit card in content",
			rawContent: "Card number 4111 1111 1111 1111 on file",
			metadata:   map[string]string{"cc": "5500-0000-0000-0004"},
		},
		{
			name:       "phone in content",
			rawContent: "Call me at +1-555-867-5309 tomorrow",
			metadata:   map[string]string{"phone": "(800) 555-1234"},
		},
		{
			name:       "mixed PII",
			rawContent: "SSN 111-22-3333, email test@mail.com, phone 555-123-4567",
			metadata:   map[string]string{"all": "456-78-9012 x@y.com 800-555-0199"},
		},
	}

	piiStrings := []string{
		"123-45-6789", "987-65-4321",
		"alice@example.com", "bob@test.org",
		"4111 1111 1111 1111", "5500-0000-0000-0004",
		"+1-555-867-5309", "(800) 555-1234",
		"111-22-3333", "test@mail.com", "555-123-4567",
		"456-78-9012", "x@y.com", "800-555-0199",
	}

	for _, tc := range piiInputs {
		t.Run(tc.name, func(t *testing.T) {
			raw := &RawEvent{
				EventID:       "evt-001",
				TenantID:      "tenant-1",
				InterceptType: "input",
				Decision:      "allow",
				RuleName:      "rule-1",
				RawContent:    tc.rawContent,
				RawMetadata:   tc.metadata,
				LatencyNs:     5000,
			}

			event := r.RedactEvent(raw)

			// Serialize all event fields into a single string for scanning.
			allFields := strings.Join([]string{
				event.EventID,
				event.TenantID,
				event.InterceptType,
				event.Decision,
				event.RuleName,
				event.ContentHash,
			}, " ")

			for _, pii := range piiStrings {
				if strings.Contains(allFields, pii) {
					t.Errorf("PRIVACY VIOLATION: PII %q found in emitted event fields", pii)
				}
			}

			// Raw content must never appear in any field.
			if strings.Contains(allFields, tc.rawContent) {
				t.Errorf("PRIVACY VIOLATION: raw content found in emitted event")
			}
		})
	}
}

// TestSSNInRawContent_HashOnly verifies that SSN-containing raw content
// produces only a content hash in the output, with no raw data.
func TestSSNInRawContent_HashOnly(t *testing.T) {
	r := NewRedactor()

	raw := &RawEvent{
		EventID:    "evt-ssn",
		RawContent: "Patient SSN: 123-45-6789, DOB: 1990-01-01",
	}

	event := r.RedactEvent(raw)

	// ContentHash must be a valid hex-encoded SHA-256 hash.
	if len(event.ContentHash) != 64 {
		t.Fatalf("expected 64-char hex hash, got %d chars: %s", len(event.ContentHash), event.ContentHash)
	}
	if !IsHexHash(event.ContentHash) {
		t.Fatalf("ContentHash is not a valid hex string: %s", event.ContentHash)
	}

	// ContentHash must not contain the SSN.
	if strings.Contains(event.ContentHash, "123-45-6789") {
		t.Error("ContentHash unexpectedly contains SSN")
	}

	// No field should contain raw content.
	if strings.Contains(event.EventID, "123-45-6789") {
		t.Error("EventID contains SSN")
	}

	// ContentLength should reflect the original raw content length.
	if event.ContentLength != len(raw.RawContent) {
		t.Errorf("ContentLength = %d, want %d", event.ContentLength, len(raw.RawContent))
	}
}

// TestEmailInSnippet_Redacted verifies that email addresses in snippet
// fields are replaced with [REDACTED].
func TestEmailInSnippet_Redacted(t *testing.T) {
	r := NewRedactor()

	raw := &RawEvent{
		EventID:    "evt-email",
		RuleName:   "rule for alice@example.com and bob@test.org",
		RawContent: "some content",
	}

	event := r.RedactEvent(raw)

	if strings.Contains(event.RuleName, "alice@example.com") {
		t.Error("RuleName still contains email alice@example.com")
	}
	if strings.Contains(event.RuleName, "bob@test.org") {
		t.Error("RuleName still contains email bob@test.org")
	}
	if !strings.Contains(event.RuleName, "[REDACTED]") {
		t.Error("RuleName does not contain [REDACTED] replacement")
	}
}

// TestLongContent_Truncated verifies that long snippets are truncated
// to the maximum snippet length.
func TestLongContent_Truncated(t *testing.T) {
	r := NewRedactor()

	longRule := strings.Repeat("a", 500)

	raw := &RawEvent{
		EventID:    "evt-long",
		RuleName:   longRule,
		RawContent: strings.Repeat("x", 10000),
	}

	event := r.RedactEvent(raw)

	if len(event.RuleName) > maxSnippetLength {
		t.Errorf("RuleName length = %d, want <= %d", len(event.RuleName), maxSnippetLength)
	}
	if len(event.RuleName) != maxSnippetLength {
		t.Errorf("RuleName should be truncated to exactly %d, got %d", maxSnippetLength, len(event.RuleName))
	}

	// ContentLength should reflect the original length, not truncated.
	if event.ContentLength != 10000 {
		t.Errorf("ContentLength = %d, want 10000", event.ContentLength)
	}
}

// TestContainsPII verifies the quick PII detection function.
func TestContainsPII(t *testing.T) {
	tests := []struct {
		text     string
		expected bool
	}{
		{"no pii here", false},
		{"SSN: 123-45-6789", true},
		{"email: user@example.com", true},
		{"call 555-867-5309", true},
		{"card 4111111111111111", true},
		{"", false},
	}

	for _, tc := range tests {
		got := ContainsPII(tc.text)
		if got != tc.expected {
			t.Errorf("ContainsPII(%q) = %v, want %v", tc.text, got, tc.expected)
		}
	}
}

// TestNilInput verifies that RedactEvent handles nil input gracefully.
func TestNilInput(t *testing.T) {
	r := NewRedactor()
	event := r.RedactEvent(nil)
	if event != nil {
		t.Error("expected nil output for nil input")
	}
}
