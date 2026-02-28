package redact

import (
	"strings"
	"testing"
)

func TestHashContent(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantLen int
	}{
		{"empty string", "", 64},
		{"hello", "hello", 64},
		{"unicode", "hello world!", 64},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := HashContent(tt.input)
			if len(got) != tt.wantLen {
				t.Errorf("HashContent(%q) length = %d, want %d", tt.input, len(got), tt.wantLen)
			}
		})
	}

	// Same input should produce same hash.
	h1 := HashContent("deterministic")
	h2 := HashContent("deterministic")
	if h1 != h2 {
		t.Errorf("HashContent is not deterministic: %q != %q", h1, h2)
	}

	// Different input should produce different hash.
	h3 := HashContent("different")
	if h1 == h3 {
		t.Error("HashContent produced same hash for different inputs")
	}

	// Verify known SHA-256 value.
	known := HashContent("hello")
	expected := "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	if known != expected {
		t.Errorf("HashContent(\"hello\") = %q, want %q", known, expected)
	}
}

func TestTruncateSnippet(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		maxLen int
		want   string
	}{
		{"no truncation needed", "hello", 10, "hello"},
		{"exact length", "hello", 5, "hello"},
		{"truncate with ellipsis", "hello world", 8, "hello..."},
		{"very short max", "hello world", 3, "hel"},
		{"max 0", "hello", 0, ""},
		{"max 4 boundary", "hello world", 4, "h..."},
		{"empty string", "", 10, ""},
		{"negative max", "hello", -1, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := TruncateSnippet(tt.input, tt.maxLen)
			if got != tt.want {
				t.Errorf("TruncateSnippet(%q, %d) = %q, want %q", tt.input, tt.maxLen, got, tt.want)
			}
		})
	}
}

func TestRedactPII_SSN(t *testing.T) {
	input := "My SSN is 123-45-6789."
	got := RedactPII(input)
	if !strings.Contains(got, "[SSN-REDACTED]") {
		t.Errorf("expected SSN redaction, got %q", got)
	}
	if strings.Contains(got, "123-45-6789") {
		t.Errorf("SSN should have been redacted, got %q", got)
	}
}

func TestRedactPII_CreditCard(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"with spaces", "Card: 4111 1111 1111 1111"},
		{"with dashes", "Card: 4111-1111-1111-1111"},
		{"no separators", "Card: 4111111111111111"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := RedactPII(tt.input)
			if !strings.Contains(got, "[CC-REDACTED]") {
				t.Errorf("expected CC redaction in %q, got %q", tt.input, got)
			}
		})
	}
}

func TestRedactPII_Email(t *testing.T) {
	input := "Contact me at user@example.com please."
	got := RedactPII(input)
	if !strings.Contains(got, "[EMAIL-REDACTED]") {
		t.Errorf("expected email redaction, got %q", got)
	}
	if strings.Contains(got, "user@example.com") {
		t.Errorf("email should have been redacted, got %q", got)
	}
}

func TestRedactPII_Phone(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"with dashes", "Call 555-123-4567"},
		{"with dots", "Call 555.123.4567"},
		{"no separators", "Call 5551234567"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := RedactPII(tt.input)
			if !strings.Contains(got, "[PHONE-REDACTED]") {
				t.Errorf("expected phone redaction in %q, got %q", tt.input, got)
			}
		})
	}
}

func TestRedactPII_MultiplePatterns(t *testing.T) {
	input := "SSN: 123-45-6789, email: admin@test.org, phone: 555-000-1234"
	got := RedactPII(input)
	if !strings.Contains(got, "[SSN-REDACTED]") {
		t.Errorf("missing SSN redaction in %q", got)
	}
	if !strings.Contains(got, "[EMAIL-REDACTED]") {
		t.Errorf("missing email redaction in %q", got)
	}
	if !strings.Contains(got, "[PHONE-REDACTED]") {
		t.Errorf("missing phone redaction in %q", got)
	}
}

func TestRedactPII_NoMatch(t *testing.T) {
	input := "This is a normal sentence with no PII."
	got := RedactPII(input)
	if got != input {
		t.Errorf("RedactPII should not alter clean text, got %q", got)
	}
}
