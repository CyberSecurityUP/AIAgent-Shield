package sanitizer

import (
	"strings"
	"testing"
)

func TestNewRegistryHasBuiltins(t *testing.T) {
	r := NewRegistry()
	builtins := []string{"pii_redact", "secret_mask", "sql_parameterize", "url_sanitize", "html_strip", "truncate"}
	for _, name := range builtins {
		if !r.Has(name) {
			t.Errorf("expected built-in sanitizer %q to be registered", name)
		}
	}
}

func TestApplyUnknownSanitizer(t *testing.T) {
	r := NewRegistry()
	_, err := r.Apply("nonexistent", "hello", nil)
	if err == nil {
		t.Fatal("expected error for unknown sanitizer, got nil")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("expected 'not found' in error message, got: %s", err.Error())
	}
}

func TestRegisterCustomSanitizer(t *testing.T) {
	r := NewRegistry()
	r.Register("custom", func(content string, config map[string]interface{}) (string, error) {
		return strings.ToUpper(content), nil
	})
	if !r.Has("custom") {
		t.Fatal("expected custom sanitizer to be registered")
	}
	result, err := r.Apply("custom", "hello", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result != "HELLO" {
		t.Errorf("expected HELLO, got %s", result)
	}
}

// ---- PII Redact tests ----

func TestPIIRedactSSN(t *testing.T) {
	r := NewRegistry()
	tests := []struct {
		input    string
		expected string
	}{
		{"My SSN is 123-45-6789", "My SSN is [REDACTED-SSN]"},
		{"SSNs: 111-22-3333 and 444-55-6666", "SSNs: [REDACTED-SSN] and [REDACTED-SSN]"},
		{"No SSN here", "No SSN here"},
	}
	for _, tt := range tests {
		result, err := r.Apply("pii_redact", tt.input, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result != tt.expected {
			t.Errorf("pii_redact(%q) = %q, want %q", tt.input, result, tt.expected)
		}
	}
}

func TestPIIRedactCreditCard(t *testing.T) {
	r := NewRegistry()
	tests := []struct {
		input    string
		expected string
	}{
		{"Card: 1234-5678-9012-3456", "Card: [REDACTED-CC]"},
		{"Card: 1234567890123456", "Card: [REDACTED-CC]"},
	}
	for _, tt := range tests {
		result, err := r.Apply("pii_redact", tt.input, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result != tt.expected {
			t.Errorf("pii_redact(%q) = %q, want %q", tt.input, result, tt.expected)
		}
	}
}

func TestPIIRedactEmail(t *testing.T) {
	r := NewRegistry()
	tests := []struct {
		input    string
		expected string
	}{
		{"Email: user@example.com", "Email: [REDACTED-EMAIL]"},
		{"Contact alice+tag@corp.co.uk for info", "Contact [REDACTED-EMAIL] for info"},
		{"No email here", "No email here"},
	}
	for _, tt := range tests {
		result, err := r.Apply("pii_redact", tt.input, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result != tt.expected {
			t.Errorf("pii_redact(%q) = %q, want %q", tt.input, result, tt.expected)
		}
	}
}

func TestPIIRedactPhone(t *testing.T) {
	r := NewRegistry()
	input := "Call 555-123-4567 or (555) 987-6543"
	result, err := r.Apply("pii_redact", input, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(result, "555") {
		t.Errorf("expected phone numbers to be redacted, got: %s", result)
	}
	if !strings.Contains(result, "[REDACTED-PHONE]") {
		t.Errorf("expected [REDACTED-PHONE] placeholder, got: %s", result)
	}
}

// ---- Secret Mask tests ----

func TestSecretMaskAPIKeys(t *testing.T) {
	r := NewRegistry()
	tests := []struct {
		input string
		check string // substring that should NOT appear in result
	}{
		{"key: sk-abcdefghijklmnopqrstuvwxyz", "sk-"},
		{"key: pk-abcdefghijklmnopqrstuvwxyz", "pk-"},
		{"api_key: api_1234567890abcdefg", "api_1234"},
		{"token: token_abcdefghijklmnop", "token_"},
	}
	for _, tt := range tests {
		result, err := r.Apply("secret_mask", tt.input, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.Contains(result, tt.check) {
			t.Errorf("secret_mask(%q): expected %q to be masked, got: %s", tt.input, tt.check, result)
		}
		if !strings.Contains(result, "[SECRET-MASKED]") {
			t.Errorf("secret_mask(%q): expected [SECRET-MASKED] placeholder, got: %s", tt.input, result)
		}
	}
}

func TestSecretMaskBearer(t *testing.T) {
	r := NewRegistry()
	input := "Authorization: Bearer eyJhbGciOiJIUzI1NiIs.test.signature"
	result, err := r.Apply("secret_mask", input, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(result, "Bearer eyJ") {
		t.Errorf("expected bearer token to be masked, got: %s", result)
	}
	if !strings.Contains(result, "[SECRET-MASKED]") {
		t.Errorf("expected [SECRET-MASKED] placeholder, got: %s", result)
	}
}

func TestSecretMaskPassword(t *testing.T) {
	r := NewRegistry()
	tests := []struct {
		input string
	}{
		{"password=mysecret123"},
		{"PASSWORD: hunter2"},
		{"pwd=abc123"},
	}
	for _, tt := range tests {
		result, err := r.Apply("secret_mask", tt.input, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(result, "[SECRET-MASKED]") {
			t.Errorf("secret_mask(%q): expected [SECRET-MASKED], got: %s", tt.input, result)
		}
	}
}

// ---- SQL Parameterize tests ----

func TestSQLParameterize(t *testing.T) {
	r := NewRegistry()
	tests := []struct {
		input    string
		contains string // should contain ? placeholders
		absent   string // should NOT contain this
	}{
		{
			input:    "SELECT * FROM users WHERE name = 'alice'",
			contains: "?",
			absent:   "'alice'",
		},
		{
			input:    "INSERT INTO logs VALUES ('event', 'data')",
			contains: "?",
			absent:   "'event'",
		},
	}
	for _, tt := range tests {
		result, err := r.Apply("sql_parameterize", tt.input, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(result, tt.contains) {
			t.Errorf("sql_parameterize(%q): expected result to contain %q, got: %s", tt.input, tt.contains, result)
		}
		if strings.Contains(result, tt.absent) {
			t.Errorf("sql_parameterize(%q): expected %q to be replaced, got: %s", tt.input, tt.absent, result)
		}
	}
}

// ---- URL Sanitize tests ----

func TestURLSanitize(t *testing.T) {
	r := NewRegistry()
	tests := []struct {
		input    string
		absent   []string
		contains []string
	}{
		{
			input:    "Visit https://api.example.com/data?token=abc123&page=1",
			absent:   []string{"token=abc123"},
			contains: []string{"page=1"},
		},
		{
			input:    "https://example.com?api_key=secret&password=hunter2&q=hello",
			absent:   []string{"api_key=secret", "password=hunter2"},
			contains: []string{"q=hello"},
		},
		{
			input:    "URL: https://example.com/safe?name=test",
			absent:   []string{},
			contains: []string{"name=test"},
		},
		{
			input:    "https://example.com/path?secret=s3cr3t&auth=mytoken&key=k",
			absent:   []string{"secret=s3cr3t", "auth=mytoken", "key=k"},
			contains: []string{},
		},
	}
	for _, tt := range tests {
		result, err := r.Apply("url_sanitize", tt.input, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		for _, a := range tt.absent {
			if strings.Contains(result, a) {
				t.Errorf("url_sanitize(%q): expected %q to be removed, got: %s", tt.input, a, result)
			}
		}
		for _, c := range tt.contains {
			if !strings.Contains(result, c) {
				t.Errorf("url_sanitize(%q): expected %q to remain, got: %s", tt.input, c, result)
			}
		}
	}
}

// ---- HTML Strip tests ----

func TestHTMLStrip(t *testing.T) {
	r := NewRegistry()
	tests := []struct {
		input    string
		expected string
	}{
		{"<p>Hello</p>", "Hello"},
		{"<b>Bold</b> and <i>italic</i>", "Bold and italic"},
		{"<script>alert('xss')</script>Safe text", "Safe text"},
		{"<div><script type=\"text/javascript\">malicious();</script><p>Content</p></div>", "Content"},
		{"No HTML here", "No HTML here"},
	}
	for _, tt := range tests {
		result, err := r.Apply("html_strip", tt.input, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result != tt.expected {
			t.Errorf("html_strip(%q) = %q, want %q", tt.input, result, tt.expected)
		}
	}
}

// ---- Truncate tests ----

func TestTruncate(t *testing.T) {
	r := NewRegistry()
	long := strings.Repeat("a", 2000)

	tests := []struct {
		name      string
		input     string
		config    map[string]interface{}
		expectLen int
	}{
		{
			name:      "default max length 1000",
			input:     long,
			config:    nil,
			expectLen: 1000,
		},
		{
			name:      "custom max length 50",
			input:     long,
			config:    map[string]interface{}{"max_length": 50},
			expectLen: 50,
		},
		{
			name:      "content shorter than max",
			input:     "short",
			config:    map[string]interface{}{"max_length": 100},
			expectLen: 5,
		},
		{
			name:      "float64 max_length (JSON unmarshaling)",
			input:     long,
			config:    map[string]interface{}{"max_length": float64(100)},
			expectLen: 100,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := r.Apply("truncate", tt.input, tt.config)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(result) != tt.expectLen {
				t.Errorf("truncate: got length %d, want %d", len(result), tt.expectLen)
			}
		})
	}
}
