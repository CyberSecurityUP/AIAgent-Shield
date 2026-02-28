// Package sanitizer provides a registry of content sanitization functions
// used to transform content when a SANITIZE decision is made.
package sanitizer

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Func is the signature for a sanitization function.
type Func func(content string, config map[string]interface{}) (string, error)

// Registry holds all available sanitizers (built-in + custom).
type Registry struct {
	sanitizers map[string]Func
}

// NewRegistry creates a registry with built-in sanitizers pre-registered.
func NewRegistry() *Registry {
	r := &Registry{
		sanitizers: make(map[string]Func),
	}
	r.Register("pii_redact", piiRedact)
	r.Register("secret_mask", secretMask)
	r.Register("sql_parameterize", sqlParameterize)
	r.Register("url_sanitize", urlSanitize)
	r.Register("html_strip", htmlStrip)
	r.Register("truncate", truncate)
	return r
}

// Register adds or replaces a sanitizer in the registry.
func (r *Registry) Register(name string, fn Func) {
	r.sanitizers[name] = fn
}

// Apply runs the named sanitizer on the given content with the provided config.
// Returns an error if the sanitizer is not found.
func (r *Registry) Apply(name string, content string, config map[string]interface{}) (string, error) {
	fn, ok := r.sanitizers[name]
	if !ok {
		return "", fmt.Errorf("sanitizer %q not found", name)
	}
	return fn(content, config)
}

// Has returns true if a sanitizer with the given name is registered.
func (r *Registry) Has(name string) bool {
	_, ok := r.sanitizers[name]
	return ok
}

// ---- Built-in sanitizers ----

var (
	// SSN: XXX-XX-XXXX
	ssnPattern = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	// Credit card: groups of 4 digits separated by dashes or spaces, or 16 consecutive digits.
	ccPattern = regexp.MustCompile(`\b\d{4}[-\s]\d{4}[-\s]\d{4}[-\s]\d{4}\b|\b\d{16}\b`)
	// Email
	emailPattern = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	// Phone: various formats including +1 (555) 123-4567, 555-123-4567, (555) 123-4567, etc.
	phonePattern = regexp.MustCompile(`(?:\+\d{1,3}[\s-]?)?\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}\b`)
)

func piiRedact(content string, _ map[string]interface{}) (string, error) {
	result := ssnPattern.ReplaceAllString(content, "[REDACTED-SSN]")
	result = ccPattern.ReplaceAllString(result, "[REDACTED-CC]")
	result = emailPattern.ReplaceAllString(result, "[REDACTED-EMAIL]")
	result = phonePattern.ReplaceAllString(result, "[REDACTED-PHONE]")
	return result, nil
}

var (
	// Patterns for API keys, tokens, passwords, and bearer tokens.
	secretKeyPattern = regexp.MustCompile(`\b(sk-[A-Za-z0-9]{20,}|pk-[A-Za-z0-9]{20,}|api_[A-Za-z0-9]{16,}|token_[A-Za-z0-9]{16,})`)
	bearerPattern    = regexp.MustCompile(`Bearer\s+[A-Za-z0-9\-._~+/]+=*`)
	passwordPattern  = regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[:=]\s*\S+`)
)

func secretMask(content string, _ map[string]interface{}) (string, error) {
	result := secretKeyPattern.ReplaceAllString(content, "[SECRET-MASKED]")
	result = bearerPattern.ReplaceAllString(result, "[SECRET-MASKED]")
	result = passwordPattern.ReplaceAllString(result, "[SECRET-MASKED]")
	return result, nil
}

var (
	// SQL string literals: single-quoted strings (handles escaped quotes inside).
	sqlStringLiteral = regexp.MustCompile(`'(?:[^'\\]|\\.)*'`)
	// SQL numeric literals: standalone numbers (integer or float) that appear in SQL context.
	sqlNumericLiteral = regexp.MustCompile(`\b\d+(?:\.\d+)?\b`)
)

func sqlParameterize(content string, _ map[string]interface{}) (string, error) {
	// Replace string literals first.
	result := sqlStringLiteral.ReplaceAllString(content, "?")
	// Replace numeric literals, but not those that are part of SQL keywords or identifiers.
	// We use a callback to avoid replacing numbers inside keywords.
	result = sqlNumericLiteral.ReplaceAllStringFunc(result, func(match string) string {
		return "?"
	})
	return result, nil
}

var (
	// URL pattern to find URLs in text.
	urlPattern = regexp.MustCompile(`https?://[^\s"'<>]+`)
	// Sensitive query parameter names.
	sensitiveParams = map[string]bool{
		"token":    true,
		"key":      true,
		"api_key":  true,
		"secret":   true,
		"password": true,
		"auth":     true,
	}
)

func urlSanitize(content string, _ map[string]interface{}) (string, error) {
	result := urlPattern.ReplaceAllStringFunc(content, func(rawURL string) string {
		parsed, err := url.Parse(rawURL)
		if err != nil {
			return rawURL
		}
		query := parsed.Query()
		changed := false
		for param := range query {
			if sensitiveParams[strings.ToLower(param)] {
				query.Del(param)
				changed = true
			}
		}
		if !changed {
			return rawURL
		}
		parsed.RawQuery = query.Encode()
		return parsed.String()
	})
	return result, nil
}

var (
	// Script tags and their content.
	scriptPattern = regexp.MustCompile(`(?is)<script[^>]*>.*?</script>`)
	// Style tags and their content.
	stylePattern = regexp.MustCompile(`(?is)<style[^>]*>.*?</style>`)
	// All HTML tags.
	htmlTagPattern = regexp.MustCompile(`<[^>]+>`)
)

func htmlStrip(content string, _ map[string]interface{}) (string, error) {
	result := scriptPattern.ReplaceAllString(content, "")
	result = stylePattern.ReplaceAllString(result, "")
	result = htmlTagPattern.ReplaceAllString(result, "")
	return result, nil
}

func truncate(content string, config map[string]interface{}) (string, error) {
	maxLength := 1000 // default
	if config != nil {
		if ml, ok := config["max_length"]; ok {
			switch v := ml.(type) {
			case int:
				maxLength = v
			case float64:
				maxLength = int(v)
			case int64:
				maxLength = int(v)
			}
		}
	}
	if len(content) <= maxLength {
		return content, nil
	}
	return content[:maxLength], nil
}
