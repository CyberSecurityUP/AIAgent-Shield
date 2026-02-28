// Package cel provides a CEL (Common Expression Language) based rule engine
// that allows tenants to write custom evaluation rules without YAML playbooks.
//
// CEL expressions are evaluated against an interception context and produce
// a boolean result. When the expression evaluates to true, the associated
// action is taken.
//
// This is a lightweight implementation using Go's text/scanner and ast
// evaluation, providing a safe subset of CEL without requiring the
// full cel-go dependency. For production use with the full CEL spec,
// replace with github.com/google/cel-go.
package cel

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
)

// Rule is a CEL-based custom rule.
type Rule struct {
	ID          string
	Name        string
	Expression  string
	Action      decision.Decision
	DenyReason  string
	ErrorCode   string
	Severity    decision.Severity
	Enabled     bool
	compiled    *compiledExpr
}

// Engine evaluates CEL rules against interception contexts.
type Engine struct {
	rules []*Rule
}

// New creates a CEL engine with the given rules. Rules are compiled on creation.
func New(rules []*Rule) (*Engine, error) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		compiled, err := compile(r.Expression)
		if err != nil {
			return nil, fmt.Errorf("compiling rule %s: %w", r.ID, err)
		}
		r.compiled = compiled
	}
	return &Engine{rules: rules}, nil
}

// Evaluate runs all enabled rules against the context and returns fired rules.
func (e *Engine) Evaluate(ictx *intercept.Context) []decision.FiredRule {
	var fired []decision.FiredRule
	for _, r := range e.rules {
		if !r.Enabled || r.compiled == nil {
			continue
		}
		if r.compiled.eval(ictx) {
			fired = append(fired, decision.FiredRule{
				PlaybookID: r.ID,
				Decision:   r.Action,
				Severity:   r.Severity,
				DenyReason: r.DenyReason,
				ErrorCode:  r.ErrorCode,
				Evidence: []decision.Evidence{{
					MatchType: "cel",
					Snippet:   r.Expression,
				}},
			})
		}
	}
	return fired
}

// --- Simplified CEL expression compiler ---
// Supports: content.text.contains("x"), content.text.matches("regex"),
// metadata["key"] == "val", type == "user_input", size(content.text) > N,
// && (AND), || (OR), ! (NOT)

type compiledExpr struct {
	eval func(ictx *intercept.Context) bool
}

func compile(expr string) (*compiledExpr, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, fmt.Errorf("empty expression")
	}

	// Try to parse OR expressions.
	fn, err := parseOr(expr)
	if err != nil {
		return nil, err
	}
	return &compiledExpr{eval: fn}, nil
}

func parseOr(expr string) (func(*intercept.Context) bool, error) {
	parts := splitTopLevel(expr, "||")
	if len(parts) == 1 {
		return parseAnd(expr)
	}
	fns := make([]func(*intercept.Context) bool, len(parts))
	for i, p := range parts {
		fn, err := parseAnd(strings.TrimSpace(p))
		if err != nil {
			return nil, err
		}
		fns[i] = fn
	}
	return func(ictx *intercept.Context) bool {
		for _, fn := range fns {
			if fn(ictx) {
				return true
			}
		}
		return false
	}, nil
}

func parseAnd(expr string) (func(*intercept.Context) bool, error) {
	parts := splitTopLevel(expr, "&&")
	if len(parts) == 1 {
		return parseAtom(strings.TrimSpace(expr))
	}
	fns := make([]func(*intercept.Context) bool, len(parts))
	for i, p := range parts {
		fn, err := parseAtom(strings.TrimSpace(p))
		if err != nil {
			return nil, err
		}
		fns[i] = fn
	}
	return func(ictx *intercept.Context) bool {
		for _, fn := range fns {
			if !fn(ictx) {
				return false
			}
		}
		return true
	}, nil
}

func parseAtom(expr string) (func(*intercept.Context) bool, error) {
	// Handle negation.
	if strings.HasPrefix(expr, "!") {
		inner, err := parseAtom(strings.TrimSpace(expr[1:]))
		if err != nil {
			return nil, err
		}
		return func(ictx *intercept.Context) bool { return !inner(ictx) }, nil
	}

	// Handle parenthesized expression.
	if strings.HasPrefix(expr, "(") && strings.HasSuffix(expr, ")") {
		return parseOr(expr[1 : len(expr)-1])
	}

	// content.text.contains("string")
	if strings.HasPrefix(expr, "content.text.contains(") {
		val := extractStringArg(expr, "content.text.contains(")
		if val == "" {
			return nil, fmt.Errorf("invalid contains expression: %s", expr)
		}
		lower := strings.ToLower(val)
		return func(ictx *intercept.Context) bool {
			return strings.Contains(strings.ToLower(ictx.Content.Text), lower)
		}, nil
	}

	// content.text.matches("regex")
	if strings.HasPrefix(expr, "content.text.matches(") {
		val := extractStringArg(expr, "content.text.matches(")
		if val == "" {
			return nil, fmt.Errorf("invalid matches expression: %s", expr)
		}
		re, err := regexp.Compile(val)
		if err != nil {
			return nil, fmt.Errorf("invalid regex in matches: %w", err)
		}
		return func(ictx *intercept.Context) bool {
			return re.MatchString(ictx.Content.Text)
		}, nil
	}

	// size(content.text) > N or size(content.text) >= N
	if strings.HasPrefix(expr, "size(content.text)") {
		rest := strings.TrimSpace(expr[len("size(content.text)"):])
		var op string
		var n int
		if strings.HasPrefix(rest, ">=") {
			op = ">="
			fmt.Sscanf(rest[2:], "%d", &n)
		} else if strings.HasPrefix(rest, ">") {
			op = ">"
			fmt.Sscanf(rest[1:], "%d", &n)
		} else if strings.HasPrefix(rest, "<=") {
			op = "<="
			fmt.Sscanf(rest[2:], "%d", &n)
		} else if strings.HasPrefix(rest, "<") {
			op = "<"
			fmt.Sscanf(rest[1:], "%d", &n)
		} else if strings.HasPrefix(rest, "==") {
			op = "=="
			fmt.Sscanf(rest[2:], "%d", &n)
		} else {
			return nil, fmt.Errorf("invalid size comparison: %s", expr)
		}
		return func(ictx *intercept.Context) bool {
			sz := len(ictx.Content.Text)
			switch op {
			case ">":
				return sz > n
			case ">=":
				return sz >= n
			case "<":
				return sz < n
			case "<=":
				return sz <= n
			case "==":
				return sz == n
			}
			return false
		}, nil
	}

	// metadata["key"] == "value"
	if strings.HasPrefix(expr, "metadata[") {
		key, val, found := parseMetadataComparison(expr)
		if !found {
			return nil, fmt.Errorf("invalid metadata expression: %s", expr)
		}
		return func(ictx *intercept.Context) bool {
			return ictx.GetMetaString(key) == val
		}, nil
	}

	// type == "user_input" etc.
	if strings.HasPrefix(expr, "type") {
		rest := strings.TrimSpace(expr[4:]) // skip "type"
		if strings.HasPrefix(rest, "==") {
			rest = strings.TrimSpace(rest[2:]) // skip "=="
			rest = strings.Trim(rest, "\"")
			norm := strings.ToLower(strings.ReplaceAll(rest, "_", ""))
			return func(ictx *intercept.Context) bool {
				actual := strings.ToLower(strings.ReplaceAll(ictx.Type.String(), "_", ""))
				return actual == norm
			}, nil
		}
	}

	// true/false literals
	if expr == "true" {
		return func(*intercept.Context) bool { return true }, nil
	}
	if expr == "false" {
		return func(*intercept.Context) bool { return false }, nil
	}

	return nil, fmt.Errorf("unsupported expression: %s", expr)
}

func extractStringArg(expr, prefix string) string {
	rest := expr[len(prefix):]
	if !strings.HasSuffix(rest, ")") {
		return ""
	}
	rest = rest[:len(rest)-1]
	rest = strings.TrimSpace(rest)
	if len(rest) >= 2 && rest[0] == '"' && rest[len(rest)-1] == '"' {
		s := rest[1 : len(rest)-1]
		// Unescape common escape sequences.
		s = strings.ReplaceAll(s, `\\`, "\x00") // placeholder
		s = strings.ReplaceAll(s, `\"`, `"`)
		s = strings.ReplaceAll(s, `\n`, "\n")
		s = strings.ReplaceAll(s, `\t`, "\t")
		s = strings.ReplaceAll(s, "\x00", `\`) // restore single backslash
		return s
	}
	return ""
}

func parseMetadataComparison(expr string) (key, val string, ok bool) {
	// metadata["key"] == "value"
	start := strings.Index(expr, "[\"")
	if start < 0 {
		return "", "", false
	}
	end := strings.Index(expr[start:], "\"]")
	if end < 0 {
		return "", "", false
	}
	key = expr[start+2 : start+end]

	rest := strings.TrimSpace(expr[start+end+2:])
	if !strings.HasPrefix(rest, "==") {
		return "", "", false
	}
	rest = strings.TrimSpace(rest[2:])
	if len(rest) >= 2 && rest[0] == '"' && rest[len(rest)-1] == '"' {
		val = rest[1 : len(rest)-1]
		return key, val, true
	}
	return "", "", false
}

// splitTopLevel splits on an operator, but respects parentheses and strings.
func splitTopLevel(expr, op string) []string {
	var parts []string
	depth := 0
	inStr := false
	last := 0

	for i := 0; i < len(expr); i++ {
		switch expr[i] {
		case '"':
			inStr = !inStr
		case '(':
			if !inStr {
				depth++
			}
		case ')':
			if !inStr {
				depth--
			}
		}
		if !inStr && depth == 0 && i+len(op) <= len(expr) && expr[i:i+len(op)] == op {
			parts = append(parts, expr[last:i])
			last = i + len(op)
			i += len(op) - 1
		}
	}
	parts = append(parts, expr[last:])
	return parts
}
