// Package input provides pipeline interceptors for user input validation,
// including prompt injection detection, PII detection, content safety checks,
// and token limit enforcement.
package input

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/agentshield/agentshield/internal/detection"
	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
	"github.com/agentshield/agentshield/pkg/pipeline"
)

// PromptInjectionInterceptor returns an interceptor that uses heuristic prompt
// injection detection to block suspicious user inputs. If the detection
// confidence meets or exceeds the given threshold, the request is denied.
// Only acts on UserInput intercept types; all others pass through.
func PromptInjectionInterceptor(threshold float64) pipeline.Interceptor {
	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.UserInput {
				return next(ctx, ictx)
			}

			detected, confidence, patterns := detection.DetectPromptInjection(ictx.Content.Text)
			if detected && confidence >= threshold {
				return decision.DenyResult(
					"prompt_injection",
					fmt.Sprintf("prompt injection detected (confidence=%.2f, patterns=%s)",
						confidence, strings.Join(patterns, ", ")),
				), nil
			}

			return next(ctx, ictx)
		}
	}
}

// PIIDetectionInterceptor returns an interceptor that scans user input for
// personally identifiable information (PII). If any PII is found, a SANITIZE
// result is returned with evidence for each match. Only acts on UserInput
// intercept types; all others pass through.
func PIIDetectionInterceptor() pipeline.Interceptor {
	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.UserInput {
				return next(ctx, ictx)
			}

			matches := detection.DetectPII(ictx.Content.Text)
			if len(matches) == 0 {
				return next(ctx, ictx)
			}

			// Build evidence from each PII match.
			evidence := make([]decision.Evidence, len(matches))
			for i, m := range matches {
				evidence[i] = decision.Evidence{
					MatchType: "pii_" + m.Type,
					Snippet:   m.Value,
					Location:  fmt.Sprintf("offset=%d length=%d", m.Position, m.Length),
				}
			}

			return &decision.Result{
				Decision: decision.Sanitize,
				FiredRules: []decision.FiredRule{
					{
						PlaybookID: "pii_detection",
						Decision:   decision.Sanitize,
						Severity:   decision.SeverityMedium,
						Evidence:   evidence,
					},
				},
				Sanitizations: []decision.SanitizationAction{
					{
						SanitizerName: "pii_redactor",
						Config: map[string]interface{}{
							"pii_count": len(matches),
						},
					},
				},
			}, nil
		}
	}
}

// ContentSafetyInterceptor returns an interceptor that checks user input
// against a list of dangerous content patterns (regular expressions). If any
// pattern matches, the request is denied. Only acts on UserInput intercept
// types; all others pass through.
//
// Patterns are compiled once when the interceptor is created. Invalid regex
// patterns are silently skipped.
func ContentSafetyInterceptor(patterns []string) pipeline.Interceptor {
	// Pre-compile all regex patterns.
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	rawPatterns := make([]string, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			continue
		}
		compiled = append(compiled, re)
		rawPatterns = append(rawPatterns, p)
	}

	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.UserInput {
				return next(ctx, ictx)
			}

			for i, re := range compiled {
				if re.MatchString(ictx.Content.Text) {
					return decision.DenyResult(
						"content_safety",
						fmt.Sprintf("content matched unsafe pattern: %s", rawPatterns[i]),
					), nil
				}
			}

			return next(ctx, ictx)
		}
	}
}

// TokenLimitInterceptor returns an interceptor that estimates the token count
// of user input text (using an approximation of ~4 characters per token) and
// denies the request if it exceeds the specified maximum. Only acts on
// UserInput intercept types; all others pass through.
func TokenLimitInterceptor(maxTokens int) pipeline.Interceptor {
	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.UserInput {
				return next(ctx, ictx)
			}

			estimatedTokens := len(ictx.Content.Text) / 4
			if estimatedTokens > maxTokens {
				return decision.DenyResult(
					"token_limit",
					fmt.Sprintf("estimated token count %d exceeds limit of %d", estimatedTokens, maxTokens),
				), nil
			}

			return next(ctx, ictx)
		}
	}
}
