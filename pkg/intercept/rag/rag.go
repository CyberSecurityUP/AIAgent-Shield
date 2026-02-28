// Package rag provides interception middleware for RAG (Retrieval-Augmented
// Generation) pipelines. It includes interceptors for query injection
// detection, PII filtering in retrieved documents, data poisoning pattern
// matching, and result size limiting.
package rag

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

// QueryInjectionInterceptor returns an interceptor that detects prompt
// injection attacks in RAG queries. It only acts on RAGQuery intercept types.
// If a prompt injection is detected with confidence >= threshold, the request
// is denied. Otherwise, execution continues to the next handler.
func QueryInjectionInterceptor(threshold float64) pipeline.Interceptor {
	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.RAGQuery {
				return next(ctx, ictx)
			}

			// Determine the text to inspect. Use Content.Text as the
			// primary source; fall back to Content.Query for DB-style
			// RAG queries.
			text := ictx.Content.Text
			if text == "" {
				text = ictx.Content.Query
			}

			if text == "" {
				return next(ctx, ictx)
			}

			detected, confidence, patterns := detection.DetectPromptInjection(text)
			if detected && confidence >= threshold {
				return decision.DenyResult(
					"rag_query_injection",
					fmt.Sprintf("prompt injection detected in RAG query (confidence: %.2f, patterns: %s)",
						confidence, strings.Join(patterns, ", ")),
				), nil
			}

			return next(ctx, ictx)
		}
	}
}

// ResultPIIInterceptor returns an interceptor that scans RAG results for
// personally identifiable information (PII). It only acts on RAGResult
// intercept types. When PII is found, a SANITIZE decision is returned with
// evidence describing each match. When no PII is detected, execution
// continues to the next handler.
func ResultPIIInterceptor() pipeline.Interceptor {
	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.RAGResult {
				return next(ctx, ictx)
			}

			text := ictx.Content.Text
			if text == "" {
				return next(ctx, ictx)
			}

			matches := detection.DetectPII(text)
			if len(matches) == 0 {
				return next(ctx, ictx)
			}

			// Build evidence from PII matches.
			evidence := make([]decision.Evidence, len(matches))
			for i, m := range matches {
				evidence[i] = decision.Evidence{
					MatchType: "pii",
					Snippet:   m.Value,
					Location:  fmt.Sprintf("offset %d, length %d", m.Position, m.Length),
				}
			}

			return &decision.Result{
				Decision: decision.Sanitize,
				FiredRules: []decision.FiredRule{
					{
						PlaybookID: "rag_result_pii",
						Decision:   decision.Sanitize,
						Severity:   decision.SeverityHigh,
						Evidence:   evidence,
					},
				},
				Sanitizations: []decision.SanitizationAction{
					{
						SanitizerName: "pii_redactor",
						Config: map[string]interface{}{
							"pii_types": piiTypes(matches),
						},
					},
				},
			}, nil
		}
	}
}

// piiTypes extracts unique PII type labels from a slice of PII matches.
func piiTypes(matches []detection.PIIMatch) []string {
	seen := make(map[string]bool)
	var types []string
	for _, m := range matches {
		if !seen[m.Type] {
			seen[m.Type] = true
			types = append(types, m.Type)
		}
	}
	return types
}

// ResultPoisoningInterceptor returns an interceptor that scans RAG results for
// data poisoning patterns -- injected instructions, hidden prompts, or other
// adversarial content embedded in retrieved documents. It only acts on
// RAGResult intercept types. Each pattern string is compiled as a regular
// expression. When any pattern matches, the result is denied.
func ResultPoisoningInterceptor(patterns []string) pipeline.Interceptor {
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		compiled = append(compiled, regexp.MustCompile(p))
	}

	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.RAGResult {
				return next(ctx, ictx)
			}

			text := ictx.Content.Text
			if text == "" {
				return next(ctx, ictx)
			}

			var matched []string
			for _, re := range compiled {
				if re.MatchString(text) {
					matched = append(matched, re.String())
				}
			}

			if len(matched) == 0 {
				return next(ctx, ictx)
			}

			return decision.DenyResult(
				"rag_result_poisoning",
				fmt.Sprintf("data poisoning patterns detected in RAG result: %s",
					strings.Join(matched, ", ")),
			), nil
		}
	}
}

// MaxResultSizeInterceptor returns an interceptor that denies RAG results
// whose content exceeds a byte size limit. It only acts on RAGResult intercept
// types. The size is measured as len(Content.Text). Results within the limit
// are passed through to the next handler.
func MaxResultSizeInterceptor(maxBytes int) pipeline.Interceptor {
	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.RAGResult {
				return next(ctx, ictx)
			}

			if len(ictx.Content.Text) > maxBytes {
				return decision.DenyResult(
					"rag_result_too_large",
					fmt.Sprintf("RAG result size %d bytes exceeds limit of %d bytes",
						len(ictx.Content.Text), maxBytes),
				), nil
			}

			return next(ctx, ictx)
		}
	}
}
