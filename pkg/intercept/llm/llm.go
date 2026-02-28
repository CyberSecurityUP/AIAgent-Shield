// Package llm provides pipeline interceptors for LLM request and response
// validation, including system prompt guard, model override checks,
// response leakage detection, and response length enforcement.
package llm

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
	"github.com/agentshield/agentshield/pkg/pipeline"
)

// SystemPromptGuardInterceptor returns an interceptor that checks LLM requests
// for system prompt override attempts. Each pattern is compiled as a
// case-insensitive regular expression. If any pattern matches the request
// content, the request is denied. Only acts on LLMRequest intercept types;
// all others pass through.
//
// Invalid regex patterns are silently skipped.
func SystemPromptGuardInterceptor(patterns []string) pipeline.Interceptor {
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
			if ictx.Type != intercept.LLMRequest {
				return next(ctx, ictx)
			}

			text := ictx.Content.Text
			for i, re := range compiled {
				if re.MatchString(text) {
					return decision.DenyResult(
						"system_prompt_override",
						fmt.Sprintf("system prompt override attempt detected (pattern: %s)", rawPatterns[i]),
					), nil
				}
			}

			return next(ctx, ictx)
		}
	}
}

// ModelOverrideInterceptor returns an interceptor that checks whether the LLM
// model specified in the request metadata ("llm.model") is in the provided
// allowlist. If the model is not allowed, the request is denied. If no model
// metadata is present, the request passes through. Only acts on LLMRequest
// intercept types; all others pass through.
func ModelOverrideInterceptor(allowedModels []string) pipeline.Interceptor {
	allowed := make(map[string]bool, len(allowedModels))
	for _, m := range allowedModels {
		allowed[strings.ToLower(m)] = true
	}

	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.LLMRequest {
				return next(ctx, ictx)
			}

			model := ictx.GetMetaString("llm.model")
			if model == "" {
				return next(ctx, ictx)
			}

			if !allowed[strings.ToLower(model)] {
				return decision.DenyResult(
					"model_not_allowed",
					fmt.Sprintf("model %q is not in the allowed list", model),
				), nil
			}

			return next(ctx, ictx)
		}
	}
}

// ResponseLeakageInterceptor returns an interceptor that scans LLM responses
// for sensitive data patterns. Each pattern is compiled as a regular
// expression. If any pattern matches the response content, the request is
// denied. Only acts on LLMResponse intercept types; all others pass through.
//
// Invalid regex patterns are silently skipped.
func ResponseLeakageInterceptor(sensitivePatterns []string) pipeline.Interceptor {
	compiled := make([]*regexp.Regexp, 0, len(sensitivePatterns))
	rawPatterns := make([]string, 0, len(sensitivePatterns))
	for _, p := range sensitivePatterns {
		re, err := regexp.Compile(p)
		if err != nil {
			continue
		}
		compiled = append(compiled, re)
		rawPatterns = append(rawPatterns, p)
	}

	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.LLMResponse {
				return next(ctx, ictx)
			}

			text := ictx.Content.Text
			for i, re := range compiled {
				if re.MatchString(text) {
					return decision.DenyResult(
						"response_leakage",
						fmt.Sprintf("response contains sensitive data (pattern: %s)", rawPatterns[i]),
					), nil
				}
			}

			return next(ctx, ictx)
		}
	}
}

// MaxResponseLengthInterceptor returns an interceptor that denies LLM
// responses that exceed the specified maximum length (in bytes). Only acts on
// LLMResponse intercept types; all others pass through.
func MaxResponseLengthInterceptor(maxLen int) pipeline.Interceptor {
	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.LLMResponse {
				return next(ctx, ictx)
			}

			if len(ictx.Content.Text) > maxLen {
				return decision.DenyResult(
					"response_too_long",
					fmt.Sprintf("response length %d exceeds maximum of %d", len(ictx.Content.Text), maxLen),
				), nil
			}

			return next(ctx, ictx)
		}
	}
}
