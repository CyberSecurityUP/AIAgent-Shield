package tool

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
	"github.com/agentshield/agentshield/pkg/pipeline"
)

// PathTraversalInterceptor returns an interceptor that blocks file tool calls
// attempting path traversal. It rejects paths containing ".." components and
// ensures the cleaned, absolute path falls within one of the allowedPaths
// prefixes. If allowedPaths is empty, only the traversal check is performed.
func PathTraversalInterceptor(allowedPaths []string) pipeline.Interceptor {
	// Pre-clean allowed paths.
	cleaned := make([]string, 0, len(allowedPaths))
	for _, p := range allowedPaths {
		c := filepath.Clean(p)
		// Ensure the allowed path ends with a separator for prefix matching,
		// unless it's the root "/".
		cleaned = append(cleaned, c)
	}

	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.ToolCallFile {
				return next(ctx, ictx)
			}

			filePath := ictx.Content.FilePath
			if filePath == "" {
				return next(ctx, ictx)
			}

			// Reject any path that contains ".." components before cleaning.
			// This catches explicit traversal attempts even when the cleaned
			// path might look innocent.
			if containsTraversal(filePath) {
				return decision.DenyResult("path_traversal",
					fmt.Sprintf("path traversal detected in %q", truncate(filePath, 120))), nil
			}

			// Clean the path for prefix checks.
			cleanedPath := filepath.Clean(filePath)

			// If allowed paths are configured, verify the target is under one of them.
			if len(cleaned) > 0 {
				allowed := false
				for _, ap := range cleaned {
					if cleanedPath == ap || strings.HasPrefix(cleanedPath, ap+string(filepath.Separator)) {
						allowed = true
						break
					}
				}
				if !allowed {
					return decision.DenyResult("path_not_allowed",
						fmt.Sprintf("path %q is outside allowed directories", cleanedPath)), nil
				}
			}

			return next(ctx, ictx)
		}
	}
}

// containsTraversal checks if a path string contains ".." traversal sequences.
func containsTraversal(path string) bool {
	// Split on both forward and backward slashes.
	parts := strings.FieldsFunc(path, func(r rune) bool {
		return r == '/' || r == '\\'
	})
	for _, part := range parts {
		if part == ".." {
			return true
		}
	}
	return false
}

// defaultSensitivePatterns are file patterns commonly considered sensitive.
var defaultSensitivePatterns = []string{
	`/etc/passwd`,
	`/etc/shadow`,
	`/etc/sudoers`,
	`.ssh/`,
	`.env`,
	`.git/config`,
	`id_rsa`,
	`id_ed25519`,
	`credentials`,
	`.aws/`,
	`.kube/config`,
	`known_hosts`,
	`authorized_keys`,
	`.gnupg/`,
	`.pgpass`,
	`.netrc`,
	`htpasswd`,
	`private_key`,
	`.pem`,
}

// SensitiveFileInterceptor returns an interceptor that blocks file tool calls
// targeting files that match sensitive patterns. Custom patterns are added on
// top of built-in defaults. Patterns are matched as substrings (case-insensitive)
// or as regular expressions if they start with "^" or contain regex metacharacters.
func SensitiveFileInterceptor(sensitivePatterns []string) pipeline.Interceptor {
	allPatterns := append(defaultSensitivePatterns, sensitivePatterns...)

	// Separate into literal substrings and compiled regexes.
	type matcher struct {
		literal string         // non-empty for substring match
		re      *regexp.Regexp // non-nil for regex match
	}

	matchers := make([]matcher, 0, len(allPatterns))
	for _, p := range allPatterns {
		// Treat as regex if it starts with ^ or contains common regex metacharacters.
		if isRegexPattern(p) {
			if re, err := regexp.Compile("(?i)" + p); err == nil {
				matchers = append(matchers, matcher{re: re})
			}
			continue
		}
		matchers = append(matchers, matcher{literal: strings.ToLower(p)})
	}

	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.ToolCallFile {
				return next(ctx, ictx)
			}

			filePath := ictx.Content.FilePath
			if filePath == "" {
				return next(ctx, ictx)
			}

			lowerPath := strings.ToLower(filePath)

			for _, m := range matchers {
				if m.re != nil {
					if m.re.MatchString(filePath) {
						return decision.DenyResult("sensitive_file",
							fmt.Sprintf("access to sensitive file %q blocked (pattern: %s)", truncate(filePath, 120), m.re.String())), nil
					}
				} else {
					if strings.Contains(lowerPath, m.literal) {
						return decision.DenyResult("sensitive_file",
							fmt.Sprintf("access to sensitive file %q blocked (pattern: %s)", truncate(filePath, 120), m.literal)), nil
					}
				}
			}

			return next(ctx, ictx)
		}
	}
}

// isRegexPattern returns true if the pattern looks like a regular expression
// rather than a simple substring.
func isRegexPattern(p string) bool {
	return strings.HasPrefix(p, "^") || strings.ContainsAny(p, "[](){}+?\\*$")
}
