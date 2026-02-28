package tool

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
	"github.com/agentshield/agentshield/pkg/pipeline"
)

// ShellBlocklistInterceptor returns an interceptor that blocks shell tool calls
// whose command matches any entry in the blocklist. The check is case-insensitive
// and examines both ictx.Content.Command (the binary name) and ictx.Content.Text
// (the full command line).
func ShellBlocklistInterceptor(blockedCommands []string) pipeline.Interceptor {
	// Normalize to lowercase for case-insensitive matching.
	blocked := make(map[string]struct{}, len(blockedCommands))
	for _, cmd := range blockedCommands {
		blocked[strings.ToLower(strings.TrimSpace(cmd))] = struct{}{}
	}

	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.ToolCallShell {
				return next(ctx, ictx)
			}

			// Check the explicit command field.
			cmd := strings.ToLower(strings.TrimSpace(ictx.Content.Command))
			if cmd != "" {
				// Extract the base command name (handle paths like /usr/bin/rm).
				baseName := cmd
				if idx := strings.LastIndex(cmd, "/"); idx >= 0 {
					baseName = cmd[idx+1:]
				}
				if _, found := blocked[baseName]; found {
					return decision.DenyResult("shell_blocked_command",
						fmt.Sprintf("command %q is blocked", baseName)), nil
				}
			}

			// Also check the full text for the blocked command as the first token.
			text := strings.ToLower(strings.TrimSpace(ictx.Content.Text))
			if text != "" {
				firstToken := text
				if idx := strings.IndexAny(text, " \t"); idx >= 0 {
					firstToken = text[:idx]
				}
				// Strip any path prefix from the first token.
				if idx := strings.LastIndex(firstToken, "/"); idx >= 0 {
					firstToken = firstToken[idx+1:]
				}
				if _, found := blocked[firstToken]; found {
					return decision.DenyResult("shell_blocked_command",
						fmt.Sprintf("command %q is blocked", firstToken)), nil
				}
			}

			return next(ctx, ictx)
		}
	}
}

// injectionPatterns are regular expressions that detect shell metacharacter
// injection in command arguments.
var injectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\|`),            // pipe
	regexp.MustCompile("`"),             // backtick substitution
	regexp.MustCompile(`\$\(`),          // $() command substitution
	regexp.MustCompile(`\$\{`),          // ${} variable expansion
	regexp.MustCompile(`&&`),            // logical AND chaining
	regexp.MustCompile(`\|\|`),          // logical OR chaining
	regexp.MustCompile(`;`),             // command separator
	regexp.MustCompile(`>\s*`),          // output redirection
	regexp.MustCompile(`<\s*`),          // input redirection
	regexp.MustCompile(`\n`),            // newline injection
	regexp.MustCompile(`\r`),            // carriage return injection
	regexp.MustCompile(`\x00`),          // null byte injection
}

// CommandInjectionInterceptor returns an interceptor that detects shell
// metacharacters and injection patterns in command arguments. It inspects
// each entry in ictx.Content.Args and ictx.Content.Text for dangerous
// shell operators that could allow command injection.
func CommandInjectionInterceptor() pipeline.Interceptor {
	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.ToolCallShell {
				return next(ctx, ictx)
			}

			// Check each argument individually.
			for _, arg := range ictx.Content.Args {
				if pattern := matchesInjection(arg); pattern != "" {
					return decision.DenyResult("shell_injection",
						fmt.Sprintf("potential command injection detected in argument: pattern %q matched in %q", pattern, truncate(arg, 80))), nil
				}
			}

			// Also check the full text for injection patterns, but only the
			// portion after the first whitespace-separated token (the command itself).
			text := ictx.Content.Text
			if text != "" {
				argsPart := text
				if idx := strings.IndexAny(text, " \t"); idx >= 0 {
					argsPart = text[idx+1:]
				} else {
					// No arguments in text -- just the command, nothing to check.
					argsPart = ""
				}
				if argsPart != "" {
					if pattern := matchesInjection(argsPart); pattern != "" {
						return decision.DenyResult("shell_injection",
							fmt.Sprintf("potential command injection detected in command text: pattern %q matched", pattern)), nil
					}
				}
			}

			return next(ctx, ictx)
		}
	}
}

// matchesInjection checks a string against all injection patterns and returns
// the matched pattern string, or empty if none matched.
func matchesInjection(s string) string {
	for _, re := range injectionPatterns {
		if re.MatchString(s) {
			return re.String()
		}
	}
	return ""
}

// truncate shortens a string for display in error messages.
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
