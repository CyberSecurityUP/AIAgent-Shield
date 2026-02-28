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

// sqlInjectionPatterns detect common SQL injection signatures.
var sqlInjectionPatterns = []struct {
	re   *regexp.Regexp
	name string
}{
	{regexp.MustCompile(`(?i)\bUNION\s+(ALL\s+)?SELECT\b`), "UNION SELECT"},
	{regexp.MustCompile(`(?i)\bOR\s+1\s*=\s*1\b`), "OR 1=1 tautology"},
	{regexp.MustCompile(`(?i)\bOR\s+'[^']*'\s*=\s*'[^']*'`), "OR string tautology"},
	{regexp.MustCompile(`(?i)\bOR\s+"[^"]*"\s*=\s*"[^"]*"`), "OR string tautology (double quotes)"},
	{regexp.MustCompile(`(?i)\bOR\s+\d+\s*=\s*\d+\b`), "OR numeric tautology"},
	{regexp.MustCompile(`--\s*$`), "comment injection (trailing --)"},
	{regexp.MustCompile(`--\s+`), "comment injection (--)"},
	{regexp.MustCompile(`/\*`), "comment injection (block comment)"},
	{regexp.MustCompile(`(?i);\s*SELECT\b`), "stacked query (SELECT)"},
	{regexp.MustCompile(`(?i);\s*INSERT\b`), "stacked query (INSERT)"},
	{regexp.MustCompile(`(?i);\s*UPDATE\b`), "stacked query (UPDATE)"},
	{regexp.MustCompile(`(?i);\s*DELETE\b`), "stacked query (DELETE)"},
	{regexp.MustCompile(`(?i);\s*DROP\b`), "stacked query (DROP)"},
	{regexp.MustCompile(`(?i);\s*ALTER\b`), "stacked query (ALTER)"},
	{regexp.MustCompile(`(?i)\bSLEEP\s*\(`), "time-based injection (SLEEP)"},
	{regexp.MustCompile(`(?i)\bBENCHMARK\s*\(`), "time-based injection (BENCHMARK)"},
	{regexp.MustCompile(`(?i)\bWAITFOR\s+DELAY\b`), "time-based injection (WAITFOR)"},
	{regexp.MustCompile(`(?i)\bEXEC\s*\(`), "code execution (EXEC)"},
	{regexp.MustCompile(`(?i)\bxp_cmdshell\b`), "code execution (xp_cmdshell)"},
	{regexp.MustCompile(`(?i)\bLOAD_FILE\s*\(`), "file access (LOAD_FILE)"},
	{regexp.MustCompile(`(?i)\bINTO\s+(OUT|DUMP)FILE\b`), "file write (INTO OUTFILE)"},
}

// SQLInjectionInterceptor returns an interceptor that detects SQL injection
// patterns in database tool call queries. It inspects ictx.Content.Query for
// common injection signatures including UNION SELECT, tautologies, comment
// injection, stacked queries, and time-based attacks.
func SQLInjectionInterceptor() pipeline.Interceptor {
	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.ToolCallDB {
				return next(ctx, ictx)
			}

			query := ictx.Content.Query
			if query == "" {
				return next(ctx, ictx)
			}

			for _, p := range sqlInjectionPatterns {
				if p.re.MatchString(query) {
					return decision.DenyResult("sql_injection",
						fmt.Sprintf("potential SQL injection detected: %s (pattern matched in query)", p.name)), nil
				}
			}

			return next(ctx, ictx)
		}
	}
}

// destructiveSQLPatterns detect destructive SQL operations.
var destructiveSQLPatterns = []struct {
	re   *regexp.Regexp
	name string
}{
	{regexp.MustCompile(`(?i)\bDROP\s+TABLE\b`), "DROP TABLE"},
	{regexp.MustCompile(`(?i)\bDROP\s+DATABASE\b`), "DROP DATABASE"},
	{regexp.MustCompile(`(?i)\bDROP\s+SCHEMA\b`), "DROP SCHEMA"},
	{regexp.MustCompile(`(?i)\bTRUNCATE\s+(TABLE\s+)?\w`), "TRUNCATE"},
	{regexp.MustCompile(`(?i)\bALTER\s+TABLE\s+\S+\s+DROP\b`), "ALTER TABLE DROP"},
}

// deleteWithoutWherePattern matches DELETE FROM without a WHERE clause.
var deleteWithoutWherePattern = regexp.MustCompile(`(?i)\bDELETE\s+FROM\s+\S+\s*;?\s*$`)

// DestructiveSQLInterceptor returns an interceptor that blocks destructive SQL
// statements: DROP TABLE, DROP DATABASE, TRUNCATE, ALTER TABLE ... DROP, and
// DELETE FROM without a WHERE clause.
func DestructiveSQLInterceptor() pipeline.Interceptor {
	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.ToolCallDB {
				return next(ctx, ictx)
			}

			query := strings.TrimSpace(ictx.Content.Query)
			if query == "" {
				return next(ctx, ictx)
			}

			// Check destructive patterns.
			for _, p := range destructiveSQLPatterns {
				if p.re.MatchString(query) {
					return decision.DenyResult("destructive_sql",
						fmt.Sprintf("destructive SQL detected: %s", p.name)), nil
				}
			}

			// Check for DELETE FROM without WHERE.
			if isDeleteWithoutWhere(query) {
				return decision.DenyResult("destructive_sql",
					"DELETE FROM without WHERE clause is not allowed"), nil
			}

			return next(ctx, ictx)
		}
	}
}

// isDeleteWithoutWhere returns true if the query is a DELETE statement lacking
// a WHERE clause.
func isDeleteWithoutWhere(query string) bool {
	upper := strings.ToUpper(strings.TrimSpace(query))
	// Must contain DELETE FROM to be relevant.
	if !strings.Contains(upper, "DELETE") {
		return false
	}
	// Quick match: if it's a DELETE FROM <table> with no WHERE.
	if deleteWithoutWherePattern.MatchString(strings.TrimSpace(query)) {
		return true
	}
	// More thorough check: find DELETE FROM and verify no WHERE follows.
	deleteIdx := strings.Index(upper, "DELETE")
	if deleteIdx < 0 {
		return false
	}
	rest := upper[deleteIdx:]
	if !strings.HasPrefix(rest, "DELETE") {
		return false
	}
	// Look for FROM after DELETE.
	fromIdx := strings.Index(rest, "FROM")
	if fromIdx < 0 {
		return false
	}
	afterFrom := rest[fromIdx+4:]
	// If there is no WHERE in the remaining text, it's destructive.
	if !strings.Contains(afterFrom, "WHERE") {
		return true
	}
	return false
}
