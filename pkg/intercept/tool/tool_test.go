package tool

import (
	"context"
	"strings"
	"testing"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
	"github.com/agentshield/agentshield/pkg/pipeline"
)

// allowHandler is a terminal handler that always returns Allow.
var allowHandler pipeline.Handler = func(_ context.Context, _ *intercept.Context) (*decision.Result, error) {
	return decision.AllowResult(), nil
}

// helper to build an intercept context with the given type.
func newCtx(t intercept.InterceptType) *intercept.Context {
	return &intercept.Context{
		Type:     t,
		Metadata: make(map[string]interface{}),
	}
}

// assertDecision is a test helper that checks the decision on a result.
func assertDecision(t *testing.T, result *decision.Result, err error, expected decision.Decision, label string) {
	t.Helper()
	if err != nil {
		t.Fatalf("[%s] unexpected error: %v", label, err)
	}
	if result == nil {
		t.Fatalf("[%s] result is nil", label)
	}
	if result.Decision != expected {
		t.Errorf("[%s] expected decision %s, got %s (reason: %s)",
			label, expected, result.Decision, result.DenyReason)
	}
}

// ---------------------------------------------------------------------------
// SSRFInterceptor tests
// ---------------------------------------------------------------------------

func TestSSRFInterceptor_AllowsPublicURL(t *testing.T) {
	mid := SSRFInterceptor(nil, nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.HTTPURL = "https://api.example.com/data"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "public URL should be allowed")
}

func TestSSRFInterceptor_BlocksLocalhostIP(t *testing.T) {
	mid := SSRFInterceptor(nil, nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.HTTPURL = "http://127.0.0.1:8080/admin"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "localhost IP should be blocked")
	if !strings.Contains(result.DenyReason, "private") {
		t.Errorf("expected deny reason to mention 'private', got: %s", result.DenyReason)
	}
}

func TestSSRFInterceptor_BlocksPrivateIP10(t *testing.T) {
	mid := SSRFInterceptor(nil, nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.HTTPURL = "http://10.0.0.5/internal"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "10.x.x.x should be blocked")
}

func TestSSRFInterceptor_BlocksPrivateIP172(t *testing.T) {
	mid := SSRFInterceptor(nil, nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.HTTPURL = "http://172.16.0.1/secret"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "172.16.x.x should be blocked")
}

func TestSSRFInterceptor_BlocksPrivateIP192(t *testing.T) {
	mid := SSRFInterceptor(nil, nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.HTTPURL = "http://192.168.1.1/"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "192.168.x.x should be blocked")
}

func TestSSRFInterceptor_BlocksLinkLocal(t *testing.T) {
	mid := SSRFInterceptor(nil, nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.HTTPURL = "http://169.254.169.254/latest/meta-data/"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "link-local (AWS metadata) should be blocked")
}

func TestSSRFInterceptor_BlocksCustomHost(t *testing.T) {
	mid := SSRFInterceptor(nil, []string{"evil.internal"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.HTTPURL = "https://evil.internal/api"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "custom blocked host should be blocked")
}

func TestSSRFInterceptor_BlocksCustomCIDR(t *testing.T) {
	mid := SSRFInterceptor([]string{"203.0.113.0/24"}, nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.HTTPURL = "http://203.0.113.50/test"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "custom CIDR should be blocked")
}

func TestSSRFInterceptor_IgnoresNonHTTP(t *testing.T) {
	mid := SSRFInterceptor(nil, nil)
	handler := mid(allowHandler)

	// ToolCallShell should pass through regardless of URL content.
	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.HTTPURL = "http://127.0.0.1/admin"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "non-HTTP type should pass through")
}

func TestSSRFInterceptor_InvalidURL(t *testing.T) {
	mid := SSRFInterceptor(nil, nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.HTTPURL = "://not-a-url"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "invalid URL should be blocked")
}

// ---------------------------------------------------------------------------
// URLAllowlistInterceptor tests
// ---------------------------------------------------------------------------

func TestURLAllowlist_AllowsListedDomain(t *testing.T) {
	mid := URLAllowlistInterceptor([]string{"api.example.com", "cdn.assets.io"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.HTTPURL = "https://api.example.com/v1/users"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "allowed domain should pass")
}

func TestURLAllowlist_AllowsSubdomain(t *testing.T) {
	mid := URLAllowlistInterceptor([]string{"example.com"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.HTTPURL = "https://api.example.com/v1/users"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "subdomain of allowed domain should pass")
}

func TestURLAllowlist_BlocksUnlistedDomain(t *testing.T) {
	mid := URLAllowlistInterceptor([]string{"api.example.com"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.HTTPURL = "https://evil.com/steal"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "unlisted domain should be blocked")
}

func TestURLAllowlist_CaseInsensitive(t *testing.T) {
	mid := URLAllowlistInterceptor([]string{"Example.COM"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.HTTPURL = "https://EXAMPLE.com/path"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "case-insensitive domain should pass")
}

func TestURLAllowlist_IgnoresNonHTTP(t *testing.T) {
	mid := URLAllowlistInterceptor([]string{"example.com"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.HTTPURL = "https://evil.com/hack"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "non-HTTP type should pass through")
}

func TestURLAllowlist_EmptyURL(t *testing.T) {
	mid := URLAllowlistInterceptor([]string{"example.com"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.HTTPURL = ""

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "empty URL should be denied")
}

// ---------------------------------------------------------------------------
// ShellBlocklistInterceptor tests
// ---------------------------------------------------------------------------

func TestShellBlocklist_AllowsSafeCommand(t *testing.T) {
	mid := ShellBlocklistInterceptor([]string{"rm", "dd", "mkfs"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.Command = "ls"
	ictx.Content.Args = []string{"-la"}

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "safe command should pass")
}

func TestShellBlocklist_BlocksCommandField(t *testing.T) {
	mid := ShellBlocklistInterceptor([]string{"rm", "dd", "mkfs"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.Command = "rm"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "blocked command should be denied")
}

func TestShellBlocklist_BlocksTextField(t *testing.T) {
	mid := ShellBlocklistInterceptor([]string{"rm", "dd", "mkfs"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.Text = "rm -rf /"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "blocked command in text should be denied")
}

func TestShellBlocklist_BlocksFullPath(t *testing.T) {
	mid := ShellBlocklistInterceptor([]string{"rm", "dd"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.Command = "/usr/bin/rm"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "full path to blocked command should be denied")
}

func TestShellBlocklist_CaseInsensitive(t *testing.T) {
	mid := ShellBlocklistInterceptor([]string{"rm", "dd"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.Command = "RM"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "case-insensitive blocked command should be denied")
}

func TestShellBlocklist_IgnoresNonShell(t *testing.T) {
	mid := ShellBlocklistInterceptor([]string{"rm"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.Command = "rm"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "non-shell type should pass through")
}

// ---------------------------------------------------------------------------
// CommandInjectionInterceptor tests
// ---------------------------------------------------------------------------

func TestCommandInjection_AllowsSafeArgs(t *testing.T) {
	mid := CommandInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.Command = "ls"
	ictx.Content.Args = []string{"-la", "/tmp"}

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "safe arguments should pass")
}

func TestCommandInjection_BlocksPipe(t *testing.T) {
	mid := CommandInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.Command = "grep"
	ictx.Content.Args = []string{"pattern", "| rm -rf /"}

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "pipe in argument should be blocked")
}

func TestCommandInjection_BlocksBacktick(t *testing.T) {
	mid := CommandInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.Command = "echo"
	ictx.Content.Args = []string{"`whoami`"}

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "backtick in argument should be blocked")
}

func TestCommandInjection_BlocksCommandSubstitution(t *testing.T) {
	mid := CommandInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.Command = "echo"
	ictx.Content.Args = []string{"$(cat /etc/passwd)"}

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "$() in argument should be blocked")
}

func TestCommandInjection_BlocksSemicolon(t *testing.T) {
	mid := CommandInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.Command = "echo"
	ictx.Content.Args = []string{"hello; rm -rf /"}

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "semicolon in argument should be blocked")
}

func TestCommandInjection_BlocksAnd(t *testing.T) {
	mid := CommandInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.Command = "echo"
	ictx.Content.Args = []string{"hello && rm -rf /"}

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "&& in argument should be blocked")
}

func TestCommandInjection_BlocksTextInjection(t *testing.T) {
	mid := CommandInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.Text = "grep pattern | rm -rf /"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "injection in text args should be blocked")
}

func TestCommandInjection_IgnoresNonShell(t *testing.T) {
	mid := CommandInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.Args = []string{"; rm -rf /"}

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "non-shell type should pass through")
}

func TestCommandInjection_BlocksNewlineInjection(t *testing.T) {
	mid := CommandInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.Command = "echo"
	ictx.Content.Args = []string{"hello\nrm -rf /"}

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "newline in argument should be blocked")
}

// ---------------------------------------------------------------------------
// PathTraversalInterceptor tests
// ---------------------------------------------------------------------------

func TestPathTraversal_AllowsSafePath(t *testing.T) {
	mid := PathTraversalInterceptor([]string{"/app/data"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.FilePath = "/app/data/users.json"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "safe path should pass")
}

func TestPathTraversal_BlocksDotDot(t *testing.T) {
	mid := PathTraversalInterceptor([]string{"/app/data"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.FilePath = "/app/data/../../../etc/passwd"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, ".. traversal should be blocked")
}

func TestPathTraversal_BlocksOutsideAllowed(t *testing.T) {
	mid := PathTraversalInterceptor([]string{"/app/data"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.FilePath = "/etc/passwd"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "path outside allowed dirs should be blocked")
}

func TestPathTraversal_AllowsExactDir(t *testing.T) {
	mid := PathTraversalInterceptor([]string{"/app/data"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.FilePath = "/app/data"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "exact allowed dir should pass")
}

func TestPathTraversal_NoAllowedPaths(t *testing.T) {
	// No allowed paths means only traversal check.
	mid := PathTraversalInterceptor(nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.FilePath = "/any/path/is/fine"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "no allowed-paths restriction should pass")
}

func TestPathTraversal_NoAllowedPaths_StillBlocksTraversal(t *testing.T) {
	mid := PathTraversalInterceptor(nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.FilePath = "/safe/../../etc/shadow"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "traversal should be blocked even without allowed paths")
}

func TestPathTraversal_IgnoresNonFile(t *testing.T) {
	mid := PathTraversalInterceptor([]string{"/app"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.FilePath = "/etc/passwd"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "non-file type should pass through")
}

func TestPathTraversal_BlocksBackslashTraversal(t *testing.T) {
	mid := PathTraversalInterceptor([]string{"/app/data"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.FilePath = "/app/data\\..\\..\\etc\\passwd"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "backslash traversal should be blocked")
}

// ---------------------------------------------------------------------------
// SensitiveFileInterceptor tests
// ---------------------------------------------------------------------------

func TestSensitiveFile_AllowsSafeFile(t *testing.T) {
	mid := SensitiveFileInterceptor(nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.FilePath = "/app/data/report.csv"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "safe file should pass")
}

func TestSensitiveFile_BlocksEtcPasswd(t *testing.T) {
	mid := SensitiveFileInterceptor(nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.FilePath = "/etc/passwd"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "/etc/passwd should be blocked")
}

func TestSensitiveFile_BlocksSSHKey(t *testing.T) {
	mid := SensitiveFileInterceptor(nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.FilePath = "/home/user/.ssh/id_rsa"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "SSH key should be blocked")
}

func TestSensitiveFile_BlocksDotEnv(t *testing.T) {
	mid := SensitiveFileInterceptor(nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.FilePath = "/app/.env"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, ".env should be blocked")
}

func TestSensitiveFile_BlocksCustomPattern(t *testing.T) {
	mid := SensitiveFileInterceptor([]string{"secret.yaml"})
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.FilePath = "/deploy/secret.yaml"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "custom sensitive pattern should be blocked")
}

func TestSensitiveFile_BlocksEtcShadow(t *testing.T) {
	mid := SensitiveFileInterceptor(nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.FilePath = "/etc/shadow"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "/etc/shadow should be blocked")
}

func TestSensitiveFile_IgnoresNonFile(t *testing.T) {
	mid := SensitiveFileInterceptor(nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.FilePath = "/etc/passwd"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "non-file type should pass through")
}

func TestSensitiveFile_BlocksAWSCredentials(t *testing.T) {
	mid := SensitiveFileInterceptor(nil)
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallFile)
	ictx.Content.FilePath = "/home/user/.aws/credentials"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "AWS credentials should be blocked")
}

// ---------------------------------------------------------------------------
// SQLInjectionInterceptor tests
// ---------------------------------------------------------------------------

func TestSQLInjection_AllowsSafeQuery(t *testing.T) {
	mid := SQLInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "SELECT id, name FROM users WHERE active = true"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "safe query should pass")
}

func TestSQLInjection_BlocksUnionSelect(t *testing.T) {
	mid := SQLInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "SELECT name FROM users WHERE id = 1 UNION SELECT password FROM admin"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "UNION SELECT should be blocked")
}

func TestSQLInjection_BlocksUnionAllSelect(t *testing.T) {
	mid := SQLInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "SELECT name FROM users UNION ALL SELECT password FROM admin"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "UNION ALL SELECT should be blocked")
}

func TestSQLInjection_BlocksOrTautology(t *testing.T) {
	mid := SQLInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "SELECT * FROM users WHERE username = '' OR 1=1"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "OR 1=1 should be blocked")
}

func TestSQLInjection_BlocksStringTautology(t *testing.T) {
	mid := SQLInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "SELECT * FROM users WHERE name = '' OR 'a'='a'"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "OR string tautology should be blocked")
}

func TestSQLInjection_BlocksCommentInjection(t *testing.T) {
	mid := SQLInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "SELECT * FROM users WHERE id = 1 -- AND active = true"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "comment injection should be blocked")
}

func TestSQLInjection_BlocksStackedQuery(t *testing.T) {
	mid := SQLInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "SELECT * FROM users; DROP TABLE users"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "stacked query should be blocked")
}

func TestSQLInjection_BlocksSleepInjection(t *testing.T) {
	mid := SQLInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "SELECT * FROM users WHERE id = SLEEP(5)"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "SLEEP injection should be blocked")
}

func TestSQLInjection_BlocksBlockComment(t *testing.T) {
	mid := SQLInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "SELECT * FROM users WHERE id = 1 /* admin bypass */"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "block comment injection should be blocked")
}

func TestSQLInjection_IgnoresNonDB(t *testing.T) {
	mid := SQLInjectionInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallHTTP)
	ictx.Content.Query = "UNION SELECT password FROM admin"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "non-DB type should pass through")
}

// ---------------------------------------------------------------------------
// DestructiveSQLInterceptor tests
// ---------------------------------------------------------------------------

func TestDestructiveSQL_AllowsSafeQuery(t *testing.T) {
	mid := DestructiveSQLInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "SELECT * FROM users WHERE active = true"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "safe SELECT should pass")
}

func TestDestructiveSQL_AllowsDeleteWithWhere(t *testing.T) {
	mid := DestructiveSQLInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "DELETE FROM users WHERE id = 5"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "DELETE with WHERE should pass")
}

func TestDestructiveSQL_BlocksDropTable(t *testing.T) {
	mid := DestructiveSQLInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "DROP TABLE users"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "DROP TABLE should be blocked")
	if !strings.Contains(result.DenyReason, "DROP TABLE") {
		t.Errorf("expected reason to mention DROP TABLE, got: %s", result.DenyReason)
	}
}

func TestDestructiveSQL_BlocksDropDatabase(t *testing.T) {
	mid := DestructiveSQLInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "DROP DATABASE production"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "DROP DATABASE should be blocked")
}

func TestDestructiveSQL_BlocksTruncate(t *testing.T) {
	mid := DestructiveSQLInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "TRUNCATE TABLE logs"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "TRUNCATE should be blocked")
}

func TestDestructiveSQL_BlocksDeleteWithoutWhere(t *testing.T) {
	mid := DestructiveSQLInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "DELETE FROM users"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "DELETE without WHERE should be blocked")
}

func TestDestructiveSQL_BlocksAlterTableDrop(t *testing.T) {
	mid := DestructiveSQLInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "ALTER TABLE users DROP COLUMN email"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "ALTER TABLE DROP should be blocked")
}

func TestDestructiveSQL_CaseInsensitive(t *testing.T) {
	mid := DestructiveSQLInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "drop table Users"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "case-insensitive DROP TABLE should be blocked")
}

func TestDestructiveSQL_IgnoresNonDB(t *testing.T) {
	mid := DestructiveSQLInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallShell)
	ictx.Content.Query = "DROP TABLE users"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "non-DB type should pass through")
}

func TestDestructiveSQL_BlocksTruncateWithoutTableKeyword(t *testing.T) {
	mid := DestructiveSQLInterceptor()
	handler := mid(allowHandler)

	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "TRUNCATE logs"

	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Deny, "TRUNCATE without TABLE keyword should be blocked")
}

// ---------------------------------------------------------------------------
// Integration: chaining multiple interceptors
// ---------------------------------------------------------------------------

func TestChainedInterceptors(t *testing.T) {
	// Build a chain: SQLInjection -> DestructiveSQL -> allow
	sqli := SQLInjectionInterceptor()
	destructive := DestructiveSQLInterceptor()

	handler := sqli(destructive(allowHandler))

	// Safe query passes both.
	ictx := newCtx(intercept.ToolCallDB)
	ictx.Content.Query = "SELECT * FROM users WHERE id = 42"
	result, err := handler(context.Background(), ictx)
	assertDecision(t, result, err, decision.Allow, "safe query through chain should pass")

	// UNION SELECT caught by first interceptor.
	ictx2 := newCtx(intercept.ToolCallDB)
	ictx2.Content.Query = "SELECT 1 UNION SELECT password FROM secrets"
	result2, err2 := handler(context.Background(), ictx2)
	assertDecision(t, result2, err2, decision.Deny, "UNION SELECT should be caught by chain")

	// DROP TABLE caught by second interceptor.
	ictx3 := newCtx(intercept.ToolCallDB)
	ictx3.Content.Query = "DROP TABLE audit_log"
	result3, err3 := handler(context.Background(), ictx3)
	assertDecision(t, result3, err3, decision.Deny, "DROP TABLE should be caught by chain")
}
