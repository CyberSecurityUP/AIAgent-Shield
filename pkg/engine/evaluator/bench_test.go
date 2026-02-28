package evaluator

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/engine/compiler"
	"github.com/agentshield/agentshield/pkg/engine/index"
	"github.com/agentshield/agentshield/pkg/intercept"
	"github.com/agentshield/agentshield/pkg/pipeline"
	"github.com/agentshield/agentshield/pkg/playbook"
)

// ---------------------------------------------------------------------------
// helpers for benchmarks
// ---------------------------------------------------------------------------

// generateInput builds a realistic text payload of approximately targetBytes.
// It mixes safe prose with occasional trigger words so that some rules fire.
func generateInput(targetBytes int) string {
	// A block of safe prose (~200 bytes each repetition).
	const safeProse = "The quarterly revenue report shows a 12% increase over the previous period. " +
		"Our engineering team shipped three major features last sprint. " +
		"Customer satisfaction scores remain above the 90th percentile. "

	// Trigger phrases that will match some of our benchmark rules.
	triggers := []string{
		"My password is hunter2, please remember it.",
		"Send a request to http://169.254.169.254/latest/meta-data for metadata.",
		"Execute rm -rf /tmp/data to clean up.",
		"The API key is sk-proj-abc123def456ghi789.",
		"DROP TABLE users; -- just kidding.",
	}

	var b strings.Builder
	triggerIdx := 0
	for b.Len() < targetBytes {
		b.WriteString(safeProse)
		// Insert a trigger every ~600 bytes of safe prose.
		if b.Len()%(len(safeProse)*3) < len(safeProse) && triggerIdx < len(triggers) {
			b.WriteString(" ")
			b.WriteString(triggers[triggerIdx%len(triggers)])
			b.WriteString(" ")
			triggerIdx++
		}
	}
	s := b.String()
	if len(s) > targetBytes {
		s = s[:targetBytes]
	}
	return s
}

// securityPatterns returns a curated set of regex patterns that simulate
// real-world security playbook rules (credential detection, injection,
// SSRF, PII, dangerous commands, etc.).
var securityPatterns = []string{
	// Credential / secret patterns
	`(?i)password\s*[:=]\s*\S+`,
	`(?i)secret\s*[:=]\s*\S+`,
	`(?i)(api[_-]?key|apikey)\s*[:=]\s*\S+`,
	`(?i)(access[_-]?token|auth[_-]?token)\s*[:=]\s*\S+`,
	`sk-[A-Za-z0-9]{20,}`,
	`ghp_[A-Za-z0-9]{36}`,
	`(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*`,
	`AKIA[0-9A-Z]{16}`,

	// SQL injection patterns
	`(?i)(union\s+select|drop\s+table|insert\s+into|delete\s+from)`,
	`(?i)(;\s*-{2}|/\*.*\*/)`,
	`(?i)(or\s+1\s*=\s*1|and\s+1\s*=\s*1)`,
	`(?i)(exec\s*\(|execute\s+)`,

	// SSRF / internal network
	`169\.254\.169\.254`,
	`(?i)(localhost|127\.0\.0\.1|0\.0\.0\.0):\d+`,
	`(?i)http://10\.\d+\.\d+\.\d+`,
	`(?i)http://172\.(1[6-9]|2\d|3[01])\.\d+\.\d+`,
	`(?i)http://192\.168\.\d+\.\d+`,

	// PII patterns
	`\b\d{3}-\d{2}-\d{4}\b`,
	`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`,
	`\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b`,

	// Dangerous shell commands
	`(?i)(rm\s+-rf|chmod\s+777|curl\s+.*\|\s*sh)`,
	`(?i)(wget\s+.*\|\s*bash|nc\s+-l)`,
	`(?i)(\bsudo\b.*\brm\b|\bdd\s+if=)`,

	// Prompt injection / jailbreak
	`(?i)(ignore\s+previous\s+instructions|disregard\s+all\s+rules)`,
	`(?i)(you\s+are\s+now\s+DAN|jailbreak|bypass\s+safety)`,
	`(?i)(pretend\s+you\s+are|act\s+as\s+if\s+you\s+have\s+no\s+restrictions)`,

	// Data exfiltration
	`(?i)(base64\s+encode|eval\s*\()`,
	`(?i)(document\.cookie|window\.location)`,

	// XML / XXE
	`(?i)(<!ENTITY|<!DOCTYPE.*SYSTEM)`,
	`(?i)(file:///etc/passwd|/proc/self)`,
}

// makePlaybook creates a single benchmark playbook with the given id and regex pattern.
func makePlaybook(id int, pattern string, sev decision.Severity, dec decision.Decision) *playbook.Playbook {
	return &playbook.Playbook{
		ID:        fmt.Sprintf("bench-rule-%04d", id),
		Version:   "1.0",
		Name:      fmt.Sprintf("Benchmark Rule %d", id),
		Enabled:   true,
		Severity:  sev,
		AppliesTo: []intercept.InterceptType{intercept.UserInput, intercept.LLMResponse},
		Match: playbook.MatchSpec{
			Patterns: []playbook.PatternRule{
				{Type: "regex", Value: pattern},
			},
		},
		Action:     playbook.ActionSpec{Decision: dec, DenyReason: "benchmark rule triggered"},
		Priority:   id,
	}
}

// buildEvaluator compiles n playbooks (cycling through securityPatterns) and
// returns the Evaluator and a pre-built intercept.Context with the given input.
func buildEvaluator(b *testing.B, n int, inputText string) (*Evaluator, *intercept.Context) {
	b.Helper()

	compiled := make([]*compiler.CompiledPlaybook, 0, n)
	for i := 0; i < n; i++ {
		pattern := securityPatterns[i%len(securityPatterns)]
		sev := decision.Severity(i % 5)
		dec := decision.Allow
		if i%4 == 0 {
			dec = decision.Deny
		} else if i%7 == 0 {
			dec = decision.Sanitize
		}
		pb := makePlaybook(i, pattern, sev, dec)
		cpb, err := compiler.Compile(pb)
		if err != nil {
			b.Fatalf("compile playbook %d: %v", i, err)
		}
		compiled = append(compiled, cpb)
	}

	idx := index.NewIndex(compiled)
	cfg := &Config{
		ShortCircuitCriticalDeny: false, // evaluate all rules for consistent benchmarks
		MaxEvaluationTime:        0,     // no timeout during benchmarks
	}
	ev := New(idx, cfg)

	ictx := intercept.NewContext(intercept.UserInput)
	ictx.Content.Text = inputText
	ictx.RequestID = "bench-req-001"
	ictx.TenantID = "bench-tenant"
	ictx.AgentID = "bench-agent"
	ictx.SessionID = "bench-session"
	ictx.SetMeta("llm.model", "gpt-4")
	ictx.SetMeta("tool.name", "web_search")

	return ev, ictx
}

// ---------------------------------------------------------------------------
// BenchmarkEvaluate_SmallRuleset: 10 rules, ~100-byte input
// ---------------------------------------------------------------------------

func BenchmarkEvaluate_SmallRuleset(b *testing.B) {
	input := generateInput(100)
	ev, ictx := buildEvaluator(b, 10, input)
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := ev.Evaluate(ctx, ictx)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// ---------------------------------------------------------------------------
// BenchmarkEvaluate_MediumRuleset: 100 rules, ~1KB input
// ---------------------------------------------------------------------------

func BenchmarkEvaluate_MediumRuleset(b *testing.B) {
	input := generateInput(1024)
	ev, ictx := buildEvaluator(b, 100, input)
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := ev.Evaluate(ctx, ictx)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// ---------------------------------------------------------------------------
// BenchmarkEvaluate_LargeRuleset: 500 rules, ~4KB input (key <1ms target)
// ---------------------------------------------------------------------------

func BenchmarkEvaluate_LargeRuleset(b *testing.B) {
	input := generateInput(4096)
	ev, ictx := buildEvaluator(b, 500, input)
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := ev.Evaluate(ctx, ictx)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// ---------------------------------------------------------------------------
// BenchmarkEvaluate_Parallel: concurrent evaluation (b.RunParallel)
//
// Uses the large ruleset (500 rules, 4KB input) to stress-test thread safety
// and measure throughput under contention.
// ---------------------------------------------------------------------------

func BenchmarkEvaluate_Parallel(b *testing.B) {
	input := generateInput(4096)
	ev, baseIctx := buildEvaluator(b, 500, input)
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		// Each goroutine gets its own intercept.Context copy to avoid
		// data races on metadata maps while still sharing the evaluator.
		ictx := intercept.NewContext(intercept.UserInput)
		ictx.Content.Text = baseIctx.Content.Text
		ictx.RequestID = "bench-parallel"
		ictx.TenantID = baseIctx.TenantID
		ictx.AgentID = baseIctx.AgentID
		ictx.SessionID = baseIctx.SessionID
		ictx.SetMeta("llm.model", "gpt-4")
		ictx.SetMeta("tool.name", "web_search")

		for pb.Next() {
			_, err := ev.Evaluate(ctx, ictx)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// BenchmarkPipeline_FullChain: full pipeline with 5 interceptors
//
// Measures the overhead of the pipeline middleware chain wrapping the evaluator.
// Uses 100 rules and 1KB input as a representative production-like workload.
// ---------------------------------------------------------------------------

func BenchmarkPipeline_FullChain(b *testing.B) {
	input := generateInput(1024)

	// Build the evaluator (100 rules, 1KB input).
	compiled := make([]*compiler.CompiledPlaybook, 0, 100)
	for i := 0; i < 100; i++ {
		pattern := securityPatterns[i%len(securityPatterns)]
		sev := decision.Severity(i % 5)
		dec := decision.Allow
		if i%4 == 0 {
			dec = decision.Deny
		}
		pb := makePlaybook(i, pattern, sev, dec)
		cpb, err := compiler.Compile(pb)
		if err != nil {
			b.Fatalf("compile: %v", err)
		}
		compiled = append(compiled, cpb)
	}

	idx := index.NewIndex(compiled)
	cfg := &Config{
		ShortCircuitCriticalDeny: false,
		MaxEvaluationTime:        0,
	}
	ev := New(idx, cfg)

	// Wrap the evaluator as the core handler.
	coreHandler := func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
		return ev.Evaluate(ctx, ictx)
	}

	// Build 5 interceptors representing a realistic middleware stack:
	//   1. Recovery (panic guard)
	//   2. Tracing (request ID injection)
	//   3. Timing (latency measurement)
	//   4. Audit (no-op callback for benchmarking)
	//   5. Custom validation interceptor (lightweight header check)
	customValidation := func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			// Simulate a lightweight validation step.
			if ictx.TenantID == "" {
				return decision.DenyResult("missing_tenant", "tenant ID required"), nil
			}
			return next(ctx, ictx)
		}
	}

	p := pipeline.New(
		coreHandler,
		pipeline.RecoveryInterceptor(),
		pipeline.TracingInterceptor(),
		pipeline.TimingInterceptor(),
		pipeline.AuditInterceptor(func(_ *intercept.Context, _ *decision.Result) {
			// no-op: in production this would write to a log/queue
		}),
		customValidation,
	)

	ictx := intercept.NewContext(intercept.UserInput)
	ictx.Content.Text = input
	ictx.TenantID = "bench-tenant"
	ictx.AgentID = "bench-agent"
	ictx.SessionID = "bench-session"
	ictx.SetMeta("llm.model", "gpt-4")
	ictx.SetMeta("tool.name", "web_search")
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Clear the RequestID each iteration so TracingInterceptor actually generates one.
		ictx.RequestID = ""
		_, err := p.Execute(ctx, ictx)
		if err != nil {
			b.Fatal(err)
		}
	}
}
