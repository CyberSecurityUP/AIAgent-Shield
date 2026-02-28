package evaluator

import (
	"context"
	"testing"
	"time"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/engine/compiler"
	"github.com/agentshield/agentshield/pkg/engine/index"
	"github.com/agentshield/agentshield/pkg/intercept"
	"github.com/agentshield/agentshield/pkg/playbook"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func compileOrFatal(t *testing.T, pb *playbook.Playbook) *compiler.CompiledPlaybook {
	t.Helper()
	cpb, err := compiler.Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return cpb
}

func newCtx(text string, itype intercept.InterceptType) *intercept.Context {
	ctx := intercept.NewContext(itype)
	ctx.Content.Text = text
	return ctx
}

// ---------------------------------------------------------------------------
// Single rule ALLOW
// ---------------------------------------------------------------------------

func TestSingleRuleAllow(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "allow-all", Version: "1", Name: "Allow All", Enabled: true,
		Severity:  decision.SeverityInfo,
		AppliesTo: []intercept.InterceptType{intercept.UserInput},
		Match: playbook.MatchSpec{
			Patterns: []playbook.PatternRule{
				{Type: "contains", Value: "hello"},
			},
		},
		Action:   playbook.ActionSpec{Decision: decision.Allow},
		Priority: 10,
	}

	idx := index.NewIndex([]*compiler.CompiledPlaybook{compileOrFatal(t, pb)})
	ev := New(idx, nil)

	result, err := ev.Evaluate(context.Background(), newCtx("hello world", intercept.UserInput))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if result.Decision != decision.Allow {
		t.Fatalf("expected ALLOW, got %s", result.Decision)
	}
	if len(result.FiredRules) != 1 {
		t.Fatalf("expected 1 fired rule, got %d", len(result.FiredRules))
	}
	if result.LatencyNs <= 0 {
		t.Fatal("expected positive latency")
	}
}

// ---------------------------------------------------------------------------
// Single rule DENY
// ---------------------------------------------------------------------------

func TestSingleRuleDeny(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "deny-secret", Version: "1", Name: "Deny Secrets", Enabled: true,
		Severity:  decision.SeverityHigh,
		AppliesTo: []intercept.InterceptType{intercept.UserInput},
		Match: playbook.MatchSpec{
			Patterns: []playbook.PatternRule{
				{Type: "regex", Value: `(?i)password|secret`},
			},
		},
		Action:   playbook.ActionSpec{Decision: decision.Deny, DenyReason: "secrets detected"},
		Priority: 1,
	}

	idx := index.NewIndex([]*compiler.CompiledPlaybook{compileOrFatal(t, pb)})
	ev := New(idx, nil)

	result, err := ev.Evaluate(context.Background(), newCtx("my password is 123", intercept.UserInput))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if result.Decision != decision.Deny {
		t.Fatalf("expected DENY, got %s", result.Decision)
	}
	if len(result.FiredRules) != 1 {
		t.Fatalf("expected 1 fired rule, got %d", len(result.FiredRules))
	}
}

// ---------------------------------------------------------------------------
// Multiple rules merge
// ---------------------------------------------------------------------------

func TestMultipleRulesMerge(t *testing.T) {
	allowPB := &playbook.Playbook{
		ID: "allow-greet", Version: "1", Name: "Allow Greet", Enabled: true,
		Severity:  decision.SeverityInfo,
		AppliesTo: []intercept.InterceptType{intercept.UserInput},
		Match: playbook.MatchSpec{
			Patterns: []playbook.PatternRule{
				{Type: "contains", Value: "hello"},
			},
		},
		Action:   playbook.ActionSpec{Decision: decision.Allow},
		Priority: 10,
	}

	denyPB := &playbook.Playbook{
		ID: "deny-secret", Version: "1", Name: "Deny Secret", Enabled: true,
		Severity:  decision.SeverityHigh,
		AppliesTo: []intercept.InterceptType{intercept.UserInput},
		Match: playbook.MatchSpec{
			Patterns: []playbook.PatternRule{
				{Type: "contains", Value: "secret"},
			},
		},
		Action:   playbook.ActionSpec{Decision: decision.Deny, DenyReason: "no secrets"},
		Priority: 1,
	}

	cpbs := []*compiler.CompiledPlaybook{
		compileOrFatal(t, allowPB),
		compileOrFatal(t, denyPB),
	}

	idx := index.NewIndex(cpbs)
	ev := New(idx, nil)

	// Text matches both rules; DENY should win.
	result, err := ev.Evaluate(context.Background(), newCtx("hello secret", intercept.UserInput))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if result.Decision != decision.Deny {
		t.Fatalf("expected DENY (highest wins), got %s", result.Decision)
	}
	if len(result.FiredRules) != 2 {
		t.Fatalf("expected 2 fired rules, got %d", len(result.FiredRules))
	}
}

// ---------------------------------------------------------------------------
// Short-circuit on CRITICAL DENY
// ---------------------------------------------------------------------------

func TestShortCircuitCriticalDeny(t *testing.T) {
	criticalPB := &playbook.Playbook{
		ID: "critical-deny", Version: "1", Name: "Critical Deny", Enabled: true,
		Severity:  decision.SeverityCritical,
		AppliesTo: []intercept.InterceptType{intercept.UserInput},
		Match: playbook.MatchSpec{
			Patterns: []playbook.PatternRule{
				{Type: "contains", Value: "danger"},
			},
		},
		Action:   playbook.ActionSpec{Decision: decision.Deny, DenyReason: "critical threat"},
		Priority: 1,
	}

	// This lower-priority rule also matches but should be skipped due to short-circuit.
	secondPB := &playbook.Playbook{
		ID: "allow-other", Version: "1", Name: "Allow Other", Enabled: true,
		Severity:  decision.SeverityInfo,
		AppliesTo: []intercept.InterceptType{intercept.UserInput},
		Match: playbook.MatchSpec{
			Patterns: []playbook.PatternRule{
				{Type: "contains", Value: "danger"},
			},
		},
		Action:   playbook.ActionSpec{Decision: decision.Allow},
		Priority: 100,
	}

	cpbs := []*compiler.CompiledPlaybook{
		compileOrFatal(t, criticalPB),
		compileOrFatal(t, secondPB),
	}
	idx := index.NewIndex(cpbs)

	cfg := &Config{
		ShortCircuitCriticalDeny: true,
		MaxEvaluationTime:        5 * time.Second,
	}
	ev := New(idx, cfg)

	result, err := ev.Evaluate(context.Background(), newCtx("this is danger", intercept.UserInput))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if result.Decision != decision.Deny {
		t.Fatalf("expected DENY, got %s", result.Decision)
	}
	// Only the critical rule should have fired due to short-circuit.
	if len(result.FiredRules) != 1 {
		t.Fatalf("expected 1 fired rule (short-circuit), got %d", len(result.FiredRules))
	}
	if result.FiredRules[0].PlaybookID != "critical-deny" {
		t.Fatalf("expected critical-deny to fire, got %s", result.FiredRules[0].PlaybookID)
	}
}

// ---------------------------------------------------------------------------
// Disabled playbook skip
// ---------------------------------------------------------------------------

func TestDisabledPlaybookSkipped(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "disabled-rule", Version: "1", Name: "Disabled", Enabled: false,
		Severity:  decision.SeverityHigh,
		AppliesTo: []intercept.InterceptType{intercept.UserInput},
		Match: playbook.MatchSpec{
			Patterns: []playbook.PatternRule{
				{Type: "contains", Value: "match"},
			},
		},
		Action:   playbook.ActionSpec{Decision: decision.Deny},
		Priority: 1,
	}

	idx := index.NewIndex([]*compiler.CompiledPlaybook{compileOrFatal(t, pb)})
	ev := New(idx, nil)

	result, err := ev.Evaluate(context.Background(), newCtx("this should match but won't", intercept.UserInput))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if result.Decision != decision.Allow {
		t.Fatalf("expected ALLOW (disabled rule), got %s", result.Decision)
	}
	if len(result.FiredRules) != 0 {
		t.Fatalf("expected 0 fired rules, got %d", len(result.FiredRules))
	}
}

// ---------------------------------------------------------------------------
// Empty index
// ---------------------------------------------------------------------------

func TestEmptyIndex(t *testing.T) {
	idx := index.NewIndex(nil)
	ev := New(idx, nil)

	result, err := ev.Evaluate(context.Background(), newCtx("anything", intercept.UserInput))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if result.Decision != decision.Allow {
		t.Fatalf("expected ALLOW for empty index, got %s", result.Decision)
	}
	if len(result.FiredRules) != 0 {
		t.Fatalf("expected 0 fired rules, got %d", len(result.FiredRules))
	}
	if result.LatencyNs <= 0 {
		t.Fatal("expected positive latency even for empty eval")
	}
}

// ---------------------------------------------------------------------------
// Context cancellation
// ---------------------------------------------------------------------------

func TestContextCancellation(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "slow-rule", Version: "1", Name: "Slow", Enabled: true,
		Severity:  decision.SeverityInfo,
		AppliesTo: []intercept.InterceptType{intercept.UserInput},
		Match: playbook.MatchSpec{
			Patterns: []playbook.PatternRule{
				{Type: "contains", Value: "test"},
			},
		},
		Action:   playbook.ActionSpec{Decision: decision.Allow},
		Priority: 1,
	}

	idx := index.NewIndex([]*compiler.CompiledPlaybook{compileOrFatal(t, pb)})
	ev := New(idx, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	_, err := ev.Evaluate(ctx, newCtx("test", intercept.UserInput))
	if err == nil {
		t.Fatal("expected error from cancelled context")
	}
}

// ---------------------------------------------------------------------------
// Intercept type filtering
// ---------------------------------------------------------------------------

func TestInterceptTypeFiltering(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "llm-only", Version: "1", Name: "LLM Only", Enabled: true,
		Severity:  decision.SeverityHigh,
		AppliesTo: []intercept.InterceptType{intercept.LLMRequest},
		Match: playbook.MatchSpec{
			Patterns: []playbook.PatternRule{
				{Type: "contains", Value: "hello"},
			},
		},
		Action:   playbook.ActionSpec{Decision: decision.Deny},
		Priority: 1,
	}

	idx := index.NewIndex([]*compiler.CompiledPlaybook{compileOrFatal(t, pb)})
	ev := New(idx, nil)

	// Should not fire for UserInput.
	result, err := ev.Evaluate(context.Background(), newCtx("hello", intercept.UserInput))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if result.Decision != decision.Allow {
		t.Fatalf("expected ALLOW for wrong type, got %s", result.Decision)
	}

	// Should fire for LLMRequest.
	result, err = ev.Evaluate(context.Background(), newCtx("hello", intercept.LLMRequest))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if result.Decision != decision.Deny {
		t.Fatalf("expected DENY for matching type, got %s", result.Decision)
	}
}
