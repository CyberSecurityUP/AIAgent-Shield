package compiler

import (
	"sync"
	"testing"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
	"github.com/agentshield/agentshield/pkg/playbook"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func newCtx(text string) *intercept.Context {
	ctx := intercept.NewContext(intercept.UserInput)
	ctx.Content.Text = text
	return ctx
}

func newCtxWithMeta(text string, meta map[string]interface{}) *intercept.Context {
	ctx := newCtx(text)
	for k, v := range meta {
		ctx.SetMeta(k, v)
	}
	return ctx
}

func simplePB(id string, patternType, value string, ci bool) *playbook.Playbook {
	return &playbook.Playbook{
		ID:      id,
		Version: "1",
		Name:    id,
		Enabled: true,
		Match: playbook.MatchSpec{
			Patterns: []playbook.PatternRule{{
				Type:            patternType,
				Value:           value,
				CaseInsensitive: ci,
			}},
		},
		Action: playbook.ActionSpec{Decision: decision.Deny},
	}
}

// ---------------------------------------------------------------------------
// Pattern tests
// ---------------------------------------------------------------------------

func TestRegexMatch(t *testing.T) {
	pb := simplePB("r1", "regex", `\bpassword\b`, false)
	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, ev := cpb.Matcher.Match(newCtx("my password is secret"))
	if !ok {
		t.Fatal("expected match")
	}
	if len(ev) == 0 {
		t.Fatal("expected evidence")
	}
	if ev[0].MatchType != "regex" {
		t.Fatalf("expected match type regex, got %s", ev[0].MatchType)
	}
}

func TestRegexNoMatch(t *testing.T) {
	pb := simplePB("r2", "regex", `\bpassword\b`, false)
	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtx("no secret here"))
	if ok {
		t.Fatal("expected no match")
	}
}

func TestRegexCaseInsensitive(t *testing.T) {
	pb := simplePB("r3", "regex", `password`, true)
	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtx("my PASSWORD is secret"))
	if !ok {
		t.Fatal("expected case-insensitive match")
	}
}

func TestContainsMatch(t *testing.T) {
	pb := simplePB("c1", "contains", "secret", false)
	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, ev := cpb.Matcher.Match(newCtx("this is a secret message"))
	if !ok {
		t.Fatal("expected match")
	}
	if ev[0].MatchType != "contains" {
		t.Fatalf("expected match type contains, got %s", ev[0].MatchType)
	}
}

func TestContainsCaseInsensitive(t *testing.T) {
	pb := simplePB("c2", "contains", "secret", true)
	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtx("this is a SECRET message"))
	if !ok {
		t.Fatal("expected case-insensitive match")
	}
}

func TestContainsNoMatch(t *testing.T) {
	pb := simplePB("c3", "contains", "secret", false)
	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtx("nothing here"))
	if ok {
		t.Fatal("expected no match")
	}
}

func TestPrefixMatch(t *testing.T) {
	pb := simplePB("p1", "prefix", "hello", false)
	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, ev := cpb.Matcher.Match(newCtx("hello world"))
	if !ok {
		t.Fatal("expected match")
	}
	if ev[0].MatchType != "prefix" {
		t.Fatalf("expected match type prefix, got %s", ev[0].MatchType)
	}
}

func TestPrefixCaseInsensitive(t *testing.T) {
	pb := simplePB("p2", "prefix", "hello", true)
	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtx("HELLO world"))
	if !ok {
		t.Fatal("expected case-insensitive match")
	}
}

func TestPrefixNoMatch(t *testing.T) {
	pb := simplePB("p3", "prefix", "hello", false)
	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtx("world hello"))
	if ok {
		t.Fatal("expected no match")
	}
}

func TestSuffixMatch(t *testing.T) {
	pb := simplePB("s1", "suffix", "world", false)
	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, ev := cpb.Matcher.Match(newCtx("hello world"))
	if !ok {
		t.Fatal("expected match")
	}
	if ev[0].MatchType != "suffix" {
		t.Fatalf("expected match type suffix, got %s", ev[0].MatchType)
	}
}

func TestSuffixCaseInsensitive(t *testing.T) {
	pb := simplePB("s2", "suffix", "world", true)
	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtx("hello WORLD"))
	if !ok {
		t.Fatal("expected case-insensitive match")
	}
}

func TestSuffixNoMatch(t *testing.T) {
	pb := simplePB("s3", "suffix", "world", false)
	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtx("world hello"))
	if ok {
		t.Fatal("expected no match")
	}
}

// ---------------------------------------------------------------------------
// Invalid regex
// ---------------------------------------------------------------------------

func TestInvalidRegexError(t *testing.T) {
	pb := simplePB("bad", "regex", `[invalid`, false)
	_, err := Compile(pb)
	if err == nil {
		t.Fatal("expected error for invalid regex")
	}
}

// ---------------------------------------------------------------------------
// Combinator tests
// ---------------------------------------------------------------------------

func TestAllOf(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "allof", Version: "1", Enabled: true,
		Match: playbook.MatchSpec{
			AllOf: []playbook.MatchSpec{
				{Patterns: []playbook.PatternRule{{Type: "contains", Value: "foo"}}},
				{Patterns: []playbook.PatternRule{{Type: "contains", Value: "bar"}}},
			},
		},
		Action: playbook.ActionSpec{Decision: decision.Deny},
	}

	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Both present: match.
	ok, _ := cpb.Matcher.Match(newCtx("foo and bar"))
	if !ok {
		t.Fatal("expected AllOf match")
	}

	// Only one present: no match.
	ok, _ = cpb.Matcher.Match(newCtx("foo only"))
	if ok {
		t.Fatal("expected AllOf no match when second condition missing")
	}
}

func TestAnyOf(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "anyof", Version: "1", Enabled: true,
		Match: playbook.MatchSpec{
			AnyOf: []playbook.MatchSpec{
				{Patterns: []playbook.PatternRule{{Type: "contains", Value: "foo"}}},
				{Patterns: []playbook.PatternRule{{Type: "contains", Value: "bar"}}},
			},
		},
		Action: playbook.ActionSpec{Decision: decision.Deny},
	}

	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// One present: match.
	ok, _ := cpb.Matcher.Match(newCtx("only bar here"))
	if !ok {
		t.Fatal("expected AnyOf match")
	}

	// Neither present: no match.
	ok, _ = cpb.Matcher.Match(newCtx("nothing useful"))
	if ok {
		t.Fatal("expected AnyOf no match")
	}
}

func TestNoneOf(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "noneof", Version: "1", Enabled: true,
		Match: playbook.MatchSpec{
			// Need at least one positive condition so the spec is not empty.
			Patterns: []playbook.PatternRule{{Type: "contains", Value: "allow"}},
			NoneOf: []playbook.MatchSpec{
				{Patterns: []playbook.PatternRule{{Type: "contains", Value: "blocked"}}},
			},
		},
		Action: playbook.ActionSpec{Decision: decision.Deny},
	}

	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// "allow" present but "blocked" absent: match.
	ok, _ := cpb.Matcher.Match(newCtx("allow this"))
	if !ok {
		t.Fatal("expected NoneOf match")
	}

	// "allow" present AND "blocked" present: no match.
	ok, _ = cpb.Matcher.Match(newCtx("allow but blocked"))
	if ok {
		t.Fatal("expected NoneOf no match when excluded term present")
	}
}

// ---------------------------------------------------------------------------
// Metadata condition tests
// ---------------------------------------------------------------------------

func TestMetaEq(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "meq", Version: "1", Enabled: true,
		Match: playbook.MatchSpec{
			Metadata: []playbook.MetaCondition{
				{Field: "tool.name", Operator: "eq", Value: "curl"},
			},
		},
		Action: playbook.ActionSpec{Decision: decision.Deny},
	}

	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtxWithMeta("", map[string]interface{}{"tool.name": "curl"}))
	if !ok {
		t.Fatal("expected metadata eq match")
	}

	ok, _ = cpb.Matcher.Match(newCtxWithMeta("", map[string]interface{}{"tool.name": "wget"}))
	if ok {
		t.Fatal("expected no match for different value")
	}
}

func TestMetaNeq(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "mneq", Version: "1", Enabled: true,
		Match: playbook.MatchSpec{
			Metadata: []playbook.MetaCondition{
				{Field: "tool.name", Operator: "neq", Value: "curl"},
			},
		},
		Action: playbook.ActionSpec{Decision: decision.Deny},
	}

	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtxWithMeta("", map[string]interface{}{"tool.name": "wget"}))
	if !ok {
		t.Fatal("expected neq match")
	}

	ok, _ = cpb.Matcher.Match(newCtxWithMeta("", map[string]interface{}{"tool.name": "curl"}))
	if ok {
		t.Fatal("expected no match for equal value")
	}
}

func TestMetaContains(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "mcontains", Version: "1", Enabled: true,
		Match: playbook.MatchSpec{
			Metadata: []playbook.MetaCondition{
				{Field: "url", Operator: "contains", Value: "evil.com"},
			},
		},
		Action: playbook.ActionSpec{Decision: decision.Deny},
	}

	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtxWithMeta("", map[string]interface{}{"url": "https://evil.com/path"}))
	if !ok {
		t.Fatal("expected contains match")
	}

	ok, _ = cpb.Matcher.Match(newCtxWithMeta("", map[string]interface{}{"url": "https://good.com"}))
	if ok {
		t.Fatal("expected no match")
	}
}

func TestMetaRegex(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "mregex", Version: "1", Enabled: true,
		Match: playbook.MatchSpec{
			Metadata: []playbook.MetaCondition{
				{Field: "model", Operator: "regex", Value: `^gpt-4`},
			},
		},
		Action: playbook.ActionSpec{Decision: decision.Deny},
	}

	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtxWithMeta("", map[string]interface{}{"model": "gpt-4-turbo"}))
	if !ok {
		t.Fatal("expected regex match")
	}

	ok, _ = cpb.Matcher.Match(newCtxWithMeta("", map[string]interface{}{"model": "claude-3"}))
	if ok {
		t.Fatal("expected no match")
	}
}

func TestMetaExists(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "mexists", Version: "1", Enabled: true,
		Match: playbook.MatchSpec{
			Metadata: []playbook.MetaCondition{
				{Field: "auth_token", Operator: "exists"},
			},
		},
		Action: playbook.ActionSpec{Decision: decision.Allow},
	}

	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtxWithMeta("", map[string]interface{}{"auth_token": "abc"}))
	if !ok {
		t.Fatal("expected exists match")
	}

	ok, _ = cpb.Matcher.Match(newCtxWithMeta("", map[string]interface{}{}))
	if ok {
		t.Fatal("expected no match when key absent")
	}
}

func TestMetaIn(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "min", Version: "1", Enabled: true,
		Match: playbook.MatchSpec{
			Metadata: []playbook.MetaCondition{
				{Field: "env", Operator: "in", Value: []interface{}{"prod", "staging"}},
			},
		},
		Action: playbook.ActionSpec{Decision: decision.Deny},
	}

	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtxWithMeta("", map[string]interface{}{"env": "prod"}))
	if !ok {
		t.Fatal("expected in match")
	}

	ok, _ = cpb.Matcher.Match(newCtxWithMeta("", map[string]interface{}{"env": "dev"}))
	if ok {
		t.Fatal("expected no match for value not in list")
	}
}

// ---------------------------------------------------------------------------
// Concurrent safety
// ---------------------------------------------------------------------------

func TestConcurrentSafety(t *testing.T) {
	pb := simplePB("conc", "regex", `secret\d+`, false)
	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	const goroutines = 50
	const iterations = 100

	var wg sync.WaitGroup
	wg.Add(goroutines)

	for g := 0; g < goroutines; g++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				ctx := newCtx("this has secret42 in it")
				ok, ev := cpb.Matcher.Match(ctx)
				if !ok {
					t.Errorf("goroutine %d iter %d: expected match", id, i)
					return
				}
				if len(ev) == 0 {
					t.Errorf("goroutine %d iter %d: expected evidence", id, i)
					return
				}
			}
		}(g)
	}

	wg.Wait()
}

// ---------------------------------------------------------------------------
// Empty match spec
// ---------------------------------------------------------------------------

func TestEmptyMatchSpecAlwaysMatches(t *testing.T) {
	pb := &playbook.Playbook{
		ID: "empty", Version: "1", Enabled: true,
		Match:  playbook.MatchSpec{},
		Action: playbook.ActionSpec{Decision: decision.Allow},
	}

	cpb, err := Compile(pb)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	ok, _ := cpb.Matcher.Match(newCtx("anything"))
	if !ok {
		t.Fatal("empty match spec should always match")
	}
}

// ---------------------------------------------------------------------------
// Unsupported pattern type
// ---------------------------------------------------------------------------

func TestUnsupportedPatternType(t *testing.T) {
	pb := simplePB("bad", "glob", "*.txt", false)
	_, err := Compile(pb)
	if err == nil {
		t.Fatal("expected error for unsupported pattern type")
	}
}
