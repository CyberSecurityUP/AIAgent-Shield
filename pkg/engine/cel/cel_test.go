package cel

import (
	"testing"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
)

func ctx(text string) *intercept.Context {
	c := intercept.NewContext(intercept.UserInput)
	c.Content.Text = text
	return c
}

func TestContains(t *testing.T) {
	rules := []*Rule{{
		ID:         "test-contains",
		Expression: `content.text.contains("blocked")`,
		Action:     decision.Deny,
		DenyReason: "contains blocked",
		Severity:   decision.SeverityHigh,
		Enabled:    true,
	}}

	e, err := New(rules)
	if err != nil {
		t.Fatal(err)
	}

	fired := e.Evaluate(ctx("this is blocked content"))
	if len(fired) != 1 {
		t.Fatalf("expected 1 fired, got %d", len(fired))
	}
	if fired[0].PlaybookID != "test-contains" {
		t.Errorf("expected test-contains, got %s", fired[0].PlaybookID)
	}

	fired = e.Evaluate(ctx("this is safe content"))
	if len(fired) != 0 {
		t.Errorf("expected 0 fired, got %d", len(fired))
	}
}

func TestContainsCaseInsensitive(t *testing.T) {
	rules := []*Rule{{
		ID: "ci", Expression: `content.text.contains("BLOCK")`,
		Action: decision.Deny, Enabled: true, Severity: decision.SeverityLow,
	}}
	e, _ := New(rules)
	fired := e.Evaluate(ctx("this has block in it"))
	if len(fired) != 1 {
		t.Errorf("expected case-insensitive match, got %d fired", len(fired))
	}
}

func TestMatches(t *testing.T) {
	rules := []*Rule{{
		ID: "regex", Expression: `content.text.matches("\\d{3}-\\d{2}-\\d{4}")`,
		Action: decision.Deny, Enabled: true, Severity: decision.SeverityHigh,
	}}
	e, err := New(rules)
	if err != nil {
		t.Fatal(err)
	}

	fired := e.Evaluate(ctx("SSN: 123-45-6789"))
	if len(fired) != 1 {
		t.Errorf("expected regex match, got %d", len(fired))
	}

	fired = e.Evaluate(ctx("no ssn here"))
	if len(fired) != 0 {
		t.Errorf("expected no match, got %d", len(fired))
	}
}

func TestSizeComparison(t *testing.T) {
	rules := []*Rule{{
		ID: "size", Expression: `size(content.text) > 10`,
		Action: decision.Deny, Enabled: true, Severity: decision.SeverityLow,
	}}
	e, _ := New(rules)

	fired := e.Evaluate(ctx("short"))
	if len(fired) != 0 {
		t.Errorf("expected no match for short text")
	}

	fired = e.Evaluate(ctx("this is a longer text"))
	if len(fired) != 1 {
		t.Errorf("expected match for long text, got %d", len(fired))
	}
}

func TestMetadataComparison(t *testing.T) {
	rules := []*Rule{{
		ID: "meta", Expression: `metadata["env"] == "production"`,
		Action: decision.Deny, Enabled: true, Severity: decision.SeverityMedium,
	}}
	e, _ := New(rules)

	c := ctx("test")
	c.SetMeta("env", "production")
	fired := e.Evaluate(c)
	if len(fired) != 1 {
		t.Errorf("expected metadata match, got %d", len(fired))
	}

	c2 := ctx("test")
	c2.SetMeta("env", "staging")
	fired = e.Evaluate(c2)
	if len(fired) != 0 {
		t.Errorf("expected no match for staging, got %d", len(fired))
	}
}

func TestAndOperator(t *testing.T) {
	rules := []*Rule{{
		ID: "and", Expression: `content.text.contains("secret") && size(content.text) > 20`,
		Action: decision.Deny, Enabled: true, Severity: decision.SeverityHigh,
	}}
	e, _ := New(rules)

	// Both conditions true.
	fired := e.Evaluate(ctx("this contains a secret and is long enough"))
	if len(fired) != 1 {
		t.Errorf("expected AND match, got %d", len(fired))
	}

	// Only one condition true.
	fired = e.Evaluate(ctx("secret"))
	if len(fired) != 0 {
		t.Errorf("expected no match (text too short), got %d", len(fired))
	}
}

func TestOrOperator(t *testing.T) {
	rules := []*Rule{{
		ID: "or", Expression: `content.text.contains("bad") || content.text.contains("evil")`,
		Action: decision.Deny, Enabled: true, Severity: decision.SeverityLow,
	}}
	e, _ := New(rules)

	fired := e.Evaluate(ctx("this is bad"))
	if len(fired) != 1 {
		t.Errorf("expected OR match on 'bad', got %d", len(fired))
	}

	fired = e.Evaluate(ctx("this is evil"))
	if len(fired) != 1 {
		t.Errorf("expected OR match on 'evil', got %d", len(fired))
	}

	fired = e.Evaluate(ctx("this is fine"))
	if len(fired) != 0 {
		t.Errorf("expected no match, got %d", len(fired))
	}
}

func TestNegation(t *testing.T) {
	rules := []*Rule{{
		ID: "neg", Expression: `!content.text.contains("safe")`,
		Action: decision.Deny, Enabled: true, Severity: decision.SeverityLow,
	}}
	e, _ := New(rules)

	fired := e.Evaluate(ctx("this is safe"))
	if len(fired) != 0 {
		t.Errorf("expected no match (negated), got %d", len(fired))
	}

	fired = e.Evaluate(ctx("this is dangerous"))
	if len(fired) != 1 {
		t.Errorf("expected match (negated), got %d", len(fired))
	}
}

func TestDisabledRule(t *testing.T) {
	rules := []*Rule{{
		ID: "disabled", Expression: `content.text.contains("test")`,
		Action: decision.Deny, Enabled: false, Severity: decision.SeverityLow,
	}}
	e, _ := New(rules)

	fired := e.Evaluate(ctx("test"))
	if len(fired) != 0 {
		t.Errorf("expected disabled rule not to fire, got %d", len(fired))
	}
}

func TestMultipleRules(t *testing.T) {
	rules := []*Rule{
		{ID: "r1", Expression: `content.text.contains("a")`, Action: decision.Deny, Enabled: true, Severity: decision.SeverityLow},
		{ID: "r2", Expression: `content.text.contains("b")`, Action: decision.Deny, Enabled: true, Severity: decision.SeverityLow},
		{ID: "r3", Expression: `content.text.contains("c")`, Action: decision.Deny, Enabled: true, Severity: decision.SeverityLow},
	}
	e, _ := New(rules)

	fired := e.Evaluate(ctx("abc"))
	if len(fired) != 3 {
		t.Errorf("expected 3 fired, got %d", len(fired))
	}

	fired = e.Evaluate(ctx("a"))
	if len(fired) != 1 {
		t.Errorf("expected 1 fired, got %d", len(fired))
	}
}

func TestInvalidExpression(t *testing.T) {
	rules := []*Rule{{
		ID: "bad", Expression: `invalid.syntax.here`,
		Action: decision.Deny, Enabled: true, Severity: decision.SeverityLow,
	}}
	_, err := New(rules)
	if err == nil {
		t.Error("expected error for invalid expression")
	}
}

func TestEmptyExpression(t *testing.T) {
	rules := []*Rule{{
		ID: "empty", Expression: ``,
		Action: decision.Deny, Enabled: true, Severity: decision.SeverityLow,
	}}
	_, err := New(rules)
	if err == nil {
		t.Error("expected error for empty expression")
	}
}

func TestTypeComparison(t *testing.T) {
	rules := []*Rule{{
		ID: "type-check", Expression: `type == "UserInput"`,
		Action: decision.Deny, Enabled: true, Severity: decision.SeverityLow,
	}}
	e, _ := New(rules)

	fired := e.Evaluate(ctx("anything"))
	if len(fired) != 1 {
		t.Errorf("expected type match, got %d", len(fired))
	}

	c := intercept.NewContext(intercept.LLMResponse)
	c.Content.Text = "anything"
	fired = e.Evaluate(c)
	if len(fired) != 0 {
		t.Errorf("expected no type match for LLMResponse, got %d", len(fired))
	}
}
