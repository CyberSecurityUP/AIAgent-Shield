package decision

import (
	"testing"
)

func TestDecisionString(t *testing.T) {
	tests := []struct {
		d    Decision
		want string
	}{
		{Allow, "ALLOW"},
		{Sanitize, "SANITIZE"},
		{Challenge, "CHALLENGE"},
		{Deny, "DENY"},
		{Decision(99), "UNKNOWN(99)"},
	}
	for _, tt := range tests {
		if got := tt.d.String(); got != tt.want {
			t.Errorf("Decision(%d).String() = %q, want %q", int(tt.d), got, tt.want)
		}
	}
}

func TestDecisionIsTerminal(t *testing.T) {
	tests := []struct {
		d    Decision
		want bool
	}{
		{Allow, false},
		{Sanitize, false},
		{Challenge, false},
		{Deny, true},
	}
	for _, tt := range tests {
		if got := tt.d.IsTerminal(); got != tt.want {
			t.Errorf("%s.IsTerminal() = %v, want %v", tt.d, got, tt.want)
		}
	}
}

func TestSeverityString(t *testing.T) {
	tests := []struct {
		s    Severity
		want string
	}{
		{SeverityInfo, "INFO"},
		{SeverityLow, "LOW"},
		{SeverityMedium, "MEDIUM"},
		{SeverityHigh, "HIGH"},
		{SeverityCritical, "CRITICAL"},
	}
	for _, tt := range tests {
		if got := tt.s.String(); got != tt.want {
			t.Errorf("Severity(%d).String() = %q, want %q", int(tt.s), got, tt.want)
		}
	}
}

func TestResultAllowed(t *testing.T) {
	tests := []struct {
		name string
		d    Decision
		want bool
	}{
		{"allow", Allow, true},
		{"sanitize", Sanitize, true},
		{"challenge", Challenge, false},
		{"deny", Deny, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &Result{Decision: tt.d}
			if got := r.Allowed(); got != tt.want {
				t.Errorf("Result{Decision: %s}.Allowed() = %v, want %v", tt.d, got, tt.want)
			}
		})
	}
}

func TestMergeEmpty(t *testing.T) {
	result := Merge(nil, nil)
	if result.Decision != Allow {
		t.Errorf("Merge(nil) = %s, want ALLOW", result.Decision)
	}
	if len(result.FiredRules) != 0 {
		t.Errorf("Merge(nil).FiredRules = %d, want 0", len(result.FiredRules))
	}
}

func TestMergeSingleAllow(t *testing.T) {
	fired := []FiredRule{
		{PlaybookID: "rule-1", Decision: Allow, Severity: SeverityInfo},
	}
	result := Merge(fired, nil)
	if result.Decision != Allow {
		t.Errorf("got %s, want ALLOW", result.Decision)
	}
}

func TestMergeDenyWins(t *testing.T) {
	fired := []FiredRule{
		{PlaybookID: "allow-rule", Decision: Allow, Severity: SeverityInfo},
		{PlaybookID: "sanitize-rule", Decision: Sanitize, Severity: SeverityMedium},
		{PlaybookID: "deny-rule", Decision: Deny, Severity: SeverityCritical},
	}
	result := Merge(fired, nil)
	if result.Decision != Deny {
		t.Errorf("got %s, want DENY", result.Decision)
	}
	if result.DenyReason == "" {
		t.Error("expected non-empty DenyReason")
	}
	if len(result.FiredRules) != 3 {
		t.Errorf("FiredRules = %d, want 3", len(result.FiredRules))
	}
}

func TestMergeChallengeOverSanitize(t *testing.T) {
	fired := []FiredRule{
		{PlaybookID: "sanitize-rule", Decision: Sanitize, Severity: SeverityMedium},
		{PlaybookID: "challenge-rule", Decision: Challenge, Severity: SeverityHigh},
	}
	result := Merge(fired, nil)
	if result.Decision != Challenge {
		t.Errorf("got %s, want CHALLENGE", result.Decision)
	}
}

func TestMergeSanitizeCollectsAll(t *testing.T) {
	fired := []FiredRule{
		{PlaybookID: "pii-redact", Decision: Sanitize, Severity: SeverityMedium},
		{PlaybookID: "secret-mask", Decision: Sanitize, Severity: SeverityHigh},
	}
	result := Merge(fired, nil)
	if result.Decision != Sanitize {
		t.Errorf("got %s, want SANITIZE", result.Decision)
	}
	if len(result.Sanitizations) != 2 {
		t.Errorf("Sanitizations = %d, want 2", len(result.Sanitizations))
	}
}

func TestMergeHighestSeverityDenyWins(t *testing.T) {
	fired := []FiredRule{
		{PlaybookID: "low-deny", Decision: Deny, Severity: SeverityLow},
		{PlaybookID: "critical-deny", Decision: Deny, Severity: SeverityCritical},
	}
	result := Merge(fired, nil)
	if result.ErrorCode != "critical-deny" {
		t.Errorf("ErrorCode = %q, want %q", result.ErrorCode, "critical-deny")
	}
}

func TestAllowResult(t *testing.T) {
	r := AllowResult()
	if r.Decision != Allow {
		t.Errorf("AllowResult().Decision = %s, want ALLOW", r.Decision)
	}
	if r.EvaluatedAt.IsZero() {
		t.Error("EvaluatedAt should be set")
	}
}

func TestDenyResult(t *testing.T) {
	r := DenyResult("ERR_INJECTION", "prompt injection detected")
	if r.Decision != Deny {
		t.Errorf("got %s, want DENY", r.Decision)
	}
	if r.ErrorCode != "ERR_INJECTION" {
		t.Errorf("ErrorCode = %q, want %q", r.ErrorCode, "ERR_INJECTION")
	}
	if r.DenyReason != "prompt injection detected" {
		t.Errorf("DenyReason = %q, want %q", r.DenyReason, "prompt injection detected")
	}
}
