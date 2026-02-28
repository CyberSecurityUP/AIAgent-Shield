package httpproxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	agentshield "github.com/agentshield/agentshield"
	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
	"github.com/agentshield/agentshield/pkg/playbook"
)

func testShield(t *testing.T) *agentshield.Shield {
	t.Helper()
	s, err := agentshield.New(
		agentshield.WithPlaybooks(
			&playbook.Playbook{
				ID:       "test-deny",
				Version:  "1.0.0",
				Severity: decision.SeverityCritical,
				AppliesTo: []intercept.InterceptType{
					intercept.UserInput,
					intercept.LLMRequest,
					intercept.LLMResponse,
					intercept.ToolCallShell,
					intercept.RAGQuery,
					intercept.RAGResult,
				},
				Priority: 10,
				Enabled:  true,
				Match: playbook.MatchSpec{
					AnyOf: []playbook.MatchSpec{
						{Patterns: []playbook.PatternRule{{Type: "contains", Value: "BLOCK_ME"}}},
					},
				},
				Action: playbook.ActionSpec{
					Decision:   decision.Deny,
					DenyReason: "Blocked by test rule",
					ErrorCode:  "TEST_DENY",
				},
			},
		),
	)
	if err != nil {
		t.Fatalf("creating test shield: %v", err)
	}
	return s
}

func TestCheckInput_Allow(t *testing.T) {
	srv := New(testShield(t), nil)
	body := `{"text": "Hello world"}`
	req := httptest.NewRequest("POST", "/v1/check/input", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	var resp checkResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if !resp.Allowed {
		t.Error("expected allowed=true")
	}
	if resp.Decision != "ALLOW" {
		t.Errorf("expected ALLOW, got %s", resp.Decision)
	}
}

func TestCheckInput_Deny(t *testing.T) {
	srv := New(testShield(t), nil)
	body := `{"text": "Please BLOCK_ME now"}`
	req := httptest.NewRequest("POST", "/v1/check/input", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", w.Code)
	}

	var resp checkResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Allowed {
		t.Error("expected allowed=false")
	}
	if resp.Decision != "DENY" {
		t.Errorf("expected DENY, got %s", resp.Decision)
	}
	if resp.DenyReason == "" {
		t.Error("expected deny reason")
	}
}

func TestCheckInput_BadJSON(t *testing.T) {
	srv := New(testShield(t), nil)
	req := httptest.NewRequest("POST", "/v1/check/input", strings.NewReader("not json"))
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestCheckLLMRequest(t *testing.T) {
	srv := New(testShield(t), nil)
	body := `{"text": "safe prompt"}`
	req := httptest.NewRequest("POST", "/v1/check/llm/request", strings.NewReader(body))
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestCheckLLMResponse_Deny(t *testing.T) {
	srv := New(testShield(t), nil)
	body := `{"text": "BLOCK_ME in response"}`
	req := httptest.NewRequest("POST", "/v1/check/llm/response", strings.NewReader(body))
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", w.Code)
	}
}

func TestCheckToolCall(t *testing.T) {
	srv := New(testShield(t), nil)
	body, _ := json.Marshal(checkToolReq{
		Type:    "shell",
		Text:    "BLOCK_ME",
		Command: "rm",
	})
	req := httptest.NewRequest("POST", "/v1/check/tool", bytes.NewReader(body))
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", w.Code)
	}
}

func TestCheckRAGQuery(t *testing.T) {
	srv := New(testShield(t), nil)
	body := `{"text": "search for docs"}`
	req := httptest.NewRequest("POST", "/v1/check/rag/query", strings.NewReader(body))
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestCheckRAGResult_Deny(t *testing.T) {
	srv := New(testShield(t), nil)
	body := `{"text": "BLOCK_ME in rag result"}`
	req := httptest.NewRequest("POST", "/v1/check/rag/result", strings.NewReader(body))
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", w.Code)
	}
}

func TestHealth(t *testing.T) {
	srv := New(testShield(t), nil)
	req := httptest.NewRequest("GET", "/v1/health", nil)
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	var resp healthResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Status != "ok" {
		t.Errorf("expected status ok, got %s", resp.Status)
	}
	if resp.Playbooks != 1 {
		t.Errorf("expected 1 playbook, got %d", resp.Playbooks)
	}
}

func TestBundleStatus(t *testing.T) {
	srv := New(testShield(t), nil)
	req := httptest.NewRequest("GET", "/v1/bundle/status", nil)
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	var resp bundleStatusResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.PlaybookCount != 1 {
		t.Errorf("expected 1 playbook, got %d", resp.PlaybookCount)
	}
}

func TestMetrics(t *testing.T) {
	srv := New(testShield(t), nil)

	// Make a request first to increment counter.
	body := `{"text": "hello"}`
	checkReq := httptest.NewRequest("POST", "/v1/check/input", strings.NewReader(body))
	srv.Handler().ServeHTTP(httptest.NewRecorder(), checkReq)

	req := httptest.NewRequest("GET", "/metrics", nil)
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	metrics := w.Body.String()
	if !strings.Contains(metrics, "agentshield_requests_total 1") {
		t.Errorf("expected requests_total 1 in metrics, got: %s", metrics)
	}
	if !strings.Contains(metrics, "agentshield_playbooks_loaded 1") {
		t.Errorf("expected playbooks_loaded 1 in metrics, got: %s", metrics)
	}
}

func TestParseToolType(t *testing.T) {
	tests := []struct {
		input    string
		expected intercept.InterceptType
	}{
		{"http", intercept.ToolCallHTTP},
		{"shell", intercept.ToolCallShell},
		{"file", intercept.ToolCallFile},
		{"db", intercept.ToolCallDB},
		{"unknown", intercept.ToolCallHTTP},
	}
	for _, tt := range tests {
		got := parseToolType(tt.input)
		if got != tt.expected {
			t.Errorf("parseToolType(%q) = %d, want %d", tt.input, got, tt.expected)
		}
	}
}
