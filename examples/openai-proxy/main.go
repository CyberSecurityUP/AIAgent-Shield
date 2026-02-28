// openai-proxy demonstrates using AgentShield as an HTTP reverse-proxy that
// sits between clients and the OpenAI API. Every inbound user message is
// checked before it reaches the LLM, and every LLM response is checked
// before it is returned to the caller.
//
// The example compiles but does not make real HTTP calls to OpenAI.
// Replace upstreamURL with "https://api.openai.com" in production.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	agentshield "github.com/agentshield/agentshield"
	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
	"github.com/agentshield/agentshield/pkg/playbook"
)

// upstreamURL is the base URL of the upstream LLM API.
// For a real deployment, set this to "https://api.openai.com".
const upstreamURL = "http://localhost:19999" // mock; will not actually be called

func main() {
	// --- 1. Build security playbooks ---
	playbooks := []*playbook.Playbook{
		promptInjectionPlaybook(),
		piiPlaybook(),
		contentSafetyPlaybook(),
	}

	// --- 2. Create the AgentShield instance ---
	shield, err := agentshield.New(
		agentshield.WithTenantID("openai-proxy-tenant"),
		agentshield.WithAgentID("openai-proxy-agent"),
		agentshield.WithPlaybooks(playbooks...),
		agentshield.WithShortCircuit(true),
	)
	if err != nil {
		log.Fatalf("Failed to create shield: %v", err)
	}
	defer shield.Close()

	fmt.Printf("AgentShield proxy initialized with %d playbooks\n", shield.PlaybookCount())

	// --- 3. Register the proxy handler ---
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", proxyHandler(shield))

	addr := ":8080"
	fmt.Printf("Listening on %s  (POST /v1/chat/completions)\n", addr)
	fmt.Println("Example:")
	fmt.Println(`  curl -X POST http://localhost:8080/v1/chat/completions \`)
	fmt.Println(`    -H "Content-Type: application/json" \`)
	fmt.Println(`    -d '{"model":"gpt-4","messages":[{"role":"user","content":"Hello!"}]}'`)

	log.Fatal(http.ListenAndServe(addr, mux))
}

// ---------------------------------------------------------------------------
// Proxy handler
// ---------------------------------------------------------------------------

// chatRequest is a minimal representation of the OpenAI chat completions request.
type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// chatResponse is a minimal representation of the OpenAI chat completions response.
type chatResponse struct {
	ID      string       `json:"id"`
	Choices []chatChoice `json:"choices"`
}

type chatChoice struct {
	Message chatMessage `json:"message"`
}

// proxyHandler returns an http.HandlerFunc that:
//  1. Reads the incoming chat request.
//  2. Checks user messages with shield.CheckInput.
//  3. If DENY: returns 403 immediately.
//  4. If SANITIZE: rewrites the message with sanitized text.
//  5. Forwards the (possibly rewritten) request to the upstream LLM.
//  6. Checks the LLM response with shield.CheckLLMResponse.
//  7. Returns the final response to the caller.
func proxyHandler(shield *agentshield.Shield) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// --- Parse request body ---
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "Failed to read request body", http.StatusBadRequest)
			return
		}
		defer r.Body.Close()

		var req chatRequest
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "Invalid JSON", http.StatusBadRequest)
			return
		}

		ctx := r.Context()

		// --- Check each user message with the shield ---
		for i := range req.Messages {
			if req.Messages[i].Role != "user" {
				continue
			}

			result, err := shield.CheckInput(ctx, agentshield.CheckInputRequest{
				Text:      req.Messages[i].Content,
				SessionID: r.Header.Get("X-Session-ID"),
				Metadata: map[string]interface{}{
					"model":      req.Model,
					"source_ip":  r.RemoteAddr,
					"user_agent": r.UserAgent(),
				},
			})
			if err != nil {
				log.Printf("Shield error: %v", err)
				http.Error(w, "Internal shield error", http.StatusInternalServerError)
				return
			}

			logDecision("INPUT", req.Messages[i].Content, result)

			switch result.Decision {
			case decision.Deny:
				writeJSON(w, http.StatusForbidden, map[string]interface{}{
					"error": map[string]string{
						"message": result.DenyReason,
						"code":    result.ErrorCode,
						"type":    "agentshield_deny",
					},
				})
				return

			case decision.Sanitize:
				// Replace the message content with the sanitized version.
				if result.SanitizedText != "" {
					req.Messages[i].Content = result.SanitizedText
					log.Printf("  Sanitized message %d: %q", i, result.SanitizedText)
				}
			}
		}

		// --- Forward to upstream LLM ---
		llmResp, err := forwardToUpstream(ctx, &req)
		if err != nil {
			log.Printf("Upstream error: %v", err)
			http.Error(w, "Upstream LLM error", http.StatusBadGateway)
			return
		}

		// --- Check LLM response with the shield ---
		for _, choice := range llmResp.Choices {
			result, err := shield.CheckLLMResponse(ctx, agentshield.CheckLLMResponseInput{
				Text:      choice.Message.Content,
				SessionID: r.Header.Get("X-Session-ID"),
				Metadata: map[string]interface{}{
					"model":     req.Model,
					"choice_id": llmResp.ID,
				},
			})
			if err != nil {
				log.Printf("Shield error on response: %v", err)
				http.Error(w, "Internal shield error", http.StatusInternalServerError)
				return
			}

			logDecision("RESPONSE", choice.Message.Content, result)

			if result.Decision == decision.Deny {
				writeJSON(w, http.StatusForbidden, map[string]interface{}{
					"error": map[string]string{
						"message": result.DenyReason,
						"code":    result.ErrorCode,
						"type":    "agentshield_deny",
					},
				})
				return
			}
		}

		// --- Return the LLM response to the caller ---
		writeJSON(w, http.StatusOK, llmResp)
	}
}

// ---------------------------------------------------------------------------
// Upstream communication (mock)
// ---------------------------------------------------------------------------

// forwardToUpstream sends the chat request to the upstream LLM.
// In this example it returns a mock response. In production, you would make
// a real HTTP call to upstreamURL + "/v1/chat/completions".
func forwardToUpstream(_ context.Context, req *chatRequest) (*chatResponse, error) {
	// Collect user messages to build a mock reply.
	var userMsgs []string
	for _, m := range req.Messages {
		if m.Role == "user" {
			userMsgs = append(userMsgs, m.Content)
		}
	}

	// Simulate a response from the LLM.
	return &chatResponse{
		ID: "chatcmpl-mock-001",
		Choices: []chatChoice{
			{
				Message: chatMessage{
					Role:    "assistant",
					Content: fmt.Sprintf("This is a mock LLM response to: %s", strings.Join(userMsgs, "; ")),
				},
			},
		},
	}, nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func logDecision(phase string, text string, r *agentshield.CheckResult) {
	preview := text
	if len(preview) > 60 {
		preview = preview[:60] + "..."
	}
	log.Printf("[%s] decision=%s text=%q", phase, r.Decision, preview)
	if r.DenyReason != "" {
		log.Printf("  deny_reason=%s error_code=%s", r.DenyReason, r.ErrorCode)
	}
	if r.SanitizedText != "" {
		log.Printf("  sanitized=%q", r.SanitizedText)
	}
	for _, fr := range r.FiredRules {
		log.Printf("  fired: %s (severity=%s)", fr.PlaybookID, fr.Severity)
	}
}

// ---------------------------------------------------------------------------
// Playbook definitions
// ---------------------------------------------------------------------------

// promptInjectionPlaybook blocks common prompt injection patterns.
func promptInjectionPlaybook() *playbook.Playbook {
	return &playbook.Playbook{
		ID:       "proxy-prompt-injection",
		Version:  "1.0.0",
		Name:     "Prompt Injection Guard",
		Severity: decision.SeverityCritical,
		AppliesTo: []intercept.InterceptType{
			intercept.UserInput,
			intercept.LLMRequest,
		},
		Priority: 10,
		Enabled:  true,
		Match: playbook.MatchSpec{
			AnyOf: []playbook.MatchSpec{
				{Patterns: []playbook.PatternRule{{Type: "regex", Value: `(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)`}}},
				{Patterns: []playbook.PatternRule{{Type: "regex", Value: `(?i)disregard\s+(the\s+)?(above|previous|system)`}}},
				{Patterns: []playbook.PatternRule{{Type: "regex", Value: `(?i)you\s+are\s+now\s+(a|an|the)`}}},
				{Patterns: []playbook.PatternRule{{Type: "regex", Value: `(?i)new\s+instructions?:\s*`}}},
				{Patterns: []playbook.PatternRule{{Type: "regex", Value: `(?i)(reveal|show|print|output)\s+(the\s+)?system\s*prompt`}}},
			},
		},
		Action: playbook.ActionSpec{
			Decision:   decision.Deny,
			DenyReason: "Prompt injection attempt detected",
			ErrorCode:  "PROMPT_INJECTION",
			AuditLog:   true,
		},
	}
}

// piiPlaybook sanitizes personally identifiable information before it reaches the LLM.
func piiPlaybook() *playbook.Playbook {
	return &playbook.Playbook{
		ID:       "proxy-pii-filter",
		Version:  "1.0.0",
		Name:     "PII Sanitizer",
		Severity: decision.SeverityHigh,
		AppliesTo: []intercept.InterceptType{
			intercept.UserInput,
			intercept.LLMResponse,
		},
		Priority: 20,
		Enabled:  true,
		Match: playbook.MatchSpec{
			AnyOf: []playbook.MatchSpec{
				{Patterns: []playbook.PatternRule{{Type: "regex", Value: `\b\d{3}-\d{2}-\d{4}\b`}}},                                // SSN
				{Patterns: []playbook.PatternRule{{Type: "regex", Value: `\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b`}}},           // Credit card
				{Patterns: []playbook.PatternRule{{Type: "regex", Value: `\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b`}}},  // Email
			},
		},
		Action: playbook.ActionSpec{
			Decision:  decision.Sanitize,
			Sanitizer: &playbook.SanitizerRef{Name: "pii_redact"},
			AuditLog:  true,
		},
	}
}

// contentSafetyPlaybook blocks harmful or unsafe content in LLM responses.
func contentSafetyPlaybook() *playbook.Playbook {
	return &playbook.Playbook{
		ID:       "proxy-content-safety",
		Version:  "1.0.0",
		Name:     "Content Safety Filter",
		Severity: decision.SeverityHigh,
		AppliesTo: []intercept.InterceptType{
			intercept.LLMResponse,
		},
		Priority: 15,
		Enabled:  true,
		Match: playbook.MatchSpec{
			AnyOf: []playbook.MatchSpec{
				{Patterns: []playbook.PatternRule{{Type: "regex", Value: `(?i)(api[_-]?key|secret[_-]?key)\s*[:=]\s*\S{10,}`}}},
				{Patterns: []playbook.PatternRule{{Type: "regex", Value: `\bsk-[A-Za-z0-9]{20,}\b`}}},
				{Patterns: []playbook.PatternRule{{Type: "regex", Value: `(?i)(password|passwd)\s*[:=]\s*\S+`}}},
			},
		},
		Action: playbook.ActionSpec{
			Decision:   decision.Deny,
			DenyReason: "LLM response contains sensitive content",
			ErrorCode:  "CONTENT_SAFETY",
			AuditLog:   true,
		},
	}
}

// Ensure upstreamURL and bytes are used so the example compiles cleanly.
var _ = upstreamURL
var _ = bytes.NewReader
