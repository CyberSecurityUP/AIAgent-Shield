// Package grpcproxy provides a gRPC-compatible server for the AgentShield
// evaluation API. This is a lightweight implementation using net/http that
// exposes a JSON-over-HTTP/2 interface compatible with gRPC-Web clients.
//
// For full gRPC support with protobuf, compile api/proto/agentshield/v1/shield.proto
// and replace this with a generated server. This implementation provides the
// same API surface without requiring protoc or external gRPC dependencies.
package grpcproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	agentshield "github.com/agentshield/agentshield"
	"github.com/agentshield/agentshield/pkg/intercept"
)

// Server is the gRPC-compatible proxy server.
type Server struct {
	shield *agentshield.Shield
	logger *slog.Logger
	mux    *http.ServeMux
	server *http.Server
}

// Config for the gRPC server.
type Config struct {
	Addr   string
	Logger *slog.Logger
}

// DefaultConfig returns sensible defaults.
func DefaultConfig() *Config {
	return &Config{
		Addr: ":9091",
	}
}

// EvaluateRequest is the gRPC Evaluate RPC request.
type EvaluateRequest struct {
	InterceptType string                 `json:"intercept_type"`
	Content       ContentPayload         `json:"content"`
	TenantID      string                 `json:"tenant_id,omitempty"`
	AgentID       string                 `json:"agent_id,omitempty"`
	SessionID     string                 `json:"session_id,omitempty"`
	Metadata      map[string]interface{} `json:"metadata,omitempty"`
}

// ContentPayload carries the content to evaluate.
type ContentPayload struct {
	Text       string   `json:"text,omitempty"`
	HTTPMethod string   `json:"http_method,omitempty"`
	HTTPURL    string   `json:"http_url,omitempty"`
	Command    string   `json:"command,omitempty"`
	Args       []string `json:"args,omitempty"`
	FilePath   string   `json:"file_path,omitempty"`
	Query      string   `json:"query,omitempty"`
	DBType     string   `json:"db_type,omitempty"`
}

// EvaluateResponse is the gRPC Evaluate RPC response.
type EvaluateResponse struct {
	Decision      string   `json:"decision"`
	Allowed       bool     `json:"allowed"`
	SanitizedText string   `json:"sanitized_text,omitempty"`
	DenyReason    string   `json:"deny_reason,omitempty"`
	ErrorCode     string   `json:"error_code,omitempty"`
	FiredRuleIDs  []string `json:"fired_rule_ids,omitempty"`
	LatencyNs     int64    `json:"latency_ns"`
}

// HealthResponse is the gRPC HealthCheck RPC response.
type HealthResponse struct {
	Status        string `json:"status"`
	PlaybookCount int    `json:"playbook_count"`
}

// New creates a gRPC-compatible proxy server.
func New(shield *agentshield.Shield, cfg *Config) *Server {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	s := &Server{
		shield: shield,
		logger: logger,
		mux:    http.NewServeMux(),
	}

	// gRPC-style paths: /agentshield.v1.ShieldService/MethodName
	s.mux.HandleFunc("POST /agentshield.v1.ShieldService/Evaluate", s.handleEvaluate)
	s.mux.HandleFunc("POST /agentshield.v1.ShieldService/HealthCheck", s.handleHealthCheck)

	s.server = &http.Server{
		Addr:         cfg.Addr,
		Handler:      s.mux,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	return s
}

// ListenAndServe starts the server.
func (s *Server) ListenAndServe() error {
	s.logger.Info("gRPC proxy starting", "addr", s.server.Addr)
	return s.server.ListenAndServe()
}

// Serve starts on a listener.
func (s *Server) Serve(ln net.Listener) error {
	s.logger.Info("gRPC proxy starting", "addr", ln.Addr().String())
	return s.server.Serve(ln)
}

// Shutdown gracefully shuts down the server.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.server.Shutdown(ctx)
}

// Handler returns the http.Handler for testing.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	var req EvaluateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}

	result, err := s.evaluate(r.Context(), &req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleHealthCheck(w http.ResponseWriter, _ *http.Request) {
	resp := HealthResponse{
		Status:        "SERVING",
		PlaybookCount: s.shield.PlaybookCount(),
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) evaluate(ctx context.Context, req *EvaluateRequest) (*EvaluateResponse, error) {
	itype := parseInterceptType(req.InterceptType)

	var result *agentshield.CheckResult
	var err error

	switch itype {
	case intercept.UserInput:
		result, err = s.shield.CheckInput(ctx, agentshield.CheckInputRequest{
			Text:      req.Content.Text,
			SessionID: req.SessionID,
			Metadata:  req.Metadata,
		})
	case intercept.LLMRequest:
		result, err = s.shield.CheckLLMRequest(ctx, agentshield.CheckLLMRequestInput{
			Text:      req.Content.Text,
			SessionID: req.SessionID,
			Metadata:  req.Metadata,
		})
	case intercept.LLMResponse:
		result, err = s.shield.CheckLLMResponse(ctx, agentshield.CheckLLMResponseInput{
			Text:      req.Content.Text,
			SessionID: req.SessionID,
			Metadata:  req.Metadata,
		})
	case intercept.ToolCallHTTP, intercept.ToolCallShell, intercept.ToolCallFile, intercept.ToolCallDB:
		result, err = s.shield.CheckToolCall(ctx, agentshield.CheckToolCallRequest{
			Type:       itype,
			Text:       req.Content.Text,
			HTTPMethod: req.Content.HTTPMethod,
			HTTPURL:    req.Content.HTTPURL,
			Command:    req.Content.Command,
			Args:       req.Content.Args,
			FilePath:   req.Content.FilePath,
			Query:      req.Content.Query,
			DBType:     req.Content.DBType,
			SessionID:  req.SessionID,
			Metadata:   req.Metadata,
		})
	case intercept.RAGQuery:
		result, err = s.shield.CheckRAGQuery(ctx, agentshield.CheckRAGQueryRequest{
			Text:      req.Content.Text,
			SessionID: req.SessionID,
			Metadata:  req.Metadata,
		})
	case intercept.RAGResult:
		result, err = s.shield.CheckRAGResult(ctx, agentshield.CheckRAGResultRequest{
			Text:      req.Content.Text,
			SessionID: req.SessionID,
			Metadata:  req.Metadata,
		})
	default:
		return nil, fmt.Errorf("unknown intercept type: %s", req.InterceptType)
	}

	if err != nil {
		return nil, err
	}

	var ruleIDs []string
	for _, fr := range result.FiredRules {
		ruleIDs = append(ruleIDs, fr.PlaybookID)
	}

	return &EvaluateResponse{
		Decision:      result.Decision.String(),
		Allowed:       result.Allowed,
		SanitizedText: result.SanitizedText,
		DenyReason:    result.DenyReason,
		ErrorCode:     result.ErrorCode,
		FiredRuleIDs:  ruleIDs,
		LatencyNs:     result.LatencyNs,
	}, nil
}

func parseInterceptType(s string) intercept.InterceptType {
	switch s {
	case "user_input":
		return intercept.UserInput
	case "llm_request":
		return intercept.LLMRequest
	case "llm_response":
		return intercept.LLMResponse
	case "tool_call_http":
		return intercept.ToolCallHTTP
	case "tool_call_shell":
		return intercept.ToolCallShell
	case "tool_call_file":
		return intercept.ToolCallFile
	case "tool_call_db":
		return intercept.ToolCallDB
	case "rag_query":
		return intercept.RAGQuery
	case "rag_result":
		return intercept.RAGResult
	default:
		return intercept.UserInput
	}
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
