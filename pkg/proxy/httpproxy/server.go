// Package httpproxy provides an HTTP server that exposes the AgentShield
// evaluation API as REST endpoints, allowing any language to use AgentShield.
package httpproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	agentshield "github.com/agentshield/agentshield"
	"github.com/agentshield/agentshield/pkg/intercept"
)

// Server is the HTTP proxy server.
type Server struct {
	shield   *agentshield.Shield
	logger   *slog.Logger
	mux      *http.ServeMux
	server   *http.Server
	startAt  time.Time
	reqCount atomic.Int64
}

// Config configures the HTTP proxy server.
type Config struct {
	Addr         string
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	Logger       *slog.Logger
}

// DefaultConfig returns sensible defaults.
func DefaultConfig() *Config {
	return &Config{
		Addr:         ":9090",
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
	}
}

// New creates a new HTTP proxy server wrapping the given shield.
func New(shield *agentshield.Shield, cfg *Config) *Server {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	s := &Server{
		shield:  shield,
		logger:  logger,
		mux:     http.NewServeMux(),
		startAt: time.Now(),
	}

	// Register routes.
	s.mux.HandleFunc("POST /v1/check/input", s.handleCheckInput)
	s.mux.HandleFunc("POST /v1/check/llm/request", s.handleCheckLLMRequest)
	s.mux.HandleFunc("POST /v1/check/llm/response", s.handleCheckLLMResponse)
	s.mux.HandleFunc("POST /v1/check/tool", s.handleCheckToolCall)
	s.mux.HandleFunc("POST /v1/check/rag/query", s.handleCheckRAGQuery)
	s.mux.HandleFunc("POST /v1/check/rag/result", s.handleCheckRAGResult)
	s.mux.HandleFunc("GET /v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /v1/bundle/status", s.handleBundleStatus)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)

	s.server = &http.Server{
		Addr:         cfg.Addr,
		Handler:      s.mux,
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout,
	}

	return s
}

// ListenAndServe starts the HTTP server.
func (s *Server) ListenAndServe() error {
	s.logger.Info("HTTP proxy starting", "addr", s.server.Addr)
	return s.server.ListenAndServe()
}

// Serve starts the HTTP server on the given listener.
func (s *Server) Serve(ln net.Listener) error {
	s.logger.Info("HTTP proxy starting", "addr", ln.Addr().String())
	return s.server.Serve(ln)
}

// Shutdown gracefully shuts down the server.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.server.Shutdown(ctx)
}

// Handler returns the underlying http.Handler for testing.
func (s *Server) Handler() http.Handler {
	return s.mux
}

// --- Request/Response types ---

type checkInputReq struct {
	Text      string                 `json:"text"`
	SessionID string                 `json:"session_id,omitempty"`
	Metadata  map[string]interface{} `json:"metadata,omitempty"`
}

type checkLLMReq struct {
	Text      string                 `json:"text"`
	SessionID string                 `json:"session_id,omitempty"`
	Metadata  map[string]interface{} `json:"metadata,omitempty"`
}

type checkToolReq struct {
	Type       string                 `json:"type"` // "http", "shell", "file", "db"
	Text       string                 `json:"text"`
	HTTPMethod string                 `json:"http_method,omitempty"`
	HTTPURL    string                 `json:"http_url,omitempty"`
	Command    string                 `json:"command,omitempty"`
	Args       []string               `json:"args,omitempty"`
	FilePath   string                 `json:"file_path,omitempty"`
	Query      string                 `json:"query,omitempty"`
	DBType     string                 `json:"db_type,omitempty"`
	SessionID  string                 `json:"session_id,omitempty"`
	Metadata   map[string]interface{} `json:"metadata,omitempty"`
}

type checkRAGReq struct {
	Text      string                 `json:"text"`
	SessionID string                 `json:"session_id,omitempty"`
	Metadata  map[string]interface{} `json:"metadata,omitempty"`
}

type checkResponse struct {
	Decision      string   `json:"decision"`
	Allowed       bool     `json:"allowed"`
	SanitizedText string   `json:"sanitized_text,omitempty"`
	DenyReason    string   `json:"deny_reason,omitempty"`
	ErrorCode     string   `json:"error_code,omitempty"`
	FiredRules    int      `json:"fired_rules"`
	LatencyNs     int64    `json:"latency_ns"`
	RuleIDs       []string `json:"rule_ids,omitempty"`
}

type healthResponse struct {
	Status    string `json:"status"`
	Uptime    string `json:"uptime"`
	Playbooks int    `json:"playbooks"`
	Requests  int64  `json:"requests_total"`
}

type bundleStatusResponse struct {
	PlaybookCount int `json:"playbook_count"`
}

// --- Handlers ---

func (s *Server) handleCheckInput(w http.ResponseWriter, r *http.Request) {
	s.reqCount.Add(1)
	var req checkInputReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := s.shield.CheckInput(r.Context(), agentshield.CheckInputRequest{
		Text:      req.Text,
		SessionID: req.SessionID,
		Metadata:  req.Metadata,
	})
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.writeCheckResponse(w, result)
}

func (s *Server) handleCheckLLMRequest(w http.ResponseWriter, r *http.Request) {
	s.reqCount.Add(1)
	var req checkLLMReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := s.shield.CheckLLMRequest(r.Context(), agentshield.CheckLLMRequestInput{
		Text:      req.Text,
		SessionID: req.SessionID,
		Metadata:  req.Metadata,
	})
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.writeCheckResponse(w, result)
}

func (s *Server) handleCheckLLMResponse(w http.ResponseWriter, r *http.Request) {
	s.reqCount.Add(1)
	var req checkLLMReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := s.shield.CheckLLMResponse(r.Context(), agentshield.CheckLLMResponseInput{
		Text:      req.Text,
		SessionID: req.SessionID,
		Metadata:  req.Metadata,
	})
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.writeCheckResponse(w, result)
}

func (s *Server) handleCheckToolCall(w http.ResponseWriter, r *http.Request) {
	s.reqCount.Add(1)
	var req checkToolReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	toolType := parseToolType(req.Type)
	result, err := s.shield.CheckToolCall(r.Context(), agentshield.CheckToolCallRequest{
		Type:       toolType,
		Text:       req.Text,
		HTTPMethod: req.HTTPMethod,
		HTTPURL:    req.HTTPURL,
		Command:    req.Command,
		Args:       req.Args,
		FilePath:   req.FilePath,
		Query:      req.Query,
		DBType:     req.DBType,
		SessionID:  req.SessionID,
		Metadata:   req.Metadata,
	})
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.writeCheckResponse(w, result)
}

func (s *Server) handleCheckRAGQuery(w http.ResponseWriter, r *http.Request) {
	s.reqCount.Add(1)
	var req checkRAGReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := s.shield.CheckRAGQuery(r.Context(), agentshield.CheckRAGQueryRequest{
		Text:      req.Text,
		SessionID: req.SessionID,
		Metadata:  req.Metadata,
	})
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.writeCheckResponse(w, result)
}

func (s *Server) handleCheckRAGResult(w http.ResponseWriter, r *http.Request) {
	s.reqCount.Add(1)
	var req checkRAGReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := s.shield.CheckRAGResult(r.Context(), agentshield.CheckRAGResultRequest{
		Text:      req.Text,
		SessionID: req.SessionID,
		Metadata:  req.Metadata,
	})
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.writeCheckResponse(w, result)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	resp := healthResponse{
		Status:    "ok",
		Uptime:    time.Since(s.startAt).Round(time.Second).String(),
		Playbooks: s.shield.PlaybookCount(),
		Requests:  s.reqCount.Load(),
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleBundleStatus(w http.ResponseWriter, _ *http.Request) {
	resp := bundleStatusResponse{
		PlaybookCount: s.shield.PlaybookCount(),
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "# HELP agentshield_requests_total Total number of check requests\n")
	fmt.Fprintf(w, "# TYPE agentshield_requests_total counter\n")
	fmt.Fprintf(w, "agentshield_requests_total %d\n", s.reqCount.Load())
	fmt.Fprintf(w, "# HELP agentshield_playbooks_loaded Number of loaded playbooks\n")
	fmt.Fprintf(w, "# TYPE agentshield_playbooks_loaded gauge\n")
	fmt.Fprintf(w, "agentshield_playbooks_loaded %d\n", s.shield.PlaybookCount())
	fmt.Fprintf(w, "# HELP agentshield_uptime_seconds Server uptime in seconds\n")
	fmt.Fprintf(w, "# TYPE agentshield_uptime_seconds gauge\n")
	fmt.Fprintf(w, "agentshield_uptime_seconds %.0f\n", time.Since(s.startAt).Seconds())
}

// --- Helpers ---

func (s *Server) writeCheckResponse(w http.ResponseWriter, result *agentshield.CheckResult) {
	var ruleIDs []string
	for _, fr := range result.FiredRules {
		ruleIDs = append(ruleIDs, fr.PlaybookID)
	}

	resp := checkResponse{
		Decision:      result.Decision.String(),
		Allowed:       result.Allowed,
		SanitizedText: result.SanitizedText,
		DenyReason:    result.DenyReason,
		ErrorCode:     result.ErrorCode,
		FiredRules:    len(result.FiredRules),
		LatencyNs:     result.LatencyNs,
		RuleIDs:       ruleIDs,
	}

	status := http.StatusOK
	if !result.Allowed && result.DenyReason != "" {
		status = http.StatusForbidden
	}

	s.writeJSON(w, status, resp)
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) writeError(w http.ResponseWriter, status int, msg string) {
	s.writeJSON(w, status, map[string]string{"error": msg})
}

func parseToolType(t string) intercept.InterceptType {
	switch t {
	case "http":
		return intercept.ToolCallHTTP
	case "shell":
		return intercept.ToolCallShell
	case "file":
		return intercept.ToolCallFile
	case "db":
		return intercept.ToolCallDB
	default:
		return intercept.ToolCallHTTP
	}
}
