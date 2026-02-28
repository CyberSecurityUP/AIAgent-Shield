// Package agentshield provides the top-level Shield facade — the primary
// developer-facing API for intercepting and evaluating AI agent traffic.
//
// Usage:
//
//	shield, err := agentshield.New(
//	    agentshield.WithTenantID("tenant-1"),
//	    agentshield.WithAgentID("my-agent"),
//	    agentshield.WithOfflineMode(true),
//	    agentshield.WithPlaybooksDir("./playbooks"),
//	)
//	if err != nil { log.Fatal(err) }
//	defer shield.Close()
//
//	result, err := shield.CheckInput(ctx, agentshield.CheckInputRequest{
//	    Text: userPrompt,
//	})
//	if !result.Allowed {
//	    fmt.Println("Blocked:", result.DenyReason)
//	}
package agentshield

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/agentshield/agentshield/pkg/bundle"
	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/engine/compiler"
	"github.com/agentshield/agentshield/pkg/engine/evaluator"
	"github.com/agentshield/agentshield/pkg/engine/index"
	"github.com/agentshield/agentshield/pkg/intercept"
	"github.com/agentshield/agentshield/pkg/pipeline"
	"github.com/agentshield/agentshield/pkg/playbook"
	"github.com/agentshield/agentshield/pkg/sanitizer"
	"github.com/agentshield/agentshield/pkg/telemetry"
)

// Shield is the main entry point for evaluating AI agent traffic against
// security policies. It is safe for concurrent use after creation.
type Shield struct {
	tenantID  string
	agentID   string
	failMode  string // "open" or "closed"
	pipeline  *pipeline.Pipeline
	evaluator *evaluator.Evaluator
	sanitizer *sanitizer.Registry
	emitter   telemetry.Emitter
	index     atomic.Pointer[index.PlaybookIndex]
	closed    atomic.Bool
}

// Option configures a Shield instance.
type Option func(*shieldConfig)

type shieldConfig struct {
	tenantID    string
	agentID     string
	failMode    string
	offlineMode bool

	// Playbook sources (at least one required).
	playbooksDir string
	playbooks    []*playbook.Playbook
	bundle       *bundle.Bundle
	bundlePath   string

	// Engine tuning.
	shortCircuitCriticalDeny bool
	engineTimeout            time.Duration

	// Custom sanitizers.
	customSanitizers map[string]sanitizer.Func

	// Telemetry.
	emitter telemetry.Emitter

	// Pipeline interceptors (prepended before the default chain).
	interceptors []pipeline.Interceptor
}

func defaultShieldConfig() *shieldConfig {
	return &shieldConfig{
		failMode:                 "closed",
		shortCircuitCriticalDeny: true,
		engineTimeout:            5 * time.Second,
	}
}

// WithTenantID sets the tenant identifier.
func WithTenantID(id string) Option {
	return func(c *shieldConfig) { c.tenantID = id }
}

// WithAgentID sets the agent identifier.
func WithAgentID(id string) Option {
	return func(c *shieldConfig) { c.agentID = id }
}

// WithFailMode sets the behaviour when an internal error occurs during evaluation.
// "closed" (default) denies on error; "open" allows on error.
func WithFailMode(mode string) Option {
	return func(c *shieldConfig) { c.failMode = mode }
}

// WithOfflineMode enables offline-only operation (no cloud sync).
func WithOfflineMode(enabled bool) Option {
	return func(c *shieldConfig) { c.offlineMode = enabled }
}

// WithPlaybooksDir loads all YAML playbooks from the given directory.
func WithPlaybooksDir(dir string) Option {
	return func(c *shieldConfig) { c.playbooksDir = dir }
}

// WithPlaybooks provides pre-parsed playbooks directly.
func WithPlaybooks(pbs ...*playbook.Playbook) Option {
	return func(c *shieldConfig) { c.playbooks = append(c.playbooks, pbs...) }
}

// WithBundle provides a pre-loaded bundle as the playbook source.
func WithBundle(b *bundle.Bundle) Option {
	return func(c *shieldConfig) { c.bundle = b }
}

// WithBundlePath loads a signed bundle from the given tar.gz file path.
func WithBundlePath(path string) Option {
	return func(c *shieldConfig) { c.bundlePath = path }
}

// WithShortCircuit enables or disables short-circuit on critical DENY.
func WithShortCircuit(enabled bool) Option {
	return func(c *shieldConfig) { c.shortCircuitCriticalDeny = enabled }
}

// WithEngineTimeout sets the maximum evaluation time per request.
func WithEngineTimeout(d time.Duration) Option {
	return func(c *shieldConfig) { c.engineTimeout = d }
}

// WithSanitizer registers a custom sanitizer function.
func WithSanitizer(name string, fn sanitizer.Func) Option {
	return func(c *shieldConfig) {
		if c.customSanitizers == nil {
			c.customSanitizers = make(map[string]sanitizer.Func)
		}
		c.customSanitizers[name] = fn
	}
}

// WithEmitter sets the telemetry emitter. Defaults to NoopEmitter.
func WithEmitter(e telemetry.Emitter) Option {
	return func(c *shieldConfig) { c.emitter = e }
}

// WithInterceptors prepends custom interceptors to the pipeline.
func WithInterceptors(interceptors ...pipeline.Interceptor) Option {
	return func(c *shieldConfig) { c.interceptors = append(c.interceptors, interceptors...) }
}

// New creates a new Shield instance with the given options.
// At least one playbook source (WithPlaybooksDir or WithPlaybooks) must be provided.
func New(opts ...Option) (*Shield, error) {
	cfg := defaultShieldConfig()
	for _, o := range opts {
		o(cfg)
	}

	// Collect playbooks from all sources.
	allPlaybooks, err := collectPlaybooks(cfg)
	if err != nil {
		return nil, fmt.Errorf("agentshield: loading playbooks: %w", err)
	}

	// Compile playbooks.
	compiled := make([]*compiler.CompiledPlaybook, 0, len(allPlaybooks))
	for _, pb := range allPlaybooks {
		cpb, err := compiler.Compile(pb)
		if err != nil {
			return nil, fmt.Errorf("agentshield: %w", err)
		}
		compiled = append(compiled, cpb)
	}

	// Build the immutable index.
	idx := index.NewIndex(compiled)

	// Create the evaluator.
	evalCfg := &evaluator.Config{
		ShortCircuitCriticalDeny: cfg.shortCircuitCriticalDeny,
		MaxEvaluationTime:        cfg.engineTimeout,
	}
	eval := evaluator.New(idx, evalCfg)

	// Build the sanitizer registry.
	reg := sanitizer.NewRegistry()
	for name, fn := range cfg.customSanitizers {
		reg.Register(name, fn)
	}

	// Telemetry emitter.
	emitter := cfg.emitter
	if emitter == nil {
		emitter = telemetry.NewNoopEmitter()
	}

	// Build the pipeline.
	interceptors := []pipeline.Interceptor{
		pipeline.RecoveryInterceptor(),
		pipeline.TracingInterceptor(),
		pipeline.TimingInterceptor(),
	}
	// Prepend user-provided interceptors (they run after recovery/tracing but before timing).
	if len(cfg.interceptors) > 0 {
		// Insert custom interceptors between tracing and timing.
		interceptors = append(interceptors[:2], append(cfg.interceptors, interceptors[2:]...)...)
	}

	coreHandler := func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
		return eval.Evaluate(ctx, ictx)
	}
	pipe := pipeline.New(coreHandler, interceptors...)

	s := &Shield{
		tenantID:  cfg.tenantID,
		agentID:   cfg.agentID,
		failMode:  cfg.failMode,
		pipeline:  pipe,
		evaluator: eval,
		sanitizer: reg,
		emitter:   emitter,
	}
	s.index.Store(idx)

	return s, nil
}

// ---------------------------------------------------------------------------
// Check methods — one per InterceptType
// ---------------------------------------------------------------------------

// CheckInputRequest is the input for user-input interception.
type CheckInputRequest struct {
	Text      string
	SessionID string
	Metadata  map[string]interface{}
}

// CheckResult is the outcome of a shield check.
type CheckResult struct {
	// Decision is the final policy decision.
	Decision decision.Decision

	// Allowed is true when the decision is ALLOW.
	Allowed bool

	// SanitizedText contains the sanitized text when Decision is SANITIZE.
	// Empty if no sanitization was applied.
	SanitizedText string

	// DenyReason explains why the request was denied (only for DENY).
	DenyReason string

	// ErrorCode is a machine-readable error code (only for DENY).
	ErrorCode string

	// FiredRules lists all playbooks that matched.
	FiredRules []decision.FiredRule

	// LatencyNs is the wall-clock time spent in evaluation.
	LatencyNs int64
}

// CheckInput evaluates user input against security policies.
func (s *Shield) CheckInput(ctx context.Context, req CheckInputRequest) (*CheckResult, error) {
	ictx := intercept.NewContext(intercept.UserInput)
	ictx.TenantID = s.tenantID
	ictx.AgentID = s.agentID
	ictx.SessionID = req.SessionID
	ictx.Content.Text = req.Text
	ictx.Metadata = req.Metadata
	return s.evaluate(ctx, ictx)
}

// CheckLLMRequestInput is the input for LLM request interception.
type CheckLLMRequestInput struct {
	Text      string
	SessionID string
	Metadata  map[string]interface{}
}

// CheckLLMRequest evaluates an outbound LLM request.
func (s *Shield) CheckLLMRequest(ctx context.Context, req CheckLLMRequestInput) (*CheckResult, error) {
	ictx := intercept.NewContext(intercept.LLMRequest)
	ictx.TenantID = s.tenantID
	ictx.AgentID = s.agentID
	ictx.SessionID = req.SessionID
	ictx.Content.Text = req.Text
	ictx.Metadata = req.Metadata
	return s.evaluate(ctx, ictx)
}

// CheckLLMResponseInput is the input for LLM response interception.
type CheckLLMResponseInput struct {
	Text      string
	SessionID string
	Metadata  map[string]interface{}
}

// CheckLLMResponse evaluates an LLM response before it reaches the user or agent.
func (s *Shield) CheckLLMResponse(ctx context.Context, req CheckLLMResponseInput) (*CheckResult, error) {
	ictx := intercept.NewContext(intercept.LLMResponse)
	ictx.TenantID = s.tenantID
	ictx.AgentID = s.agentID
	ictx.SessionID = req.SessionID
	ictx.Content.Text = req.Text
	ictx.Metadata = req.Metadata
	return s.evaluate(ctx, ictx)
}

// CheckToolCallRequest is the input for tool call interception.
type CheckToolCallRequest struct {
	// Type specifies the tool call type. Must be one of:
	// ToolCallHTTP, ToolCallShell, ToolCallFile, ToolCallDB.
	Type intercept.InterceptType

	// Text is the primary content to evaluate (e.g., command, URL, query).
	Text string

	// Tool-specific fields (set the ones relevant to the Type).
	HTTPMethod string
	HTTPURL    string
	Command    string
	Args       []string
	FilePath   string
	Query      string
	DBType     string

	SessionID string
	Metadata  map[string]interface{}
}

// CheckToolCall evaluates a tool call (HTTP, shell, file, or DB).
func (s *Shield) CheckToolCall(ctx context.Context, req CheckToolCallRequest) (*CheckResult, error) {
	ictx := intercept.NewContext(req.Type)
	ictx.TenantID = s.tenantID
	ictx.AgentID = s.agentID
	ictx.SessionID = req.SessionID
	ictx.Content.Text = req.Text
	ictx.Content.HTTPMethod = req.HTTPMethod
	ictx.Content.HTTPURL = req.HTTPURL
	ictx.Content.Command = req.Command
	ictx.Content.Args = req.Args
	ictx.Content.FilePath = req.FilePath
	ictx.Content.Query = req.Query
	ictx.Content.DBType = req.DBType
	ictx.Metadata = req.Metadata
	return s.evaluate(ctx, ictx)
}

// CheckRAGQueryRequest is the input for RAG query interception.
type CheckRAGQueryRequest struct {
	Text      string
	SessionID string
	Metadata  map[string]interface{}
}

// CheckRAGQuery evaluates a RAG/retrieval query.
func (s *Shield) CheckRAGQuery(ctx context.Context, req CheckRAGQueryRequest) (*CheckResult, error) {
	ictx := intercept.NewContext(intercept.RAGQuery)
	ictx.TenantID = s.tenantID
	ictx.AgentID = s.agentID
	ictx.SessionID = req.SessionID
	ictx.Content.Text = req.Text
	ictx.Metadata = req.Metadata
	return s.evaluate(ctx, ictx)
}

// CheckRAGResultRequest is the input for RAG result interception.
type CheckRAGResultRequest struct {
	Text      string
	SessionID string
	Metadata  map[string]interface{}
}

// CheckRAGResult evaluates a RAG result before it is fed to the LLM.
func (s *Shield) CheckRAGResult(ctx context.Context, req CheckRAGResultRequest) (*CheckResult, error) {
	ictx := intercept.NewContext(intercept.RAGResult)
	ictx.TenantID = s.tenantID
	ictx.AgentID = s.agentID
	ictx.SessionID = req.SessionID
	ictx.Content.Text = req.Text
	ictx.Metadata = req.Metadata
	return s.evaluate(ctx, ictx)
}

// Close shuts down the shield, flushing any pending telemetry events.
func (s *Shield) Close() error {
	if s.closed.Swap(true) {
		return nil // already closed
	}
	if err := s.emitter.Flush(context.Background()); err != nil {
		return fmt.Errorf("agentshield: flushing telemetry: %w", err)
	}
	return s.emitter.Close()
}

// PlaybookCount returns the number of compiled playbooks loaded.
func (s *Shield) PlaybookCount() int {
	idx := s.index.Load()
	if idx == nil {
		return 0
	}
	return idx.Count()
}

// ---------------------------------------------------------------------------
// internal helpers
// ---------------------------------------------------------------------------

func (s *Shield) evaluate(ctx context.Context, ictx *intercept.Context) (*CheckResult, error) {
	if s.closed.Load() {
		return nil, fmt.Errorf("agentshield: shield is closed")
	}

	result, err := s.pipeline.Execute(ctx, ictx)
	if err != nil {
		return s.handleError(err)
	}

	cr := &CheckResult{
		Decision:   result.Decision,
		Allowed:    result.Decision == decision.Allow,
		DenyReason: result.DenyReason,
		ErrorCode:  result.ErrorCode,
		FiredRules: result.FiredRules,
		LatencyNs:  result.LatencyNs,
	}

	// Apply sanitization if needed.
	if result.Decision == decision.Sanitize && len(result.Sanitizations) > 0 {
		sanitized := ictx.Content.Text
		for _, san := range result.Sanitizations {
			sanitized, err = s.sanitizer.Apply(san.SanitizerName, sanitized, san.Config)
			if err != nil {
				return s.handleError(fmt.Errorf("sanitizer %q: %w", san.SanitizerName, err))
			}
		}
		cr.SanitizedText = sanitized
	}

	return cr, nil
}

// handleError implements fail-open/fail-closed behaviour.
func (s *Shield) handleError(err error) (*CheckResult, error) {
	if s.failMode == "open" {
		return &CheckResult{
			Decision: decision.Allow,
			Allowed:  true,
		}, nil
	}
	// fail-closed: return the error.
	return nil, fmt.Errorf("agentshield: evaluation failed: %w", err)
}

// collectPlaybooks gathers playbooks from all configured sources.
func collectPlaybooks(cfg *shieldConfig) ([]*playbook.Playbook, error) {
	var result []*playbook.Playbook

	// Load from bundle file path.
	if cfg.bundlePath != "" {
		b, err := bundle.LoadFromFile(cfg.bundlePath)
		if err != nil {
			return nil, fmt.Errorf("loading bundle from %q: %w", cfg.bundlePath, err)
		}
		result = append(result, b.Playbooks...)
	}

	// Load from pre-loaded bundle.
	if cfg.bundle != nil {
		result = append(result, cfg.bundle.Playbooks...)
	}

	// Load from directory.
	if cfg.playbooksDir != "" {
		entries, err := os.ReadDir(cfg.playbooksDir)
		if err != nil {
			return nil, fmt.Errorf("reading playbooks dir %q: %w", cfg.playbooksDir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
				continue
			}
			path := filepath.Join(cfg.playbooksDir, name)
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("reading playbook %q: %w", path, err)
			}
			pb, err := playbook.ParseYAML(data)
			if err != nil {
				return nil, fmt.Errorf("parsing playbook %q: %w", path, err)
			}
			result = append(result, pb)
		}
	}

	// Add directly-provided playbooks.
	result = append(result, cfg.playbooks...)

	if len(result) == 0 {
		return nil, fmt.Errorf("no playbooks loaded: provide WithPlaybooksDir, WithPlaybooks, WithBundle, or WithBundlePath")
	}

	return result, nil
}
