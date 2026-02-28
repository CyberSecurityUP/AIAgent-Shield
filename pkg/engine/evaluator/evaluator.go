// Package evaluator runs compiled playbooks against an interception context
// and produces a merged decision result.
package evaluator

import (
	"context"
	"fmt"
	"time"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/engine/index"
	"github.com/agentshield/agentshield/pkg/intercept"
)

// Config controls evaluator behaviour.
type Config struct {
	// ShortCircuitCriticalDeny stops evaluation immediately when a CRITICAL-severity
	// DENY playbook fires.
	ShortCircuitCriticalDeny bool

	// MaxEvaluationTime is the maximum wall-clock time the evaluator is allowed
	// to spend evaluating playbooks. Zero means no limit (relies on ctx alone).
	MaxEvaluationTime time.Duration
}

// DefaultConfig returns a Config with sensible production defaults.
func DefaultConfig() *Config {
	return &Config{
		ShortCircuitCriticalDeny: true,
		MaxEvaluationTime:        5 * time.Second,
	}
}

// Evaluator runs compiled playbooks against interception contexts.
type Evaluator struct {
	index *index.PlaybookIndex
	cfg   *Config
}

// New creates an Evaluator backed by the given index and configuration.
// If cfg is nil, DefaultConfig() is used.
func New(idx *index.PlaybookIndex, cfg *Config) *Evaluator {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	return &Evaluator{
		index: idx,
		cfg:   cfg,
	}
}

// Evaluate runs all applicable playbooks against ictx and returns the merged result.
// It respects ctx cancellation and the configured MaxEvaluationTime.
func (e *Evaluator) Evaluate(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
	start := time.Now()

	// Apply MaxEvaluationTime as a deadline on the context if configured.
	if e.cfg.MaxEvaluationTime > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, e.cfg.MaxEvaluationTime)
		defer cancel()
	}

	// Lookup applicable playbooks by intercept type.
	playbooks := e.index.Lookup(ictx.Type)

	var fired []decision.FiredRule

	for _, cpb := range playbooks {
		// Check context cancellation before each evaluation.
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("evaluation cancelled: %w", ctx.Err())
		default:
		}

		// Skip disabled playbooks.
		if !cpb.Source.Enabled {
			continue
		}

		// Run the compiled matcher.
		matched, evidence := cpb.Matcher.Match(ictx)
		if !matched {
			continue
		}

		// Convert evidence.
		var ev []decision.Evidence
		ev = append(ev, evidence...)

		fr := decision.FiredRule{
			PlaybookID:  cpb.Source.ID,
			PlaybookVer: cpb.Source.Version,
			Decision:    cpb.Source.Action.Decision,
			Severity:    cpb.Source.Severity,
			Evidence:    ev,
			DenyReason:  cpb.Source.Action.DenyReason,
			ErrorCode:   cpb.Source.Action.ErrorCode,
		}
		if cpb.Source.Action.Sanitizer != nil {
			fr.SanitizerName = cpb.Source.Action.Sanitizer.Name
			fr.SanitizerConfig = cpb.Source.Action.Sanitizer.Config
		}
		fired = append(fired, fr)

		// Short-circuit on CRITICAL DENY if configured.
		if e.cfg.ShortCircuitCriticalDeny &&
			fr.Decision == decision.Deny &&
			fr.Severity == decision.SeverityCritical {
			break
		}
	}

	// Merge all fired rules.
	mergeCfg := &decision.MergeConfig{
		ShortCircuitCriticalDeny: e.cfg.ShortCircuitCriticalDeny,
	}
	result := decision.Merge(fired, mergeCfg)
	result.LatencyNs = time.Since(start).Nanoseconds()

	return result, nil
}
