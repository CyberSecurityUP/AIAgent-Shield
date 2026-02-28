// Package compiler compiles Playbook definitions into efficient, thread-safe
// matchers that can be evaluated concurrently against interception contexts.
package compiler

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
	"github.com/agentshield/agentshield/pkg/playbook"
)

// Matcher tests an interception context against a compiled set of conditions.
// Implementations must be safe for concurrent use.
type Matcher interface {
	Match(ctx *intercept.Context) (bool, []decision.Evidence)
}

// CompiledPlaybook pairs a source playbook with its compiled matcher.
type CompiledPlaybook struct {
	Source   *playbook.Playbook
	Matcher  Matcher
	Priority int
}

// Compile pre-compiles a Playbook into a CompiledPlaybook.
// Returns an error if any regex pattern is invalid.
func Compile(pb *playbook.Playbook) (*CompiledPlaybook, error) {
	m, err := compileMatchSpec(&pb.Match)
	if err != nil {
		return nil, fmt.Errorf("compile playbook %s: %w", pb.ID, err)
	}
	return &CompiledPlaybook{
		Source:   pb,
		Matcher:  m,
		Priority: pb.Priority,
	}, nil
}

// ---------------------------------------------------------------------------
// internal matcher types
// ---------------------------------------------------------------------------

// matchSpecMatcher is the top-level matcher for a MatchSpec node.
// All non-empty fields within a single MatchSpec are ANDed together.
type matchSpecMatcher struct {
	patterns []patternMatcher
	metadata []metaMatcher
	allOf    []Matcher
	anyOf    []Matcher
	noneOf   []Matcher
	empty    bool // true when the spec has no conditions (always matches)
}

func (m *matchSpecMatcher) Match(ctx *intercept.Context) (bool, []decision.Evidence) {
	if m.empty {
		return true, nil
	}

	var evidence []decision.Evidence

	// Patterns: all must match (implicit AND).
	for i := range m.patterns {
		ok, ev := m.patterns[i].match(ctx)
		if !ok {
			return false, nil
		}
		evidence = append(evidence, ev...)
	}

	// Metadata: all must match (implicit AND).
	for i := range m.metadata {
		ok, ev := m.metadata[i].match(ctx)
		if !ok {
			return false, nil
		}
		if ev != nil {
			evidence = append(evidence, *ev)
		}
	}

	// AllOf: every sub-spec must match.
	for _, sub := range m.allOf {
		ok, ev := sub.Match(ctx)
		if !ok {
			return false, nil
		}
		evidence = append(evidence, ev...)
	}

	// AnyOf: at least one sub-spec must match.
	if len(m.anyOf) > 0 {
		anyMatched := false
		for _, sub := range m.anyOf {
			ok, ev := sub.Match(ctx)
			if ok {
				anyMatched = true
				evidence = append(evidence, ev...)
				break
			}
		}
		if !anyMatched {
			return false, nil
		}
	}

	// NoneOf: no sub-spec may match.
	for _, sub := range m.noneOf {
		ok, _ := sub.Match(ctx)
		if ok {
			return false, nil
		}
	}

	return true, evidence
}

// compileMatchSpec recursively compiles a MatchSpec into a Matcher.
func compileMatchSpec(spec *playbook.MatchSpec) (*matchSpecMatcher, error) {
	m := &matchSpecMatcher{}

	if spec.IsEmpty() {
		m.empty = true
		return m, nil
	}

	// Compile patterns.
	for _, pr := range spec.Patterns {
		pm, err := compilePattern(pr)
		if err != nil {
			return nil, err
		}
		m.patterns = append(m.patterns, pm)
	}

	// Compile metadata conditions.
	for _, mc := range spec.Metadata {
		mm, err := compileMeta(mc)
		if err != nil {
			return nil, err
		}
		m.metadata = append(m.metadata, mm)
	}

	// Compile combinators.
	for _, sub := range spec.AllOf {
		s := sub // capture loop var
		compiled, err := compileMatchSpec(&s)
		if err != nil {
			return nil, err
		}
		m.allOf = append(m.allOf, compiled)
	}
	for _, sub := range spec.AnyOf {
		s := sub
		compiled, err := compileMatchSpec(&s)
		if err != nil {
			return nil, err
		}
		m.anyOf = append(m.anyOf, compiled)
	}
	for _, sub := range spec.NoneOf {
		s := sub
		compiled, err := compileMatchSpec(&s)
		if err != nil {
			return nil, err
		}
		m.noneOf = append(m.noneOf, compiled)
	}

	return m, nil
}

// ---------------------------------------------------------------------------
// patternMatcher
// ---------------------------------------------------------------------------

type patternMatcher struct {
	matchType       string
	value           string
	caseInsensitive bool
	re              *regexp.Regexp // only for regex type
}

func compilePattern(pr playbook.PatternRule) (patternMatcher, error) {
	pm := patternMatcher{
		matchType:       pr.Type,
		value:           pr.Value,
		caseInsensitive: pr.CaseInsensitive,
	}

	switch pr.Type {
	case "regex":
		pattern := pr.Value
		if pr.CaseInsensitive {
			pattern = "(?i)" + pattern
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return pm, fmt.Errorf("invalid regex pattern %q: %w", pr.Value, err)
		}
		pm.re = re

	case "contains", "prefix", "suffix":
		// Pre-lower the value for case-insensitive matching.
		if pr.CaseInsensitive {
			pm.value = strings.ToLower(pr.Value)
		}

	default:
		return pm, fmt.Errorf("unsupported pattern type %q", pr.Type)
	}

	return pm, nil
}

func (pm *patternMatcher) match(ctx *intercept.Context) (bool, []decision.Evidence) {
	text := ctx.Content.Text

	switch pm.matchType {
	case "regex":
		loc := pm.re.FindStringIndex(text)
		if loc == nil {
			return false, nil
		}
		snippet := text[loc[0]:loc[1]]
		if len(snippet) > 100 {
			snippet = snippet[:100] + "..."
		}
		return true, []decision.Evidence{{
			MatchType: "regex",
			Snippet:   snippet,
			Location:  fmt.Sprintf("offset %d-%d", loc[0], loc[1]),
		}}

	case "contains":
		haystack := text
		needle := pm.value
		if pm.caseInsensitive {
			haystack = strings.ToLower(haystack)
		}
		idx := strings.Index(haystack, needle)
		if idx < 0 {
			return false, nil
		}
		end := idx + len(needle)
		snippet := text[idx:end]
		if len(snippet) > 100 {
			snippet = snippet[:100] + "..."
		}
		return true, []decision.Evidence{{
			MatchType: "contains",
			Snippet:   snippet,
			Location:  fmt.Sprintf("offset %d-%d", idx, end),
		}}

	case "prefix":
		haystack := text
		needle := pm.value
		if pm.caseInsensitive {
			haystack = strings.ToLower(haystack)
		}
		if !strings.HasPrefix(haystack, needle) {
			return false, nil
		}
		snippet := text[:len(needle)]
		return true, []decision.Evidence{{
			MatchType: "prefix",
			Snippet:   snippet,
			Location:  "offset 0",
		}}

	case "suffix":
		haystack := text
		needle := pm.value
		if pm.caseInsensitive {
			haystack = strings.ToLower(haystack)
		}
		if !strings.HasSuffix(haystack, needle) {
			return false, nil
		}
		start := len(text) - len(needle)
		snippet := text[start:]
		return true, []decision.Evidence{{
			MatchType: "suffix",
			Snippet:   snippet,
			Location:  fmt.Sprintf("offset %d", start),
		}}
	}

	return false, nil
}

// ---------------------------------------------------------------------------
// metaMatcher
// ---------------------------------------------------------------------------

type metaMatcher struct {
	field    string
	operator string
	value    interface{}
	re       *regexp.Regexp // only for regex operator
}

func compileMeta(mc playbook.MetaCondition) (metaMatcher, error) {
	mm := metaMatcher{
		field:    mc.Field,
		operator: mc.Operator,
		value:    mc.Value,
	}

	if mc.Operator == "regex" {
		s, ok := mc.Value.(string)
		if !ok {
			return mm, fmt.Errorf("metadata regex operator requires string value, got %T", mc.Value)
		}
		re, err := regexp.Compile(s)
		if err != nil {
			return mm, fmt.Errorf("invalid metadata regex %q: %w", s, err)
		}
		mm.re = re
	}

	return mm, nil
}

func (mm *metaMatcher) match(ctx *intercept.Context) (bool, *decision.Evidence) {
	raw := ctx.GetMeta(mm.field)

	switch mm.operator {
	case "exists":
		if raw != nil {
			return true, &decision.Evidence{
				MatchType: "metadata",
				Snippet:   fmt.Sprintf("%s exists", mm.field),
				Location:  mm.field,
			}
		}
		return false, nil

	case "eq":
		if fmt.Sprintf("%v", raw) == fmt.Sprintf("%v", mm.value) {
			return true, &decision.Evidence{
				MatchType: "metadata",
				Snippet:   fmt.Sprintf("%s == %v", mm.field, mm.value),
				Location:  mm.field,
			}
		}
		return false, nil

	case "neq":
		if fmt.Sprintf("%v", raw) != fmt.Sprintf("%v", mm.value) {
			return true, &decision.Evidence{
				MatchType: "metadata",
				Snippet:   fmt.Sprintf("%s != %v", mm.field, mm.value),
				Location:  mm.field,
			}
		}
		return false, nil

	case "contains":
		s := fmt.Sprintf("%v", raw)
		v := fmt.Sprintf("%v", mm.value)
		if strings.Contains(s, v) {
			return true, &decision.Evidence{
				MatchType: "metadata",
				Snippet:   fmt.Sprintf("%s contains %v", mm.field, mm.value),
				Location:  mm.field,
			}
		}
		return false, nil

	case "regex":
		s := fmt.Sprintf("%v", raw)
		if mm.re.MatchString(s) {
			return true, &decision.Evidence{
				MatchType: "metadata",
				Snippet:   fmt.Sprintf("%s matches %v", mm.field, mm.value),
				Location:  mm.field,
			}
		}
		return false, nil

	case "in":
		// Value should be a slice/list.
		rawStr := fmt.Sprintf("%v", raw)
		switch list := mm.value.(type) {
		case []interface{}:
			for _, item := range list {
				if fmt.Sprintf("%v", item) == rawStr {
					return true, &decision.Evidence{
						MatchType: "metadata",
						Snippet:   fmt.Sprintf("%s in %v", mm.field, mm.value),
						Location:  mm.field,
					}
				}
			}
		case []string:
			for _, item := range list {
				if item == rawStr {
					return true, &decision.Evidence{
						MatchType: "metadata",
						Snippet:   fmt.Sprintf("%s in %v", mm.field, mm.value),
						Location:  mm.field,
					}
				}
			}
		}
		return false, nil
	}

	return false, nil
}
