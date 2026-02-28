// Package index provides an efficient lookup structure for compiled playbooks,
// offering O(1) access by InterceptType with pre-sorted priority ordering.
// A PlaybookIndex is immutable after creation and safe for concurrent reads.
package index

import (
	"sort"

	"github.com/agentshield/agentshield/pkg/engine/compiler"
	"github.com/agentshield/agentshield/pkg/intercept"
)

// PlaybookIndex provides fast lookup of compiled playbooks by InterceptType.
// It is immutable after creation and safe for concurrent reads without locking.
type PlaybookIndex struct {
	// byType maps InterceptType to a sorted slice of compiled playbooks.
	byType map[intercept.InterceptType][]*compiler.CompiledPlaybook

	// all holds every compiled playbook, sorted by priority.
	all []*compiler.CompiledPlaybook
}

// NewIndex creates an immutable PlaybookIndex from a slice of compiled playbooks.
// Playbooks are pre-sorted by priority (ascending: lower number = higher priority)
// within each type bucket and in the global list.
func NewIndex(playbooks []*compiler.CompiledPlaybook) *PlaybookIndex {
	idx := &PlaybookIndex{
		byType: make(map[intercept.InterceptType][]*compiler.CompiledPlaybook),
	}

	// Copy the slice so the caller cannot mutate the index.
	all := make([]*compiler.CompiledPlaybook, len(playbooks))
	copy(all, playbooks)

	// Sort globally by priority (ascending).
	sort.Slice(all, func(i, j int) bool {
		return all[i].Priority < all[j].Priority
	})
	idx.all = all

	// Build per-type buckets.
	for _, cpb := range all {
		if len(cpb.Source.AppliesTo) == 0 {
			// Applies to all types: add to every known type bucket.
			// We use a sentinel approach: store in a special "all types" list
			// and merge at lookup time. But for simplicity and O(1) lookup,
			// we eagerly add to all currently-known type constants.
			for _, t := range allInterceptTypes() {
				idx.byType[t] = append(idx.byType[t], cpb)
			}
		} else {
			for _, t := range cpb.Source.AppliesTo {
				idx.byType[t] = append(idx.byType[t], cpb)
			}
		}
	}

	// Each bucket is already sorted because we iterate over a sorted `all`.
	return idx
}

// Lookup returns the compiled playbooks applicable to the given InterceptType,
// sorted by priority (ascending). The returned slice must not be modified.
func (idx *PlaybookIndex) Lookup(itype intercept.InterceptType) []*compiler.CompiledPlaybook {
	return idx.byType[itype]
}

// All returns every compiled playbook in the index, sorted by priority.
// The returned slice must not be modified.
func (idx *PlaybookIndex) All() []*compiler.CompiledPlaybook {
	return idx.all
}

// Count returns the total number of compiled playbooks in the index.
func (idx *PlaybookIndex) Count() int {
	return len(idx.all)
}

// allInterceptTypes returns all defined InterceptType values.
func allInterceptTypes() []intercept.InterceptType {
	return []intercept.InterceptType{
		intercept.UserInput,
		intercept.LLMRequest,
		intercept.LLMResponse,
		intercept.ToolCallHTTP,
		intercept.ToolCallShell,
		intercept.ToolCallFile,
		intercept.ToolCallDB,
		intercept.RAGQuery,
		intercept.RAGResult,
	}
}
