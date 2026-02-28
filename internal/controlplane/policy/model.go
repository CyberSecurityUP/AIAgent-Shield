package policy

import "time"

// Status represents the lifecycle state of a PolicySet.
type Status string

const (
	// Draft indicates the policy set is being authored.
	Draft Status = "DRAFT"
	// PendingReview indicates the policy set is awaiting review.
	PendingReview Status = "PENDING_REVIEW"
	// Approved indicates the policy set has been approved.
	Approved Status = "APPROVED"
	// Published indicates the policy set is live and active.
	Published Status = "PUBLISHED"
)

// PolicySet is a versioned collection of policy groups belonging to a tenant.
type PolicySet struct {
	ID          string        `json:"id"`
	TenantID    string        `json:"tenant_id"`
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Version     int           `json:"version"`
	Status      Status        `json:"status"`
	Groups      []PolicyGroup `json:"groups,omitempty"`
	CreatedAt   time.Time     `json:"created_at"`
	UpdatedAt   time.Time     `json:"updated_at"`
}

// PolicyGroup is an ordered collection of rules within a PolicySet.
type PolicyGroup struct {
	ID       string       `json:"id"`
	SetID    string       `json:"set_id"`
	Name     string       `json:"name"`
	Priority int          `json:"priority"`
	Enabled  bool         `json:"enabled"`
	Rules    []PolicyRule `json:"rules,omitempty"`
}

// PolicyRule is an individual rule within a PolicyGroup.
type PolicyRule struct {
	ID       string `json:"id"`
	GroupID  string `json:"group_id"`
	Pattern  string `json:"pattern"`
	Action   string `json:"action"`
	Severity string `json:"severity"`
	Enabled  bool   `json:"enabled"`
}

// CreatePolicySetRequest holds the fields required to create a new PolicySet.
type CreatePolicySetRequest struct {
	TenantID    string `json:"tenant_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// UpdatePolicySetRequest holds the fields that can be updated on a PolicySet.
type UpdatePolicySetRequest struct {
	Name        *string       `json:"name,omitempty"`
	Description *string       `json:"description,omitempty"`
	Groups      []PolicyGroup `json:"groups,omitempty"`
}
