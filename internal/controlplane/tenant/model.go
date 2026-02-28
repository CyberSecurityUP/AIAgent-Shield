package tenant

import "time"

// Tenant represents a tenant in the multi-tenant control plane.
type Tenant struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Plan      string    `json:"plan"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Enabled   bool      `json:"enabled"`
}

// CreateRequest holds the fields required to create a new tenant.
type CreateRequest struct {
	Name string `json:"name"`
	Plan string `json:"plan"`
}

// UpdateRequest holds the fields that can be updated on an existing tenant.
type UpdateRequest struct {
	Name    *string `json:"name,omitempty"`
	Plan    *string `json:"plan,omitempty"`
	Enabled *bool   `json:"enabled,omitempty"`
}
