// Package auth provides authentication and authorization for the control plane API.
package auth

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Role represents a named role with an associated set of permissions.
type Role string

const (
	// Owner has full control over the tenant and all resources.
	Owner Role = "owner"
	// Admin can manage all resources within a tenant.
	Admin Role = "admin"
	// PolicyAdmin can create, update, and manage policies.
	PolicyAdmin Role = "policy_admin"
	// Reviewer can approve or reject policy changes.
	Reviewer Role = "reviewer"
	// Viewer has read-only access to all resources.
	Viewer Role = "viewer"
	// Auditor has read-only access focused on audit logs and compliance.
	Auditor Role = "auditor"
)

// APIKey represents a stored API key with its associated metadata.
type APIKey struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	KeyHash   string    `json:"key_hash"`
	Name      string    `json:"name"`
	Role      Role      `json:"role"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Enabled   bool      `json:"enabled"`
}

// Claims represents the identity and permissions of an authenticated request.
type Claims struct {
	TenantID  string    `json:"tenant_id"`
	UserID    string    `json:"user_id"`
	Role      Role      `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
}

// IsExpired reports whether the claims have passed their expiration time.
func (c *Claims) IsExpired() bool {
	if c.ExpiresAt.IsZero() {
		return false
	}
	return time.Now().UTC().After(c.ExpiresAt)
}

var (
	// ErrUnauthenticated is returned when no valid credentials are provided.
	ErrUnauthenticated = errors.New("unauthenticated")
	// ErrForbidden is returned when the caller lacks the required permission.
	ErrForbidden = errors.New("forbidden")
	// ErrInvalidAPIKey is returned when an API key is not recognized.
	ErrInvalidAPIKey = errors.New("invalid API key")
	// ErrExpiredKey is returned when an API key has expired.
	ErrExpiredKey = errors.New("API key has expired")
	// ErrDisabledKey is returned when an API key has been disabled.
	ErrDisabledKey = errors.New("API key is disabled")
)

// Authenticator validates credentials and returns the associated claims.
type Authenticator interface {
	// ValidateAPIKey validates a raw API key string and returns the claims.
	ValidateAPIKey(key string) (*Claims, error)
	// ValidateJWT validates a JWT token string and returns the claims.
	ValidateJWT(token string) (*Claims, error)
}

// InMemoryAuthenticator is an in-memory authenticator for development and testing.
// It stores API keys indexed by their SHA-256 hash.
type InMemoryAuthenticator struct {
	mu   sync.RWMutex
	keys map[string]*APIKey // key hash -> APIKey
}

// NewInMemoryAuthenticator creates a new InMemoryAuthenticator.
func NewInMemoryAuthenticator() *InMemoryAuthenticator {
	return &InMemoryAuthenticator{
		keys: make(map[string]*APIKey),
	}
}

// RegisterKey stores an API key. The raw key is hashed before storage.
func (a *InMemoryAuthenticator) RegisterKey(rawKey string, apiKey *APIKey) {
	a.mu.Lock()
	defer a.mu.Unlock()

	hash := HashAPIKey(rawKey)
	apiKey.KeyHash = hash
	stored := *apiKey
	a.keys[hash] = &stored
}

// ValidateAPIKey validates a raw API key and returns the associated claims.
// Returns an error if the key is unknown, expired, or disabled.
func (a *InMemoryAuthenticator) ValidateAPIKey(key string) (*Claims, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	hash := HashAPIKey(key)
	apiKey, ok := a.keys[hash]
	if !ok {
		return nil, ErrInvalidAPIKey
	}

	if !apiKey.Enabled {
		return nil, ErrDisabledKey
	}

	if !apiKey.ExpiresAt.IsZero() && time.Now().UTC().After(apiKey.ExpiresAt) {
		return nil, ErrExpiredKey
	}

	claims := &Claims{
		TenantID:  apiKey.TenantID,
		UserID:    apiKey.ID,
		Role:      apiKey.Role,
		ExpiresAt: apiKey.ExpiresAt,
	}
	return claims, nil
}

// ValidateJWT is a stub implementation for the InMemoryAuthenticator.
// In production, this would verify a JWT signature and extract claims.
func (a *InMemoryAuthenticator) ValidateJWT(token string) (*Claims, error) {
	return nil, errors.New("JWT validation not implemented in InMemoryAuthenticator")
}

// HashAPIKey returns the SHA-256 hex digest of the given raw API key.
func HashAPIKey(key string) string {
	h := sha256.Sum256([]byte(key))
	return fmt.Sprintf("%x", h)
}
