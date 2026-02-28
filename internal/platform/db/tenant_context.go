// Package db provides database abstractions with tenant-aware context injection
// for multi-tenant data isolation (designed for future PostgreSQL RLS integration).
package db

import (
	"context"
	"errors"
)

// ErrNoTenantContext is returned when tenant context is required but not present.
var ErrNoTenantContext = errors.New("no tenant context in request")

// tenantContextKey is an unexported type used as a context key to prevent collisions.
type tenantContextKey struct{}

// TenantContext holds tenant-scoped metadata that is injected into database
// operations for row-level security enforcement.
type TenantContext struct {
	// TenantID is the unique identifier of the tenant making the request.
	TenantID string
}

// WithTenantContext returns a copy of the parent context with the given tenant ID
// embedded. This is used to set the PostgreSQL session variable (e.g.,
// SET app.current_tenant = '<id>') before each query so that RLS policies
// can filter rows automatically.
func WithTenantContext(ctx context.Context, tenantID string) context.Context {
	return context.WithValue(ctx, tenantContextKey{}, &TenantContext{
		TenantID: tenantID,
	})
}

// TenantIDFromContext extracts the tenant ID from the context.
// Returns ErrNoTenantContext if the context does not carry tenant information.
func TenantIDFromContext(ctx context.Context) (string, error) {
	tc, ok := ctx.Value(tenantContextKey{}).(*TenantContext)
	if !ok || tc == nil {
		return "", ErrNoTenantContext
	}
	if tc.TenantID == "" {
		return "", ErrNoTenantContext
	}
	return tc.TenantID, nil
}

// TenantDB wraps a database abstraction with automatic tenant context injection.
// When PostgreSQL RLS is enabled, TenantDB ensures that every query is executed
// within the scope of the authenticated tenant by setting the appropriate session
// variable before each operation.
type TenantDB struct {
	// dsn is the database connection string (for future use).
	dsn string
}

// NewTenantDB creates a new TenantDB instance.
func NewTenantDB(dsn string) *TenantDB {
	return &TenantDB{dsn: dsn}
}

// WithContext returns the tenant ID from the context, suitable for passing to
// query-scoped RLS configuration. This is a convenience method that wraps
// TenantIDFromContext for use within repository implementations.
func (db *TenantDB) WithContext(ctx context.Context) (string, error) {
	return TenantIDFromContext(ctx)
}
