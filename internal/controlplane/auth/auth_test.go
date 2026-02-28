package auth

import (
	"errors"
	"testing"
	"time"
)

func TestHashAPIKey(t *testing.T) {
	hash1 := HashAPIKey("test-key-123")
	hash2 := HashAPIKey("test-key-123")
	if hash1 != hash2 {
		t.Fatal("expected same hash for same input")
	}

	hash3 := HashAPIKey("different-key")
	if hash1 == hash3 {
		t.Fatal("expected different hash for different input")
	}

	// SHA-256 produces 64 hex characters.
	if len(hash1) != 64 {
		t.Fatalf("expected 64 character hex hash, got %d", len(hash1))
	}
}

func TestValidateAPIKeySuccess(t *testing.T) {
	auth := NewInMemoryAuthenticator()

	rawKey := "sk-test-abc123"
	auth.RegisterKey(rawKey, &APIKey{
		ID:        "key-1",
		TenantID:  "tenant-1",
		Name:      "Test Key",
		Role:      Admin,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		Enabled:   true,
	})

	claims, err := auth.ValidateAPIKey(rawKey)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if claims.TenantID != "tenant-1" {
		t.Fatalf("expected tenant-1, got %s", claims.TenantID)
	}
	if claims.Role != Admin {
		t.Fatalf("expected admin role, got %s", claims.Role)
	}
	if claims.UserID != "key-1" {
		t.Fatalf("expected key-1, got %s", claims.UserID)
	}
}

func TestValidateAPIKeyInvalid(t *testing.T) {
	auth := NewInMemoryAuthenticator()

	_, err := auth.ValidateAPIKey("nonexistent-key")
	if !errors.Is(err, ErrInvalidAPIKey) {
		t.Fatalf("expected ErrInvalidAPIKey, got %v", err)
	}
}

func TestValidateAPIKeyExpired(t *testing.T) {
	auth := NewInMemoryAuthenticator()

	rawKey := "sk-expired-key"
	auth.RegisterKey(rawKey, &APIKey{
		ID:        "key-expired",
		TenantID:  "tenant-1",
		Name:      "Expired Key",
		Role:      Viewer,
		CreatedAt: time.Now().UTC().Add(-48 * time.Hour),
		ExpiresAt: time.Now().UTC().Add(-1 * time.Hour), // Expired 1 hour ago.
		Enabled:   true,
	})

	_, err := auth.ValidateAPIKey(rawKey)
	if !errors.Is(err, ErrExpiredKey) {
		t.Fatalf("expected ErrExpiredKey, got %v", err)
	}
}

func TestValidateAPIKeyDisabled(t *testing.T) {
	auth := NewInMemoryAuthenticator()

	rawKey := "sk-disabled-key"
	auth.RegisterKey(rawKey, &APIKey{
		ID:        "key-disabled",
		TenantID:  "tenant-1",
		Name:      "Disabled Key",
		Role:      Admin,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		Enabled:   false,
	})

	_, err := auth.ValidateAPIKey(rawKey)
	if !errors.Is(err, ErrDisabledKey) {
		t.Fatalf("expected ErrDisabledKey, got %v", err)
	}
}

func TestRoleChecking(t *testing.T) {
	tests := []struct {
		role Role
		perm Permission
		want bool
	}{
		{Owner, ManageTenants, true},
		{Owner, ReadPolicy, true},
		{Owner, ManageKeys, true},
		{Admin, ManageTenants, true},
		{Admin, WritePolicy, true},
		{PolicyAdmin, WritePolicy, true},
		{PolicyAdmin, ManageTenants, false},
		{PolicyAdmin, ManageKeys, false},
		{Reviewer, PublishPolicy, true},
		{Reviewer, WritePolicy, false},
		{Viewer, ReadPolicy, true},
		{Viewer, WritePolicy, false},
		{Viewer, ManageTenants, false},
		{Auditor, ViewAudit, true},
		{Auditor, WritePolicy, false},
		{Role("unknown"), ReadPolicy, false},
	}

	for _, tt := range tests {
		got := HasPermission(tt.role, tt.perm)
		if got != tt.want {
			t.Errorf("HasPermission(%s, %s) = %v, want %v", tt.role, tt.perm, got, tt.want)
		}
	}
}

func TestRequirePermission(t *testing.T) {
	// Nil claims.
	err := RequirePermission(nil, ReadPolicy)
	if !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expected ErrUnauthenticated, got %v", err)
	}

	// Expired claims.
	expired := &Claims{
		TenantID:  "t1",
		UserID:    "u1",
		Role:      Admin,
		ExpiresAt: time.Now().UTC().Add(-1 * time.Hour),
	}
	err = RequirePermission(expired, ReadPolicy)
	if !errors.Is(err, ErrExpiredKey) {
		t.Fatalf("expected ErrExpiredKey, got %v", err)
	}

	// Valid claims with permission.
	valid := &Claims{
		TenantID:  "t1",
		UserID:    "u1",
		Role:      Admin,
		ExpiresAt: time.Now().UTC().Add(1 * time.Hour),
	}
	err = RequirePermission(valid, ReadPolicy)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	// Valid claims without permission.
	viewer := &Claims{
		TenantID:  "t1",
		UserID:    "u1",
		Role:      Viewer,
		ExpiresAt: time.Now().UTC().Add(1 * time.Hour),
	}
	err = RequirePermission(viewer, ManageTenants)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}
}

func TestKeyHashStoredCorrectly(t *testing.T) {
	auth := NewInMemoryAuthenticator()

	rawKey := "sk-hash-test"
	apiKey := &APIKey{
		ID:       "key-hash",
		TenantID: "tenant-1",
		Name:     "Hash Test",
		Role:     Viewer,
		Enabled:  true,
	}

	auth.RegisterKey(rawKey, apiKey)

	// Verify the stored key has the correct hash.
	expectedHash := HashAPIKey(rawKey)
	if apiKey.KeyHash != expectedHash {
		t.Fatalf("expected KeyHash %s, got %s", expectedHash, apiKey.KeyHash)
	}
}
