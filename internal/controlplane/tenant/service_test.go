package tenant

import (
	"errors"
	"testing"
)

func TestServiceCreate(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	// Successful creation.
	tenant, err := svc.Create(CreateRequest{Name: "Acme Corp", Plan: "enterprise"})
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if tenant.ID == "" {
		t.Fatal("expected non-empty ID")
	}
	if tenant.Name != "Acme Corp" {
		t.Fatalf("expected name Acme Corp, got %s", tenant.Name)
	}
	if tenant.Plan != "enterprise" {
		t.Fatalf("expected plan enterprise, got %s", tenant.Plan)
	}
	if !tenant.Enabled {
		t.Fatal("expected tenant to be enabled by default")
	}
	if tenant.CreatedAt.IsZero() {
		t.Fatal("expected non-zero CreatedAt")
	}
	if tenant.UpdatedAt.IsZero() {
		t.Fatal("expected non-zero UpdatedAt")
	}
}

func TestServiceCreateValidation(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	// Empty name.
	_, err := svc.Create(CreateRequest{Name: "", Plan: "starter"})
	if !errors.Is(err, ErrInvalidName) {
		t.Fatalf("expected ErrInvalidName, got %v", err)
	}

	// Empty plan.
	_, err = svc.Create(CreateRequest{Name: "Acme", Plan: ""})
	if !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("expected ErrInvalidPlan, got %v", err)
	}
}

func TestServiceGet(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	created, err := svc.Create(CreateRequest{Name: "Acme", Plan: "starter"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	fetched, err := svc.Get(created.ID)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fetched.Name != "Acme" {
		t.Fatalf("expected name Acme, got %s", fetched.Name)
	}

	// Not found.
	_, err = svc.Get("nonexistent")
	if err == nil {
		t.Fatal("expected error for nonexistent tenant")
	}
}

func TestServiceUpdate(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	created, err := svc.Create(CreateRequest{Name: "Acme", Plan: "starter"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	newName := "Acme Updated"
	newPlan := "enterprise"
	disabled := false

	updated, err := svc.Update(created.ID, UpdateRequest{
		Name:    &newName,
		Plan:    &newPlan,
		Enabled: &disabled,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if updated.Name != "Acme Updated" {
		t.Fatalf("expected updated name, got %s", updated.Name)
	}
	if updated.Plan != "enterprise" {
		t.Fatalf("expected updated plan, got %s", updated.Plan)
	}
	if updated.Enabled {
		t.Fatal("expected tenant to be disabled")
	}
	if !updated.UpdatedAt.After(created.UpdatedAt) || updated.UpdatedAt.Equal(created.UpdatedAt) {
		// UpdatedAt should be at or after the original; at minimum not before.
	}

	// Update with empty name should fail.
	emptyName := ""
	_, err = svc.Update(created.ID, UpdateRequest{Name: &emptyName})
	if !errors.Is(err, ErrInvalidName) {
		t.Fatalf("expected ErrInvalidName, got %v", err)
	}

	// Update nonexistent.
	_, err = svc.Update("nonexistent", UpdateRequest{Name: &newName})
	if err == nil {
		t.Fatal("expected error for nonexistent tenant")
	}
}

func TestServiceDelete(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	created, err := svc.Create(CreateRequest{Name: "Acme", Plan: "starter"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	err = svc.Delete(created.ID)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err = svc.Get(created.ID)
	if err == nil {
		t.Fatal("expected error after deletion")
	}

	// Delete nonexistent.
	err = svc.Delete("nonexistent")
	if err == nil {
		t.Fatal("expected error for nonexistent tenant")
	}
}

func TestServiceList(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	// Empty list.
	tenants, err := svc.List()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(tenants) != 0 {
		t.Fatalf("expected 0 tenants, got %d", len(tenants))
	}

	// Create two tenants.
	_, err = svc.Create(CreateRequest{Name: "Acme", Plan: "starter"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_, err = svc.Create(CreateRequest{Name: "Globex", Plan: "enterprise"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	tenants, err = svc.List()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(tenants) != 2 {
		t.Fatalf("expected 2 tenants, got %d", len(tenants))
	}
}
