package policy

import (
	"errors"
	"testing"
)

func TestCreatePolicySet(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	ps, err := svc.CreatePolicySet(CreatePolicySetRequest{
		TenantID:    "tenant-1",
		Name:        "Security Policies",
		Description: "Core security rules",
	})
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if ps.ID == "" {
		t.Fatal("expected non-empty ID")
	}
	if ps.TenantID != "tenant-1" {
		t.Fatalf("expected tenant-1, got %s", ps.TenantID)
	}
	if ps.Name != "Security Policies" {
		t.Fatalf("expected Security Policies, got %s", ps.Name)
	}
	if ps.Description != "Core security rules" {
		t.Fatalf("expected Core security rules, got %s", ps.Description)
	}
	if ps.Version != 1 {
		t.Fatalf("expected version 1, got %d", ps.Version)
	}
	if ps.Status != Draft {
		t.Fatalf("expected DRAFT status, got %s", ps.Status)
	}
	if ps.CreatedAt.IsZero() {
		t.Fatal("expected non-zero CreatedAt")
	}
}

func TestCreatePolicySetValidation(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	// Empty tenant ID.
	_, err := svc.CreatePolicySet(CreatePolicySetRequest{Name: "Test"})
	if !errors.Is(err, ErrInvalidTenantID) {
		t.Fatalf("expected ErrInvalidTenantID, got %v", err)
	}

	// Empty name.
	_, err = svc.CreatePolicySet(CreatePolicySetRequest{TenantID: "t1"})
	if !errors.Is(err, ErrInvalidName) {
		t.Fatalf("expected ErrInvalidName, got %v", err)
	}
}

func TestGetPolicySet(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	created, err := svc.CreatePolicySet(CreatePolicySetRequest{
		TenantID: "tenant-1",
		Name:     "Test",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	fetched, err := svc.GetPolicySet(created.ID)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fetched.Name != "Test" {
		t.Fatalf("expected name Test, got %s", fetched.Name)
	}

	// Not found.
	_, err = svc.GetPolicySet("nonexistent")
	if err == nil {
		t.Fatal("expected error for nonexistent policy set")
	}
}

func TestUpdatePolicySet(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	created, err := svc.CreatePolicySet(CreatePolicySetRequest{
		TenantID:    "tenant-1",
		Name:        "Original",
		Description: "Original description",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	newName := "Updated"
	newDesc := "Updated description"
	updated, err := svc.UpdatePolicySet(created.ID, UpdatePolicySetRequest{
		Name:        &newName,
		Description: &newDesc,
		Groups: []PolicyGroup{
			{
				ID:       "g1",
				SetID:    created.ID,
				Name:     "Input Validation",
				Priority: 1,
				Enabled:  true,
				Rules: []PolicyRule{
					{
						ID:       "r1",
						GroupID:  "g1",
						Pattern:  ".*SQL.*",
						Action:   "block",
						Severity: "critical",
						Enabled:  true,
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if updated.Name != "Updated" {
		t.Fatalf("expected Updated, got %s", updated.Name)
	}
	if updated.Description != "Updated description" {
		t.Fatalf("expected Updated description, got %s", updated.Description)
	}
	if updated.Version != 2 {
		t.Fatalf("expected version 2, got %d", updated.Version)
	}
	if len(updated.Groups) != 1 {
		t.Fatalf("expected 1 group, got %d", len(updated.Groups))
	}
	if len(updated.Groups[0].Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(updated.Groups[0].Rules))
	}
}

func TestUpdatePolicySetVersionIncrement(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	created, err := svc.CreatePolicySet(CreatePolicySetRequest{
		TenantID: "tenant-1",
		Name:     "Versioned",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if created.Version != 1 {
		t.Fatalf("expected version 1, got %d", created.Version)
	}

	name2 := "Versioned v2"
	v2, err := svc.UpdatePolicySet(created.ID, UpdatePolicySetRequest{Name: &name2})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if v2.Version != 2 {
		t.Fatalf("expected version 2, got %d", v2.Version)
	}

	name3 := "Versioned v3"
	v3, err := svc.UpdatePolicySet(created.ID, UpdatePolicySetRequest{Name: &name3})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if v3.Version != 3 {
		t.Fatalf("expected version 3, got %d", v3.Version)
	}
}

func TestUpdatePolicySetOnlyDraft(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	created, err := svc.CreatePolicySet(CreatePolicySetRequest{
		TenantID: "tenant-1",
		Name:     "Test",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Advance to PendingReview.
	_, err = svc.PublishPolicySet(created.ID, PendingReview)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Attempt to update a non-draft policy set.
	name := "Should Fail"
	_, err = svc.UpdatePolicySet(created.ID, UpdatePolicySetRequest{Name: &name})
	if !errors.Is(err, ErrNotDraft) {
		t.Fatalf("expected ErrNotDraft, got %v", err)
	}
}

func TestPublishPolicySetStatusTransitions(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	created, err := svc.CreatePolicySet(CreatePolicySetRequest{
		TenantID: "tenant-1",
		Name:     "Lifecycle Test",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Draft -> PendingReview
	ps, err := svc.PublishPolicySet(created.ID, PendingReview)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ps.Status != PendingReview {
		t.Fatalf("expected PENDING_REVIEW, got %s", ps.Status)
	}

	// PendingReview -> Approved
	ps, err = svc.PublishPolicySet(created.ID, Approved)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ps.Status != Approved {
		t.Fatalf("expected APPROVED, got %s", ps.Status)
	}

	// Approved -> Published
	ps, err = svc.PublishPolicySet(created.ID, Published)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ps.Status != Published {
		t.Fatalf("expected PUBLISHED, got %s", ps.Status)
	}
}

func TestPublishPolicySetInvalidTransition(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	created, err := svc.CreatePolicySet(CreatePolicySetRequest{
		TenantID: "tenant-1",
		Name:     "Invalid Transition",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Draft -> Approved (skipping PendingReview) should fail.
	_, err = svc.PublishPolicySet(created.ID, Approved)
	if !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition, got %v", err)
	}

	// Draft -> Published (skipping two steps) should fail.
	_, err = svc.PublishPolicySet(created.ID, Published)
	if !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition, got %v", err)
	}
}

func TestListByTenant(t *testing.T) {
	svc := NewService(NewInMemoryRepository())

	// Create policies for two tenants.
	_, err := svc.CreatePolicySet(CreatePolicySetRequest{TenantID: "t1", Name: "P1"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_, err = svc.CreatePolicySet(CreatePolicySetRequest{TenantID: "t1", Name: "P2"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_, err = svc.CreatePolicySet(CreatePolicySetRequest{TenantID: "t2", Name: "P3"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// List for tenant t1.
	sets, err := svc.ListByTenant("t1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sets) != 2 {
		t.Fatalf("expected 2 policy sets for t1, got %d", len(sets))
	}

	// List for tenant t2.
	sets, err = svc.ListByTenant("t2")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sets) != 1 {
		t.Fatalf("expected 1 policy set for t2, got %d", len(sets))
	}

	// List for nonexistent tenant.
	sets, err = svc.ListByTenant("t-none")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sets) != 0 {
		t.Fatalf("expected 0 policy sets, got %d", len(sets))
	}
}
