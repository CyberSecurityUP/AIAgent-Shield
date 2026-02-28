package policy

import (
	"crypto/rand"
	"errors"
	"fmt"
	"time"
)

var (
	// ErrInvalidName is returned when the policy set name is empty.
	ErrInvalidName = errors.New("policy set name must not be empty")
	// ErrInvalidTenantID is returned when the tenant ID is empty.
	ErrInvalidTenantID = errors.New("tenant id must not be empty")
	// ErrInvalidTransition is returned when a status transition is not allowed.
	ErrInvalidTransition = errors.New("invalid status transition")
	// ErrNotDraft is returned when attempting to update a policy set that is not in draft status.
	ErrNotDraft = errors.New("only draft policy sets can be updated")
)

// Service provides business logic for policy set management.
type Service struct {
	repo Repository
}

// NewService creates a new Service with the given repository.
func NewService(repo Repository) *Service {
	return &Service{repo: repo}
}

// CreatePolicySet validates the request, generates an ID and timestamps, then persists
// a new PolicySet in Draft status at version 1.
func (s *Service) CreatePolicySet(req CreatePolicySetRequest) (*PolicySet, error) {
	if req.TenantID == "" {
		return nil, ErrInvalidTenantID
	}
	if req.Name == "" {
		return nil, ErrInvalidName
	}

	id, err := generateUUID()
	if err != nil {
		return nil, fmt.Errorf("generating id: %w", err)
	}

	now := time.Now().UTC()
	ps := &PolicySet{
		ID:          id,
		TenantID:    req.TenantID,
		Name:        req.Name,
		Description: req.Description,
		Version:     1,
		Status:      Draft,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if err := s.repo.Create(ps); err != nil {
		return nil, fmt.Errorf("creating policy set: %w", err)
	}

	return ps, nil
}

// UpdatePolicySet applies changes using copy-on-write semantics. Only draft policy sets
// can be updated. Each update increments the version number.
func (s *Service) UpdatePolicySet(id string, req UpdatePolicySetRequest) (*PolicySet, error) {
	existing, err := s.repo.Get(id)
	if err != nil {
		return nil, fmt.Errorf("getting policy set for update: %w", err)
	}

	if existing.Status != Draft {
		return nil, ErrNotDraft
	}

	// Copy-on-write: create a new version based on the existing one.
	updated := *existing
	updated.Version = existing.Version + 1
	updated.UpdatedAt = time.Now().UTC()

	if req.Name != nil {
		if *req.Name == "" {
			return nil, ErrInvalidName
		}
		updated.Name = *req.Name
	}
	if req.Description != nil {
		updated.Description = *req.Description
	}
	if req.Groups != nil {
		updated.Groups = make([]PolicyGroup, len(req.Groups))
		for i, g := range req.Groups {
			updated.Groups[i] = g
			if len(g.Rules) > 0 {
				updated.Groups[i].Rules = make([]PolicyRule, len(g.Rules))
				copy(updated.Groups[i].Rules, g.Rules)
			}
		}
	}

	if err := s.repo.Update(&updated); err != nil {
		return nil, fmt.Errorf("updating policy set: %w", err)
	}

	return &updated, nil
}

// PublishPolicySet advances the policy set through its status lifecycle.
// Valid transitions: Draft -> PendingReview -> Approved -> Published.
func (s *Service) PublishPolicySet(id string, targetStatus Status) (*PolicySet, error) {
	ps, err := s.repo.Get(id)
	if err != nil {
		return nil, fmt.Errorf("getting policy set for publish: %w", err)
	}

	if !isValidTransition(ps.Status, targetStatus) {
		return nil, fmt.Errorf("%w: cannot transition from %s to %s",
			ErrInvalidTransition, ps.Status, targetStatus)
	}

	ps.Status = targetStatus
	ps.UpdatedAt = time.Now().UTC()

	if err := s.repo.Update(ps); err != nil {
		return nil, fmt.Errorf("publishing policy set: %w", err)
	}

	return ps, nil
}

// GetPolicySet retrieves a policy set by ID.
func (s *Service) GetPolicySet(id string) (*PolicySet, error) {
	ps, err := s.repo.Get(id)
	if err != nil {
		return nil, fmt.Errorf("getting policy set: %w", err)
	}
	return ps, nil
}

// ListByTenant returns all policy sets for the given tenant.
func (s *Service) ListByTenant(tenantID string) ([]*PolicySet, error) {
	sets, err := s.repo.ListByTenant(tenantID)
	if err != nil {
		return nil, fmt.Errorf("listing policy sets: %w", err)
	}
	return sets, nil
}

// isValidTransition checks whether moving from one status to another is allowed.
func isValidTransition(from, to Status) bool {
	switch from {
	case Draft:
		return to == PendingReview
	case PendingReview:
		return to == Approved
	case Approved:
		return to == Published
	default:
		return false
	}
}

// generateUUID produces a v4-style UUID string using crypto/rand.
func generateUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	// Set version 4 bits.
	b[6] = (b[6] & 0x0f) | 0x40
	// Set variant bits.
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
