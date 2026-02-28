package tenant

import (
	"crypto/rand"
	"errors"
	"fmt"
	"time"
)

var (
	// ErrInvalidName is returned when the tenant name is empty.
	ErrInvalidName = errors.New("tenant name must not be empty")
	// ErrInvalidPlan is returned when the tenant plan is empty.
	ErrInvalidPlan = errors.New("tenant plan must not be empty")
)

// Service provides business logic for tenant management.
type Service struct {
	repo Repository
}

// NewService creates a new Service with the given repository.
func NewService(repo Repository) *Service {
	return &Service{repo: repo}
}

// Create validates the request, generates an ID and timestamps, then persists the tenant.
func (s *Service) Create(req CreateRequest) (*Tenant, error) {
	if req.Name == "" {
		return nil, ErrInvalidName
	}
	if req.Plan == "" {
		return nil, ErrInvalidPlan
	}

	id, err := generateUUID()
	if err != nil {
		return nil, fmt.Errorf("generating id: %w", err)
	}

	now := time.Now().UTC()
	t := &Tenant{
		ID:        id,
		Name:      req.Name,
		Plan:      req.Plan,
		CreatedAt: now,
		UpdatedAt: now,
		Enabled:   true,
	}

	if err := s.repo.Create(t); err != nil {
		return nil, fmt.Errorf("creating tenant: %w", err)
	}

	return t, nil
}

// Get retrieves a tenant by ID.
func (s *Service) Get(id string) (*Tenant, error) {
	t, err := s.repo.Get(id)
	if err != nil {
		return nil, fmt.Errorf("getting tenant: %w", err)
	}
	return t, nil
}

// Update applies partial updates to an existing tenant.
func (s *Service) Update(id string, req UpdateRequest) (*Tenant, error) {
	t, err := s.repo.Get(id)
	if err != nil {
		return nil, fmt.Errorf("getting tenant for update: %w", err)
	}

	if req.Name != nil {
		if *req.Name == "" {
			return nil, ErrInvalidName
		}
		t.Name = *req.Name
	}
	if req.Plan != nil {
		if *req.Plan == "" {
			return nil, ErrInvalidPlan
		}
		t.Plan = *req.Plan
	}
	if req.Enabled != nil {
		t.Enabled = *req.Enabled
	}

	t.UpdatedAt = time.Now().UTC()

	if err := s.repo.Update(t); err != nil {
		return nil, fmt.Errorf("updating tenant: %w", err)
	}

	return t, nil
}

// Delete removes a tenant by ID.
func (s *Service) Delete(id string) error {
	if err := s.repo.Delete(id); err != nil {
		return fmt.Errorf("deleting tenant: %w", err)
	}
	return nil
}

// List returns all tenants.
func (s *Service) List() ([]*Tenant, error) {
	tenants, err := s.repo.List()
	if err != nil {
		return nil, fmt.Errorf("listing tenants: %w", err)
	}
	return tenants, nil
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
