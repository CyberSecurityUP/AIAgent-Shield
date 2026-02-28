package policy

import (
	"errors"
	"sync"
)

var (
	// ErrNotFound is returned when a policy set cannot be found.
	ErrNotFound = errors.New("policy set not found")
	// ErrAlreadyExists is returned when a policy set with the same ID already exists.
	ErrAlreadyExists = errors.New("policy set already exists")
)

// Repository defines the interface for policy set persistence.
type Repository interface {
	Create(ps *PolicySet) error
	Get(id string) (*PolicySet, error)
	Update(ps *PolicySet) error
	Delete(id string) error
	ListByTenant(tenantID string) ([]*PolicySet, error)
}

// InMemoryRepository is an in-memory implementation of Repository for testing and development.
type InMemoryRepository struct {
	mu       sync.RWMutex
	policies map[string]*PolicySet
}

// NewInMemoryRepository creates a new InMemoryRepository.
func NewInMemoryRepository() *InMemoryRepository {
	return &InMemoryRepository{
		policies: make(map[string]*PolicySet),
	}
}

// Create stores a new policy set. Returns ErrAlreadyExists if the ID is taken.
func (r *InMemoryRepository) Create(ps *PolicySet) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.policies[ps.ID]; exists {
		return ErrAlreadyExists
	}

	r.policies[ps.ID] = copyPolicySet(ps)
	return nil
}

// Get retrieves a policy set by ID. Returns ErrNotFound if it does not exist.
func (r *InMemoryRepository) Get(id string) (*PolicySet, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	ps, exists := r.policies[id]
	if !exists {
		return nil, ErrNotFound
	}

	return copyPolicySet(ps), nil
}

// Update replaces an existing policy set. Returns ErrNotFound if it does not exist.
func (r *InMemoryRepository) Update(ps *PolicySet) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.policies[ps.ID]; !exists {
		return ErrNotFound
	}

	r.policies[ps.ID] = copyPolicySet(ps)
	return nil
}

// Delete removes a policy set by ID. Returns ErrNotFound if it does not exist.
func (r *InMemoryRepository) Delete(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.policies[id]; !exists {
		return ErrNotFound
	}

	delete(r.policies, id)
	return nil
}

// ListByTenant returns all policy sets for a specific tenant.
func (r *InMemoryRepository) ListByTenant(tenantID string) ([]*PolicySet, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var result []*PolicySet
	for _, ps := range r.policies {
		if ps.TenantID == tenantID {
			result = append(result, copyPolicySet(ps))
		}
	}
	return result, nil
}

// copyPolicySet performs a deep copy of a PolicySet to prevent shared-state mutation.
func copyPolicySet(ps *PolicySet) *PolicySet {
	copied := *ps
	if len(ps.Groups) > 0 {
		copied.Groups = make([]PolicyGroup, len(ps.Groups))
		for i, g := range ps.Groups {
			copied.Groups[i] = g
			if len(g.Rules) > 0 {
				copied.Groups[i].Rules = make([]PolicyRule, len(g.Rules))
				copy(copied.Groups[i].Rules, g.Rules)
			}
		}
	}
	return &copied
}
