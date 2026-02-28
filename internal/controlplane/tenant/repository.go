package tenant

import (
	"errors"
	"sync"
)

var (
	// ErrNotFound is returned when a tenant cannot be found.
	ErrNotFound = errors.New("tenant not found")
	// ErrAlreadyExists is returned when a tenant with the same ID already exists.
	ErrAlreadyExists = errors.New("tenant already exists")
)

// Repository defines the interface for tenant persistence.
type Repository interface {
	Create(t *Tenant) error
	Get(id string) (*Tenant, error)
	Update(t *Tenant) error
	Delete(id string) error
	List() ([]*Tenant, error)
}

// InMemoryRepository is an in-memory implementation of Repository for testing and development.
type InMemoryRepository struct {
	mu      sync.RWMutex
	tenants map[string]*Tenant
}

// NewInMemoryRepository creates a new InMemoryRepository.
func NewInMemoryRepository() *InMemoryRepository {
	return &InMemoryRepository{
		tenants: make(map[string]*Tenant),
	}
}

// Create stores a new tenant. Returns ErrAlreadyExists if the ID is taken.
func (r *InMemoryRepository) Create(t *Tenant) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.tenants[t.ID]; exists {
		return ErrAlreadyExists
	}

	stored := *t
	r.tenants[t.ID] = &stored
	return nil
}

// Get retrieves a tenant by ID. Returns ErrNotFound if it does not exist.
func (r *InMemoryRepository) Get(id string) (*Tenant, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	t, exists := r.tenants[id]
	if !exists {
		return nil, ErrNotFound
	}

	result := *t
	return &result, nil
}

// Update replaces an existing tenant. Returns ErrNotFound if it does not exist.
func (r *InMemoryRepository) Update(t *Tenant) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.tenants[t.ID]; !exists {
		return ErrNotFound
	}

	stored := *t
	r.tenants[t.ID] = &stored
	return nil
}

// Delete removes a tenant by ID. Returns ErrNotFound if it does not exist.
func (r *InMemoryRepository) Delete(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.tenants[id]; !exists {
		return ErrNotFound
	}

	delete(r.tenants, id)
	return nil
}

// List returns all tenants. The order is not guaranteed.
func (r *InMemoryRepository) List() ([]*Tenant, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make([]*Tenant, 0, len(r.tenants))
	for _, t := range r.tenants {
		copied := *t
		result = append(result, &copied)
	}
	return result, nil
}
