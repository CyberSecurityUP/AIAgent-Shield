package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/agentshield/agentshield/internal/controlplane/auth"
	"github.com/agentshield/agentshield/internal/controlplane/distribution"
	"github.com/agentshield/agentshield/internal/controlplane/policy"
	"github.com/agentshield/agentshield/internal/controlplane/tenant"
	"github.com/agentshield/agentshield/internal/crypto"
)

const testAdminKey = "test-admin-key"
const testViewerKey = "test-viewer-key"
const testInvalidKey = "test-invalid-key"

func setupTestServer(t *testing.T) *Server {
	t.Helper()

	// Set up in-memory repositories.
	tenantRepo := tenant.NewInMemoryRepository()
	tenantSvc := tenant.NewService(tenantRepo)

	policyRepo := policy.NewInMemoryRepository()
	policySvc := policy.NewService(policyRepo)

	// Set up authenticator with test keys.
	authenticator := auth.NewInMemoryAuthenticator()
	authenticator.RegisterKey(testAdminKey, &auth.APIKey{
		ID:        "key-admin",
		TenantID:  "test-tenant",
		Name:      "Admin Key",
		Role:      auth.Admin,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		Enabled:   true,
	})
	authenticator.RegisterKey(testViewerKey, &auth.APIKey{
		ID:        "key-viewer",
		TenantID:  "test-tenant",
		Name:      "Viewer Key",
		Role:      auth.Viewer,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		Enabled:   true,
	})

	// Set up distributor.
	pub, priv, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generating key pair: %v", err)
	}
	dist := distribution.New(distribution.Config{
		SigningKey:           priv,
		PublicKeyFingerprint: crypto.EncodePublicKey(pub),
		StorageDir:           t.TempDir(),
	})

	return New(tenantSvc, policySvc, authenticator, dist)
}

func doRequest(t *testing.T, srv *Server, method, path, apiKey string, body interface{}) *httptest.ResponseRecorder {
	t.Helper()

	var reqBody *bytes.Buffer
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshaling request body: %v", err)
		}
		reqBody = bytes.NewBuffer(data)
	} else {
		reqBody = &bytes.Buffer{}
	}

	req := httptest.NewRequest(method, path, reqBody)
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}

	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	return rr
}

// ---------------------------------------------------------------------------
// Authentication middleware tests
// ---------------------------------------------------------------------------

func TestAuthMiddleware_MissingKey(t *testing.T) {
	srv := setupTestServer(t)

	rr := doRequest(t, srv, http.MethodGet, "/api/v1/tenants", "", nil)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected status %d, got %d", http.StatusUnauthorized, rr.Code)
	}

	var resp apiError
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if resp.Error != "missing API key" {
		t.Errorf("expected error %q, got %q", "missing API key", resp.Error)
	}
}

func TestAuthMiddleware_InvalidKey(t *testing.T) {
	srv := setupTestServer(t)

	rr := doRequest(t, srv, http.MethodGet, "/api/v1/tenants", testInvalidKey, nil)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected status %d, got %d", http.StatusUnauthorized, rr.Code)
	}

	var resp apiError
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if resp.Error != "invalid API key" {
		t.Errorf("expected error %q, got %q", "invalid API key", resp.Error)
	}
}

func TestAuthMiddleware_ValidKey(t *testing.T) {
	srv := setupTestServer(t)

	rr := doRequest(t, srv, http.MethodGet, "/api/v1/tenants", testAdminKey, nil)

	// A valid key should not return 401.
	if rr.Code == http.StatusUnauthorized {
		t.Error("expected authenticated request to not return 401")
	}
}

// ---------------------------------------------------------------------------
// Tenant tests
// ---------------------------------------------------------------------------

func TestCreateTenant(t *testing.T) {
	srv := setupTestServer(t)

	body := tenant.CreateRequest{
		Name: "Acme Corp",
		Plan: "enterprise",
	}

	rr := doRequest(t, srv, http.MethodPost, "/api/v1/tenants", testAdminKey, body)

	if rr.Code != http.StatusCreated {
		t.Errorf("expected status %d, got %d; body: %s", http.StatusCreated, rr.Code, rr.Body.String())
	}

	var created tenant.Tenant
	if err := json.NewDecoder(rr.Body).Decode(&created); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if created.ID == "" {
		t.Error("expected non-empty tenant ID")
	}
	if created.Name != "Acme Corp" {
		t.Errorf("expected name %q, got %q", "Acme Corp", created.Name)
	}
	if created.Plan != "enterprise" {
		t.Errorf("expected plan %q, got %q", "enterprise", created.Plan)
	}
	if !created.Enabled {
		t.Error("expected newly created tenant to be enabled")
	}
}

func TestCreateTenant_Forbidden(t *testing.T) {
	srv := setupTestServer(t)

	body := tenant.CreateRequest{
		Name: "Acme Corp",
		Plan: "enterprise",
	}

	// Viewer role does not have ManageTenants permission.
	rr := doRequest(t, srv, http.MethodPost, "/api/v1/tenants", testViewerKey, body)

	if rr.Code != http.StatusForbidden {
		t.Errorf("expected status %d, got %d; body: %s", http.StatusForbidden, rr.Code, rr.Body.String())
	}
}

func TestListTenants(t *testing.T) {
	srv := setupTestServer(t)

	// Create two tenants.
	doRequest(t, srv, http.MethodPost, "/api/v1/tenants", testAdminKey,
		tenant.CreateRequest{Name: "Tenant A", Plan: "free"})
	doRequest(t, srv, http.MethodPost, "/api/v1/tenants", testAdminKey,
		tenant.CreateRequest{Name: "Tenant B", Plan: "pro"})

	// List tenants.
	rr := doRequest(t, srv, http.MethodGet, "/api/v1/tenants", testAdminKey, nil)

	if rr.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var tenants []tenant.Tenant
	if err := json.NewDecoder(rr.Body).Decode(&tenants); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if len(tenants) != 2 {
		t.Errorf("expected 2 tenants, got %d", len(tenants))
	}
}

func TestGetTenant(t *testing.T) {
	srv := setupTestServer(t)

	// Create a tenant.
	createRR := doRequest(t, srv, http.MethodPost, "/api/v1/tenants", testAdminKey,
		tenant.CreateRequest{Name: "Acme", Plan: "enterprise"})

	var created tenant.Tenant
	if err := json.NewDecoder(createRR.Body).Decode(&created); err != nil {
		t.Fatalf("decoding create response: %v", err)
	}

	// Get tenant by ID.
	rr := doRequest(t, srv, http.MethodGet, "/api/v1/tenants/"+created.ID, testAdminKey, nil)

	if rr.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var fetched tenant.Tenant
	if err := json.NewDecoder(rr.Body).Decode(&fetched); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if fetched.ID != created.ID {
		t.Errorf("expected ID %q, got %q", created.ID, fetched.ID)
	}
}

func TestGetTenant_NotFound(t *testing.T) {
	srv := setupTestServer(t)

	rr := doRequest(t, srv, http.MethodGet, "/api/v1/tenants/nonexistent-id", testAdminKey, nil)

	if rr.Code != http.StatusNotFound {
		t.Errorf("expected status %d, got %d", http.StatusNotFound, rr.Code)
	}
}

// ---------------------------------------------------------------------------
// Policy tests
// ---------------------------------------------------------------------------

func TestCreatePolicy(t *testing.T) {
	srv := setupTestServer(t)

	// First create a tenant.
	createTenantRR := doRequest(t, srv, http.MethodPost, "/api/v1/tenants", testAdminKey,
		tenant.CreateRequest{Name: "Acme", Plan: "enterprise"})
	var created tenant.Tenant
	if err := json.NewDecoder(createTenantRR.Body).Decode(&created); err != nil {
		t.Fatalf("decoding tenant response: %v", err)
	}

	body := policy.CreatePolicySetRequest{
		TenantID:    created.ID,
		Name:        "Production Policies",
		Description: "Main policy set",
	}

	rr := doRequest(t, srv, http.MethodPost, "/api/v1/policies", testAdminKey, body)

	if rr.Code != http.StatusCreated {
		t.Errorf("expected status %d, got %d; body: %s", http.StatusCreated, rr.Code, rr.Body.String())
	}

	var ps policy.PolicySet
	if err := json.NewDecoder(rr.Body).Decode(&ps); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if ps.ID == "" {
		t.Error("expected non-empty policy set ID")
	}
	if ps.Name != "Production Policies" {
		t.Errorf("expected name %q, got %q", "Production Policies", ps.Name)
	}
	if ps.Status != policy.Draft {
		t.Errorf("expected status %q, got %q", policy.Draft, ps.Status)
	}
	if ps.Version != 1 {
		t.Errorf("expected version 1, got %d", ps.Version)
	}
}

func TestPublishPolicy(t *testing.T) {
	srv := setupTestServer(t)

	// Create a tenant.
	createTenantRR := doRequest(t, srv, http.MethodPost, "/api/v1/tenants", testAdminKey,
		tenant.CreateRequest{Name: "Acme", Plan: "enterprise"})
	var createdTenant tenant.Tenant
	if err := json.NewDecoder(createTenantRR.Body).Decode(&createdTenant); err != nil {
		t.Fatalf("decoding tenant response: %v", err)
	}

	// Create a policy set.
	createPolicyRR := doRequest(t, srv, http.MethodPost, "/api/v1/policies", testAdminKey,
		policy.CreatePolicySetRequest{
			TenantID:    createdTenant.ID,
			Name:        "Test Policy",
			Description: "A test policy set",
		})
	var createdPolicy policy.PolicySet
	if err := json.NewDecoder(createPolicyRR.Body).Decode(&createdPolicy); err != nil {
		t.Fatalf("decoding policy response: %v", err)
	}

	// Advance through the status lifecycle: Draft -> PendingReview.
	rr := doRequest(t, srv, http.MethodPut, "/api/v1/policies/"+createdPolicy.ID+"/publish", testAdminKey,
		publishPolicyRequest{TargetStatus: string(policy.PendingReview)})

	if rr.Code != http.StatusOK {
		t.Errorf("expected status %d for PendingReview transition, got %d; body: %s",
			http.StatusOK, rr.Code, rr.Body.String())
	}

	var pendingPS policy.PolicySet
	if err := json.NewDecoder(rr.Body).Decode(&pendingPS); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if pendingPS.Status != policy.PendingReview {
		t.Errorf("expected status %q, got %q", policy.PendingReview, pendingPS.Status)
	}

	// PendingReview -> Approved.
	rr = doRequest(t, srv, http.MethodPut, "/api/v1/policies/"+createdPolicy.ID+"/publish", testAdminKey,
		publishPolicyRequest{TargetStatus: string(policy.Approved)})
	if rr.Code != http.StatusOK {
		t.Errorf("expected status %d for Approved transition, got %d; body: %s",
			http.StatusOK, rr.Code, rr.Body.String())
	}

	// Approved -> Published.
	rr = doRequest(t, srv, http.MethodPut, "/api/v1/policies/"+createdPolicy.ID+"/publish", testAdminKey,
		publishPolicyRequest{TargetStatus: string(policy.Published)})
	if rr.Code != http.StatusOK {
		t.Errorf("expected status %d for Published transition, got %d; body: %s",
			http.StatusOK, rr.Code, rr.Body.String())
	}

	var publishedPS policy.PolicySet
	if err := json.NewDecoder(rr.Body).Decode(&publishedPS); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if publishedPS.Status != policy.Published {
		t.Errorf("expected status %q, got %q", policy.Published, publishedPS.Status)
	}
}

func TestPublishPolicy_InvalidTransition(t *testing.T) {
	srv := setupTestServer(t)

	// Create a tenant and policy set.
	createTenantRR := doRequest(t, srv, http.MethodPost, "/api/v1/tenants", testAdminKey,
		tenant.CreateRequest{Name: "Acme", Plan: "enterprise"})
	var createdTenant tenant.Tenant
	json.NewDecoder(createTenantRR.Body).Decode(&createdTenant)

	createPolicyRR := doRequest(t, srv, http.MethodPost, "/api/v1/policies", testAdminKey,
		policy.CreatePolicySetRequest{
			TenantID: createdTenant.ID,
			Name:     "Test Policy",
		})
	var createdPolicy policy.PolicySet
	json.NewDecoder(createPolicyRR.Body).Decode(&createdPolicy)

	// Try to skip directly from Draft to Published (should fail).
	rr := doRequest(t, srv, http.MethodPut, "/api/v1/policies/"+createdPolicy.ID+"/publish", testAdminKey,
		publishPolicyRequest{TargetStatus: string(policy.Published)})

	if rr.Code != http.StatusConflict {
		t.Errorf("expected status %d for invalid transition, got %d; body: %s",
			http.StatusConflict, rr.Code, rr.Body.String())
	}
}

func TestGetPolicy(t *testing.T) {
	srv := setupTestServer(t)

	// Create a tenant and policy.
	createTenantRR := doRequest(t, srv, http.MethodPost, "/api/v1/tenants", testAdminKey,
		tenant.CreateRequest{Name: "Acme", Plan: "enterprise"})
	var createdTenant tenant.Tenant
	json.NewDecoder(createTenantRR.Body).Decode(&createdTenant)

	createPolicyRR := doRequest(t, srv, http.MethodPost, "/api/v1/policies", testAdminKey,
		policy.CreatePolicySetRequest{
			TenantID:    createdTenant.ID,
			Name:        "Fetch Policy",
			Description: "For get test",
		})
	var createdPolicy policy.PolicySet
	json.NewDecoder(createPolicyRR.Body).Decode(&createdPolicy)

	// Get policy by ID.
	rr := doRequest(t, srv, http.MethodGet, "/api/v1/policies/"+createdPolicy.ID, testAdminKey, nil)

	if rr.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, rr.Code)
	}

	var fetched policy.PolicySet
	if err := json.NewDecoder(rr.Body).Decode(&fetched); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if fetched.ID != createdPolicy.ID {
		t.Errorf("expected ID %q, got %q", createdPolicy.ID, fetched.ID)
	}
	if fetched.Name != "Fetch Policy" {
		t.Errorf("expected name %q, got %q", "Fetch Policy", fetched.Name)
	}
}

func TestCreatePolicy_Forbidden(t *testing.T) {
	srv := setupTestServer(t)

	body := policy.CreatePolicySetRequest{
		TenantID: "some-tenant",
		Name:     "Test",
	}

	// Viewer does not have WritePolicy permission.
	rr := doRequest(t, srv, http.MethodPost, "/api/v1/policies", testViewerKey, body)

	if rr.Code != http.StatusForbidden {
		t.Errorf("expected status %d, got %d; body: %s", http.StatusForbidden, rr.Code, rr.Body.String())
	}
}
