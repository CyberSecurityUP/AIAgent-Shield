// Package server implements the AgentShield control plane HTTP REST API.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/agentshield/agentshield/internal/controlplane/auth"
	"github.com/agentshield/agentshield/internal/controlplane/distribution"
	"github.com/agentshield/agentshield/internal/controlplane/policy"
	"github.com/agentshield/agentshield/internal/controlplane/tenant"
	"github.com/agentshield/agentshield/pkg/bundle"
)

// claimsContextKey is the context key for storing authenticated claims.
type claimsContextKey struct{}

// Server is the control plane HTTP API server.
type Server struct {
	tenants     *tenant.Service
	policies    *policy.Service
	auth        auth.Authenticator
	distributor *distribution.Distributor
	mux         *http.ServeMux
}

// New creates a new Server with the given dependencies.
func New(
	tenants *tenant.Service,
	policies *policy.Service,
	authenticator auth.Authenticator,
	distributor *distribution.Distributor,
) *Server {
	s := &Server{
		tenants:     tenants,
		policies:    policies,
		auth:        authenticator,
		distributor: distributor,
		mux:         http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// ServeHTTP implements the http.Handler interface.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// Handler returns the underlying http.Handler for use with http.Server.
func (s *Server) Handler() http.Handler {
	return s
}

// registerRoutes sets up the API route handlers.
func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/api/v1/tenants", s.authMiddleware(s.handleTenants))
	s.mux.HandleFunc("/api/v1/tenants/", s.authMiddleware(s.handleTenantByID))
	s.mux.HandleFunc("/api/v1/policies", s.authMiddleware(s.handlePolicies))
	s.mux.HandleFunc("/api/v1/policies/", s.authMiddleware(s.handlePolicyByID))
	s.mux.HandleFunc("/api/v1/bundles/", s.authMiddleware(s.handleBundles))
}

// authMiddleware extracts the API key from the Authorization header,
// validates it via the Authenticator, and injects Claims into the request context.
func (s *Server) authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		apiKey := extractAPIKey(r)
		if apiKey == "" {
			writeError(w, http.StatusUnauthorized, "missing API key")
			return
		}

		claims, err := s.auth.ValidateAPIKey(apiKey)
		if err != nil {
			if errors.Is(err, auth.ErrInvalidAPIKey) {
				writeError(w, http.StatusUnauthorized, "invalid API key")
				return
			}
			if errors.Is(err, auth.ErrExpiredKey) {
				writeError(w, http.StatusUnauthorized, "API key has expired")
				return
			}
			if errors.Is(err, auth.ErrDisabledKey) {
				writeError(w, http.StatusUnauthorized, "API key is disabled")
				return
			}
			writeError(w, http.StatusInternalServerError, "authentication error")
			return
		}

		ctx := context.WithValue(r.Context(), claimsContextKey{}, claims)
		next(w, r.WithContext(ctx))
	}
}

// claimsFromContext extracts Claims from the request context.
func claimsFromContext(ctx context.Context) *auth.Claims {
	claims, _ := ctx.Value(claimsContextKey{}).(*auth.Claims)
	return claims
}

// requirePermission checks that the request context has claims with the required permission.
func requirePermission(ctx context.Context, perm auth.Permission) error {
	claims := claimsFromContext(ctx)
	return auth.RequirePermission(claims, perm)
}

// extractAPIKey pulls the API key from the Authorization header.
// Supports "Bearer <key>" and plain "<key>" formats.
func extractAPIKey(r *http.Request) string {
	header := r.Header.Get("Authorization")
	if header == "" {
		return ""
	}
	if strings.HasPrefix(header, "Bearer ") {
		return strings.TrimPrefix(header, "Bearer ")
	}
	return header
}

// ---------------------------------------------------------------------------
// Tenant handlers
// ---------------------------------------------------------------------------

func (s *Server) handleTenants(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		s.createTenant(w, r)
	case http.MethodGet:
		s.listTenants(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleTenantByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/tenants/")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing tenant ID")
		return
	}

	// Reject paths with additional segments.
	if strings.Contains(id, "/") {
		writeError(w, http.StatusNotFound, "not found")
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.getTenant(w, r, id)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) createTenant(w http.ResponseWriter, r *http.Request) {
	if err := requirePermission(r.Context(), auth.ManageTenants); err != nil {
		writePermissionError(w, err)
		return
	}

	var req tenant.CreateRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	t, err := s.tenants.Create(req)
	if err != nil {
		if errors.Is(err, tenant.ErrInvalidName) || errors.Is(err, tenant.ErrInvalidPlan) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create tenant")
		return
	}

	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) getTenant(w http.ResponseWriter, r *http.Request, id string) {
	if err := requirePermission(r.Context(), auth.ReadPolicy); err != nil {
		writePermissionError(w, err)
		return
	}

	t, err := s.tenants.Get(id)
	if err != nil {
		if errors.Is(err, tenant.ErrNotFound) {
			writeError(w, http.StatusNotFound, "tenant not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get tenant")
		return
	}

	writeJSON(w, http.StatusOK, t)
}

func (s *Server) listTenants(w http.ResponseWriter, r *http.Request) {
	if err := requirePermission(r.Context(), auth.ReadPolicy); err != nil {
		writePermissionError(w, err)
		return
	}

	tenants, err := s.tenants.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list tenants")
		return
	}

	writeJSON(w, http.StatusOK, tenants)
}

// ---------------------------------------------------------------------------
// Policy handlers
// ---------------------------------------------------------------------------

func (s *Server) handlePolicies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		s.createPolicy(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handlePolicyByID(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/policies/")
	if path == "" {
		writeError(w, http.StatusBadRequest, "missing policy set ID")
		return
	}

	parts := strings.SplitN(path, "/", 2)
	id := parts[0]

	if len(parts) == 2 && parts[1] == "publish" {
		s.publishPolicy(w, r, id)
		return
	}

	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			s.getPolicy(w, r, id)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	writeError(w, http.StatusNotFound, "not found")
}

func (s *Server) createPolicy(w http.ResponseWriter, r *http.Request) {
	if err := requirePermission(r.Context(), auth.WritePolicy); err != nil {
		writePermissionError(w, err)
		return
	}

	var req policy.CreatePolicySetRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	ps, err := s.policies.CreatePolicySet(req)
	if err != nil {
		if errors.Is(err, policy.ErrInvalidName) || errors.Is(err, policy.ErrInvalidTenantID) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create policy set")
		return
	}

	writeJSON(w, http.StatusCreated, ps)
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request, id string) {
	if err := requirePermission(r.Context(), auth.ReadPolicy); err != nil {
		writePermissionError(w, err)
		return
	}

	ps, err := s.policies.GetPolicySet(id)
	if err != nil {
		if errors.Is(err, policy.ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy set not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get policy set")
		return
	}

	writeJSON(w, http.StatusOK, ps)
}

// publishPolicyRequest is the JSON body for the publish endpoint.
type publishPolicyRequest struct {
	TargetStatus string `json:"target_status"`
}

func (s *Server) publishPolicy(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPut {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if err := requirePermission(r.Context(), auth.PublishPolicy); err != nil {
		writePermissionError(w, err)
		return
	}

	var req publishPolicyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	targetStatus := policy.Status(req.TargetStatus)
	if targetStatus == "" {
		targetStatus = policy.Published
	}

	ps, err := s.policies.PublishPolicySet(id, targetStatus)
	if err != nil {
		if errors.Is(err, policy.ErrNotFound) {
			writeError(w, http.StatusNotFound, "policy set not found")
			return
		}
		if errors.Is(err, policy.ErrInvalidTransition) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to publish policy set")
		return
	}

	writeJSON(w, http.StatusOK, ps)
}

// ---------------------------------------------------------------------------
// Bundle handlers
// ---------------------------------------------------------------------------

func (s *Server) handleBundles(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/bundles/")
	if path == "" {
		writeError(w, http.StatusBadRequest, "missing tenant ID")
		return
	}

	parts := strings.SplitN(path, "/", 2)
	if len(parts) != 2 {
		writeError(w, http.StatusNotFound, "not found")
		return
	}

	tenantID := parts[0]
	action := parts[1]

	switch action {
	case "build":
		s.buildBundle(w, r, tenantID)
	case "latest":
		s.latestBundle(w, r, tenantID)
	default:
		writeError(w, http.StatusNotFound, "not found")
	}
}

// buildBundleRequest is the JSON body for triggering a bundle build.
type buildBundleRequest struct {
	Version int64 `json:"version"`
}

func (s *Server) buildBundle(w http.ResponseWriter, r *http.Request, tenantID string) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if err := requirePermission(r.Context(), auth.WritePolicy); err != nil {
		writePermissionError(w, err)
		return
	}

	var req buildBundleRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	if req.Version <= 0 {
		req.Version = 1
	}

	// Build bundle. In production, policy rules would be compiled into playbooks
	// before bundling. For now the distributor handles the playbook list directly.
	b, err := s.distributor.BuildBundle(tenantID, nil, req.Version)
	if err != nil {
		log.Printf("bundle build error for tenant %s: %v", tenantID, err)
		writeError(w, http.StatusInternalServerError, "failed to build bundle: "+err.Error())
		return
	}

	storedPath, err := s.distributor.StoreBundle(b)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store bundle")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"bundle_id": b.Manifest.BundleID,
		"version":   b.Manifest.Version,
		"tenant_id": b.Manifest.TenantID,
		"path":      storedPath,
	})
}

func (s *Server) latestBundle(w http.ResponseWriter, r *http.Request, tenantID string) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if err := requirePermission(r.Context(), auth.ReadPolicy); err != nil {
		writePermissionError(w, err)
		return
	}

	b, err := s.distributor.LatestBundle(tenantID)
	if err != nil {
		writeError(w, http.StatusNotFound, "no bundle found for tenant")
		return
	}

	// Serialize the bundle to the response as a tar.gz download.
	var buf bytes.Buffer
	if err := bundle.Save(b, &buf); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to serialize bundle")
		return
	}

	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", "attachment; filename=bundle.tar.gz")
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, &buf); err != nil {
		log.Printf("error writing bundle response: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// apiError is the standard error response body.
type apiError struct {
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("error encoding JSON response: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, apiError{Error: msg})
}

func writePermissionError(w http.ResponseWriter, err error) {
	if errors.Is(err, auth.ErrUnauthenticated) {
		writeError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if errors.Is(err, auth.ErrExpiredKey) {
		writeError(w, http.StatusUnauthorized, "API key has expired")
		return
	}
	if errors.Is(err, auth.ErrForbidden) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	writeError(w, http.StatusInternalServerError, "authorization error")
}

func decodeJSON(r *http.Request, v interface{}) error {
	defer r.Body.Close()
	return json.NewDecoder(r.Body).Decode(v)
}
