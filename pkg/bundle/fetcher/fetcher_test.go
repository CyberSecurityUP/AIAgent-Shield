package fetcher

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentshield/agentshield/pkg/bundle"
)

// buildTestBundle creates a minimal valid bundle and returns its serialized
// bytes. It writes a simple playbook YAML to a temp directory and uses the
// bundle package to build and serialize it.
func buildTestBundle(t *testing.T, version int64) []byte {
	t.Helper()

	dir := t.TempDir()
	playbookYAML := []byte(`id: test-playbook-001
name: Test Playbook
description: A minimal playbook for testing
severity: 0
enabled: true
match:
  patterns:
    - type: contains
      value: "secret"
action:
  decision: 3
  deny_reason: "contains secret"
`)
	if err := os.WriteFile(filepath.Join(dir, "test.yaml"), playbookYAML, 0644); err != nil {
		t.Fatalf("writing playbook file: %v", err)
	}

	b, err := bundle.Build(dir, bundle.BuildOptions{
		BundleID:  "test-bundle",
		TenantID:  "tenant-123",
		Version:   version,
		ExpiresAt: time.Now().Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("building bundle: %v", err)
	}

	var buf bytes.Buffer
	if err := bundle.Save(b, &buf); err != nil {
		t.Fatalf("saving bundle: %v", err)
	}
	return buf.Bytes()
}

func TestFetch_Success(t *testing.T) {
	bundleData := buildTestBundle(t, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/bundles/tenant-123/latest" {
			t.Errorf("unexpected path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		w.Write(bundleData)
	}))
	defer srv.Close()

	f := New(srv.URL, WithAPIKey("test-key"))
	b, err := f.Fetch(context.Background(), "tenant-123")
	if err != nil {
		t.Fatalf("Fetch returned error: %v", err)
	}
	if b == nil {
		t.Fatal("Fetch returned nil bundle")
	}
	if b.Manifest == nil {
		t.Fatal("bundle has nil manifest")
	}
	if b.Manifest.BundleID != "test-bundle" {
		t.Errorf("BundleID = %q, want %q", b.Manifest.BundleID, "test-bundle")
	}
	if b.Manifest.Version != 1 {
		t.Errorf("Version = %d, want 1", b.Manifest.Version)
	}
	if len(b.Playbooks) != 1 {
		t.Errorf("len(Playbooks) = %d, want 1", len(b.Playbooks))
	}
}

func TestFetchIfNewer_NotModified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		etag := r.Header.Get("If-None-Match")
		if etag == "5" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		t.Errorf("expected If-None-Match=5, got %q", etag)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	f := New(srv.URL)
	b, updated, err := f.FetchIfNewer(context.Background(), "tenant-123", 5)
	if err != nil {
		t.Fatalf("FetchIfNewer returned error: %v", err)
	}
	if updated {
		t.Error("expected updated=false for 304")
	}
	if b != nil {
		t.Error("expected nil bundle for 304")
	}
}

func TestFetchIfNewer_NewVersion(t *testing.T) {
	bundleData := buildTestBundle(t, 2)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		etag := r.Header.Get("If-None-Match")
		if etag != "1" {
			t.Errorf("expected If-None-Match=1, got %q", etag)
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		w.Write(bundleData)
	}))
	defer srv.Close()

	f := New(srv.URL)
	b, updated, err := f.FetchIfNewer(context.Background(), "tenant-123", 1)
	if err != nil {
		t.Fatalf("FetchIfNewer returned error: %v", err)
	}
	if !updated {
		t.Error("expected updated=true for 200")
	}
	if b == nil {
		t.Fatal("expected non-nil bundle for 200")
	}
	if b.Manifest.Version != 2 {
		t.Errorf("Version = %d, want 2", b.Manifest.Version)
	}
}

func TestFetch_404Error(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("tenant not found"))
	}))
	defer srv.Close()

	f := New(srv.URL)
	b, err := f.Fetch(context.Background(), "unknown-tenant")
	if err == nil {
		t.Fatal("expected error for 404, got nil")
	}
	if b != nil {
		t.Error("expected nil bundle for 404")
	}

	ferr, ok := err.(*Error)
	if !ok {
		t.Fatalf("expected *Error, got %T: %v", err, err)
	}
	if ferr.StatusCode != http.StatusNotFound {
		t.Errorf("StatusCode = %d, want %d", ferr.StatusCode, http.StatusNotFound)
	}
	if ferr.Message != "tenant not found" {
		t.Errorf("Message = %q, want %q", ferr.Message, "tenant not found")
	}
}

func TestFetch_500Error(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("internal error"))
	}))
	defer srv.Close()

	f := New(srv.URL)
	b, err := f.Fetch(context.Background(), "tenant-123")
	if err == nil {
		t.Fatal("expected error for 500, got nil")
	}
	if b != nil {
		t.Error("expected nil bundle for 500")
	}

	ferr, ok := err.(*Error)
	if !ok {
		t.Fatalf("expected *Error, got %T: %v", err, err)
	}
	if ferr.StatusCode != http.StatusInternalServerError {
		t.Errorf("StatusCode = %d, want %d", ferr.StatusCode, http.StatusInternalServerError)
	}
}

func TestFetch_SendsCorrectHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify Authorization header.
		auth := r.Header.Get("Authorization")
		if auth != "Bearer my-secret-key" {
			t.Errorf("Authorization = %q, want %q", auth, "Bearer my-secret-key")
		}

		// Verify User-Agent header.
		ua := r.Header.Get("User-Agent")
		if ua != "custom-agent/2.0" {
			t.Errorf("User-Agent = %q, want %q", ua, "custom-agent/2.0")
		}

		// Verify Accept header.
		accept := r.Header.Get("Accept")
		if accept != "application/octet-stream" {
			t.Errorf("Accept = %q, want %q", accept, "application/octet-stream")
		}

		// Respond with 404 -- we only care about headers in this test.
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	f := New(srv.URL,
		WithAPIKey("my-secret-key"),
		WithUserAgent("custom-agent/2.0"),
	)
	// We expect an error (404), but we already verified headers in the handler.
	_, _ = f.Fetch(context.Background(), "tenant-123")
}

func TestNew_DefaultTimeout(t *testing.T) {
	f := New("https://example.com")
	if f.httpClient.Timeout != defaultTimeout {
		t.Errorf("default Timeout = %v, want %v", f.httpClient.Timeout, defaultTimeout)
	}
}

func TestNew_WithTimeout(t *testing.T) {
	f := New("https://example.com", WithTimeout(10*time.Second))
	if f.httpClient.Timeout != 10*time.Second {
		t.Errorf("Timeout = %v, want %v", f.httpClient.Timeout, 10*time.Second)
	}
}

func TestNew_WithHTTPClient(t *testing.T) {
	custom := &http.Client{Timeout: 5 * time.Second}
	f := New("https://example.com", WithHTTPClient(custom))
	if f.httpClient != custom {
		t.Error("expected custom HTTP client to be used")
	}
}

func TestNew_DefaultUserAgent(t *testing.T) {
	f := New("https://example.com")
	if f.userAgent != defaultUserAgent {
		t.Errorf("default userAgent = %q, want %q", f.userAgent, defaultUserAgent)
	}
}

func TestNew_TrimsTrailingSlash(t *testing.T) {
	f := New("https://example.com/")
	if f.endpoint != "https://example.com" {
		t.Errorf("endpoint = %q, want trailing slash removed", f.endpoint)
	}
}
