package distribution

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"testing"

	"github.com/agentshield/agentshield/internal/crypto"
	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/playbook"
)

func testPlaybooks() []*playbook.Playbook {
	return []*playbook.Playbook{
		{
			ID:       "pb-001",
			Version:  "1.0",
			Name:     "Block SQL Injection",
			Severity: decision.SeverityCritical,
			Enabled:  true,
		},
		{
			ID:       "pb-002",
			Version:  "1.0",
			Name:     "Detect PII Leakage",
			Severity: decision.SeverityHigh,
			Enabled:  true,
		},
	}
}

func testDistributor(t *testing.T) (*Distributor, ed25519.PublicKey) {
	t.Helper()

	pub, priv, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generating key pair: %v", err)
	}

	storageDir := t.TempDir()
	cfg := Config{
		SigningKey:            priv,
		PublicKeyFingerprint: crypto.EncodePublicKey(pub),
		StorageDir:           storageDir,
	}

	return New(cfg), pub
}

func TestBuildBundle(t *testing.T) {
	dist, _ := testDistributor(t)
	pbs := testPlaybooks()

	b, err := dist.BuildBundle("tenant-1", pbs, 1)
	if err != nil {
		t.Fatalf("BuildBundle failed: %v", err)
	}

	// Verify manifest fields.
	if b.Manifest == nil {
		t.Fatal("expected manifest to be non-nil")
	}
	if b.Manifest.TenantID != "tenant-1" {
		t.Errorf("expected tenant_id %q, got %q", "tenant-1", b.Manifest.TenantID)
	}
	if b.Manifest.Version != 1 {
		t.Errorf("expected version 1, got %d", b.Manifest.Version)
	}
	if b.Manifest.PlaybookCount != 2 {
		t.Errorf("expected playbook_count 2, got %d", b.Manifest.PlaybookCount)
	}
	if b.Manifest.BundleID == "" {
		t.Error("expected non-empty bundle ID")
	}
	if b.Manifest.SignedBy == "" {
		t.Error("expected non-empty signed_by")
	}

	// Verify signature is present.
	if len(b.Signature) == 0 {
		t.Error("expected signature to be present")
	}

	// Verify signature is valid.
	payload, err := b.Manifest.SigningPayload()
	if err != nil {
		t.Fatalf("computing signing payload: %v", err)
	}
	pubKey := dist.cfg.SigningKey.Public().(ed25519.PublicKey)
	if !ed25519.Verify(pubKey, payload, b.Signature) {
		t.Error("signature verification failed")
	}
}

func TestBuildBundle_NoPlaybooks(t *testing.T) {
	dist, _ := testDistributor(t)

	_, err := dist.BuildBundle("tenant-1", nil, 1)
	if err == nil {
		t.Fatal("expected error for empty playbooks")
	}
}

func TestBuildBundle_UnsignedWhenNoKey(t *testing.T) {
	storageDir := t.TempDir()
	cfg := Config{
		StorageDir: storageDir,
		// No signing key.
	}
	dist := New(cfg)
	pbs := testPlaybooks()

	b, err := dist.BuildBundle("tenant-1", pbs, 1)
	if err != nil {
		t.Fatalf("BuildBundle failed: %v", err)
	}

	if len(b.Signature) != 0 {
		t.Error("expected no signature when signing key is nil")
	}
}

func TestStoreBundle(t *testing.T) {
	dist, _ := testDistributor(t)
	pbs := testPlaybooks()

	b, err := dist.BuildBundle("tenant-1", pbs, 1)
	if err != nil {
		t.Fatalf("BuildBundle failed: %v", err)
	}

	path, err := dist.StoreBundle(b)
	if err != nil {
		t.Fatalf("StoreBundle failed: %v", err)
	}

	// Verify the file exists.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat bundle file: %v", err)
	}
	if info.Size() == 0 {
		t.Error("expected non-zero bundle file size")
	}
}

func TestStoreBundle_NoStorageDir(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	cfg := Config{
		SigningKey:            priv,
		PublicKeyFingerprint: crypto.EncodePublicKey(pub),
		// No StorageDir.
	}
	dist := New(cfg)
	pbs := testPlaybooks()

	b, err := dist.BuildBundle("tenant-1", pbs, 1)
	if err != nil {
		t.Fatalf("BuildBundle failed: %v", err)
	}

	_, err = dist.StoreBundle(b)
	if err == nil {
		t.Fatal("expected error when storage dir not configured")
	}
}

func TestLatestBundle(t *testing.T) {
	dist, _ := testDistributor(t)
	pbs := testPlaybooks()

	// Store multiple versions.
	b1, err := dist.BuildBundle("tenant-1", pbs, 1)
	if err != nil {
		t.Fatalf("BuildBundle v1 failed: %v", err)
	}
	if _, err := dist.StoreBundle(b1); err != nil {
		t.Fatalf("StoreBundle v1 failed: %v", err)
	}

	b2, err := dist.BuildBundle("tenant-1", pbs, 2)
	if err != nil {
		t.Fatalf("BuildBundle v2 failed: %v", err)
	}
	if _, err := dist.StoreBundle(b2); err != nil {
		t.Fatalf("StoreBundle v2 failed: %v", err)
	}

	// Load the latest bundle.
	latest, err := dist.LatestBundle("tenant-1")
	if err != nil {
		t.Fatalf("LatestBundle failed: %v", err)
	}

	if latest.Manifest.Version != 2 {
		t.Errorf("expected latest version 2, got %d", latest.Manifest.Version)
	}
	if latest.Manifest.TenantID != "tenant-1" {
		t.Errorf("expected tenant_id %q, got %q", "tenant-1", latest.Manifest.TenantID)
	}
}

func TestLatestBundle_NotFound(t *testing.T) {
	dist, _ := testDistributor(t)

	_, err := dist.LatestBundle("nonexistent-tenant")
	if err == nil {
		t.Fatal("expected error for nonexistent tenant")
	}
}

func TestRoundTrip(t *testing.T) {
	dist, _ := testDistributor(t)
	pbs := testPlaybooks()

	// Build, store, then load.
	b, err := dist.BuildBundle("tenant-round-trip", pbs, 5)
	if err != nil {
		t.Fatalf("BuildBundle failed: %v", err)
	}
	if _, err := dist.StoreBundle(b); err != nil {
		t.Fatalf("StoreBundle failed: %v", err)
	}

	loaded, err := dist.LatestBundle("tenant-round-trip")
	if err != nil {
		t.Fatalf("LatestBundle failed: %v", err)
	}

	// Verify the round-tripped bundle matches.
	if loaded.Manifest.BundleID != b.Manifest.BundleID {
		t.Errorf("bundle ID mismatch: %q vs %q", loaded.Manifest.BundleID, b.Manifest.BundleID)
	}
	if loaded.Manifest.Version != b.Manifest.Version {
		t.Errorf("version mismatch: %d vs %d", loaded.Manifest.Version, b.Manifest.Version)
	}
	if loaded.Manifest.ContentHash != b.Manifest.ContentHash {
		t.Errorf("content hash mismatch: %q vs %q", loaded.Manifest.ContentHash, b.Manifest.ContentHash)
	}
}
