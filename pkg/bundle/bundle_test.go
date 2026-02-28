package bundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const testPlaybookYAML = `id: test-playbook
version: "1.0.0"
name: Test Playbook
severity: 4
applies_to: [0]
priority: 10
enabled: true
match:
  any_of:
    - patterns:
        - type: contains
          value: "test"
action:
  decision: 3
  deny_reason: "test deny"
  error_code: "TEST"
`

func setupTestPlaybooksDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "test.yaml"), []byte(testPlaybookYAML), 0644); err != nil {
		t.Fatalf("writing test playbook: %v", err)
	}
	return dir
}

func generateTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	return pub, priv
}

func TestBuildFromDir(t *testing.T) {
	dir := setupTestPlaybooksDir(t)
	pub, priv := generateTestKey(t)

	b, err := Build(dir, BuildOptions{
		BundleID:   "test-bundle",
		TenantID:   "tenant-1",
		Version:    1,
		SigningKey:  priv,
		SignedBy:    HashBytes(pub),
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	if b.Manifest.BundleID != "test-bundle" {
		t.Errorf("expected BundleID test-bundle, got %s", b.Manifest.BundleID)
	}
	if b.Manifest.PlaybookCount != 1 {
		t.Errorf("expected 1 playbook, got %d", b.Manifest.PlaybookCount)
	}
	if len(b.Playbooks) != 1 {
		t.Errorf("expected 1 playbook, got %d", len(b.Playbooks))
	}
	if len(b.Signature) == 0 {
		t.Error("expected signature to be set")
	}
	if b.Manifest.ContentHash == "" {
		t.Error("expected content hash to be set")
	}
	if len(b.Manifest.Files) != 1 {
		t.Errorf("expected 1 file, got %d", len(b.Manifest.Files))
	}
}

func TestBuildFromDir_EmptyDir(t *testing.T) {
	dir := t.TempDir()
	_, err := Build(dir, BuildOptions{
		BundleID: "test",
		Version:  1,
	})
	if err == nil {
		t.Fatal("expected error for empty dir")
	}
}

func TestBuildFromDir_NonexistentDir(t *testing.T) {
	_, err := Build("/nonexistent/path", BuildOptions{
		BundleID: "test",
		Version:  1,
	})
	if err == nil {
		t.Fatal("expected error for nonexistent dir")
	}
}

func TestSaveAndLoad(t *testing.T) {
	dir := setupTestPlaybooksDir(t)
	_, priv := generateTestKey(t)

	original, err := Build(dir, BuildOptions{
		BundleID:  "round-trip-test",
		TenantID:  "tenant-1",
		Version:   42,
		SigningKey: priv,
		SignedBy:   "test-signer",
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	// Save to buffer.
	var buf bytes.Buffer
	if err := Save(original, &buf); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Load from buffer.
	loaded, err := LoadFromBytes(buf.Bytes())
	if err != nil {
		t.Fatalf("LoadFromBytes: %v", err)
	}

	// Verify round-trip.
	if loaded.Manifest.BundleID != "round-trip-test" {
		t.Errorf("BundleID mismatch: got %s", loaded.Manifest.BundleID)
	}
	if loaded.Manifest.TenantID != "tenant-1" {
		t.Errorf("TenantID mismatch: got %s", loaded.Manifest.TenantID)
	}
	if loaded.Manifest.Version != 42 {
		t.Errorf("Version mismatch: got %d", loaded.Manifest.Version)
	}
	if loaded.Manifest.PlaybookCount != 1 {
		t.Errorf("PlaybookCount mismatch: got %d", loaded.Manifest.PlaybookCount)
	}
	if len(loaded.Playbooks) != 1 {
		t.Errorf("Playbooks count mismatch: got %d", len(loaded.Playbooks))
	}
	if loaded.Playbooks[0].ID != "test-playbook" {
		t.Errorf("Playbook ID mismatch: got %s", loaded.Playbooks[0].ID)
	}
	if len(loaded.Signature) == 0 {
		t.Error("expected signature to survive round-trip")
	}
	if loaded.Manifest.ContentHash != original.Manifest.ContentHash {
		t.Errorf("ContentHash mismatch: got %s, want %s",
			loaded.Manifest.ContentHash, original.Manifest.ContentHash)
	}
}

func TestSaveToFileAndLoadFromFile(t *testing.T) {
	dir := setupTestPlaybooksDir(t)
	_, priv := generateTestKey(t)

	b, err := Build(dir, BuildOptions{
		BundleID:  "file-test",
		Version:   1,
		SigningKey: priv,
		SignedBy:   "test",
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	outPath := filepath.Join(t.TempDir(), "test.bundle.tar.gz")
	if err := SaveToFile(b, outPath); err != nil {
		t.Fatalf("SaveToFile: %v", err)
	}

	loaded, err := LoadFromFile(outPath)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if loaded.Manifest.BundleID != "file-test" {
		t.Errorf("BundleID mismatch: got %s", loaded.Manifest.BundleID)
	}
}

func TestLoadFromFile_Nonexistent(t *testing.T) {
	_, err := LoadFromFile("/nonexistent/path.tar.gz")
	if err == nil {
		t.Fatal("expected error for nonexistent file")
	}
}

func TestLoadFromBytes_InvalidData(t *testing.T) {
	_, err := LoadFromBytes([]byte("not a tar.gz"))
	if err == nil {
		t.Fatal("expected error for invalid data")
	}
}

func TestBuildUnsigned(t *testing.T) {
	dir := setupTestPlaybooksDir(t)

	b, err := Build(dir, BuildOptions{
		BundleID: "unsigned-test",
		Version:  1,
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(b.Signature) != 0 {
		t.Error("expected no signature for unsigned bundle")
	}
}

func TestBuildWithExpiry(t *testing.T) {
	dir := setupTestPlaybooksDir(t)
	expires := time.Now().Add(24 * time.Hour)

	b, err := Build(dir, BuildOptions{
		BundleID:  "expiry-test",
		Version:   1,
		ExpiresAt: expires,
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if b.Manifest.ExpiresAt.IsZero() {
		t.Error("expected ExpiresAt to be set")
	}
}

func TestMultiplePlaybooks(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.yaml", "b.yaml", "c.yaml"} {
		yaml := testPlaybookYAML
		// Give each a unique ID.
		yaml = "id: playbook-" + name[:1] + "\n" + yaml[len("id: test-playbook\n"):]
		if err := os.WriteFile(filepath.Join(dir, name), []byte(yaml), 0644); err != nil {
			t.Fatalf("writing %s: %v", name, err)
		}
	}

	b, err := Build(dir, BuildOptions{
		BundleID: "multi-test",
		Version:  1,
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if b.Manifest.PlaybookCount != 3 {
		t.Errorf("expected 3 playbooks, got %d", b.Manifest.PlaybookCount)
	}
	if len(b.Manifest.Files) != 3 {
		t.Errorf("expected 3 files, got %d", len(b.Manifest.Files))
	}
}

func TestContentHashDeterministic(t *testing.T) {
	files := map[string]string{
		"playbooks/a.yaml": "hash-a",
		"playbooks/b.yaml": "hash-b",
		"playbooks/c.yaml": "hash-c",
	}
	h1 := ComputeContentHash(files)
	h2 := ComputeContentHash(files)
	if h1 != h2 {
		t.Errorf("content hash not deterministic: %s != %s", h1, h2)
	}
}

func TestContentHashOrderIndependent(t *testing.T) {
	files1 := map[string]string{
		"playbooks/z.yaml": "hash-z",
		"playbooks/a.yaml": "hash-a",
	}
	files2 := map[string]string{
		"playbooks/a.yaml": "hash-a",
		"playbooks/z.yaml": "hash-z",
	}
	h1 := ComputeContentHash(files1)
	h2 := ComputeContentHash(files2)
	if h1 != h2 {
		t.Errorf("content hash should be order-independent: %s != %s", h1, h2)
	}
}

func TestHashBytes(t *testing.T) {
	h := HashBytes([]byte("hello"))
	if len(h) != 64 { // SHA-256 hex = 64 chars
		t.Errorf("expected 64 char hex hash, got %d", len(h))
	}
	// Known SHA-256 of "hello".
	expected := "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	if h != expected {
		t.Errorf("expected %s, got %s", expected, h)
	}
}
