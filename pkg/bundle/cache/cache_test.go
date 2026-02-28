package cache

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/agentshield/agentshield/pkg/bundle"
	"github.com/agentshield/agentshield/pkg/playbook"
)

// testPlaybookYAML is a minimal valid playbook YAML used across tests.
const testPlaybookYAML = `id: test-playbook-001
name: Test Playbook
description: A minimal playbook for cache testing
severity: 0
enabled: true
match:
  patterns:
    - type: contains
      value: "secret"
action:
  decision: 3
  deny_reason: "matched test pattern"
`

// makeTestBundle creates a valid bundle with the given version for testing.
func makeTestBundle(t *testing.T, version int64) *bundle.Bundle {
	t.Helper()

	pb, err := playbook.ParseYAML([]byte(testPlaybookYAML))
	if err != nil {
		t.Fatalf("parsing test playbook: %v", err)
	}

	rawFiles := map[string][]byte{
		"playbooks/test.yaml": []byte(testPlaybookYAML),
	}

	b, err := bundle.BuildFromPlaybooks(
		[]*playbook.Playbook{pb},
		rawFiles,
		bundle.BuildOptions{
			BundleID: "test-bundle",
			Version:  version,
		},
	)
	if err != nil {
		t.Fatalf("building test bundle v%d: %v", version, err)
	}
	return b
}

// tempCacheDir creates a temporary directory for cache tests and registers
// cleanup to remove it after the test completes.
func tempCacheDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	return filepath.Join(dir, "bundle-cache")
}

func TestNewDiskCache_CreatesDir(t *testing.T) {
	dir := tempCacheDir(t)

	c, err := NewDiskCache(dir)
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}
	if c == nil {
		t.Fatal("expected non-nil cache")
	}

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("cache dir does not exist: %v", err)
	}
	if !info.IsDir() {
		t.Fatal("cache path is not a directory")
	}
}

func TestNewDiskCache_EmptyDir(t *testing.T) {
	_, err := NewDiskCache("")
	if err == nil {
		t.Fatal("expected error for empty directory")
	}
}

func TestStoreAndLoad(t *testing.T) {
	dir := tempCacheDir(t)
	c, err := NewDiskCache(dir)
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	b := makeTestBundle(t, 1)

	// Store the bundle.
	if err := c.Store(b); err != nil {
		t.Fatalf("Store: %v", err)
	}

	// Verify the file was created.
	path := filepath.Join(dir, "bundle-1.tar.gz")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected bundle file at %s: %v", path, err)
	}

	// Load it back and verify contents.
	loaded, err := c.Load(1)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if loaded.Manifest.Version != 1 {
		t.Errorf("expected version 1, got %d", loaded.Manifest.Version)
	}
	if loaded.Manifest.BundleID != "test-bundle" {
		t.Errorf("expected bundle ID 'test-bundle', got %q", loaded.Manifest.BundleID)
	}
	if len(loaded.Playbooks) != 1 {
		t.Errorf("expected 1 playbook, got %d", len(loaded.Playbooks))
	}
}

func TestLatest_ReturnsHighestVersion(t *testing.T) {
	dir := tempCacheDir(t)
	c, err := NewDiskCache(dir)
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	// Store bundles in non-sequential order to test sorting.
	for _, v := range []int64{3, 1, 5, 2, 4} {
		b := makeTestBundle(t, v)
		if err := c.Store(b); err != nil {
			t.Fatalf("Store(v%d): %v", v, err)
		}
	}

	latest, err := c.Latest()
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}

	if latest.Manifest.Version != 5 {
		t.Errorf("expected latest version 5, got %d", latest.Manifest.Version)
	}
}

func TestLatest_ErrorOnEmptyCache(t *testing.T) {
	dir := tempCacheDir(t)
	c, err := NewDiskCache(dir)
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	_, err = c.Latest()
	if err == nil {
		t.Fatal("expected error on empty cache")
	}
}

func TestCleanup_KeepsOnlyNewest(t *testing.T) {
	dir := tempCacheDir(t)
	c, err := NewDiskCache(dir, WithMaxBundles(2))
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	// Store 5 bundles.
	for v := int64(1); v <= 5; v++ {
		b := makeTestBundle(t, v)
		if err := c.Store(b); err != nil {
			t.Fatalf("Store(v%d): %v", v, err)
		}
	}

	// Verify all 5 are present before cleanup.
	versions, err := c.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(versions) != 5 {
		t.Fatalf("expected 5 versions before cleanup, got %d", len(versions))
	}

	// Run cleanup.
	if err := c.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}

	// Verify only 2 newest remain.
	versions, err = c.List()
	if err != nil {
		t.Fatalf("List after cleanup: %v", err)
	}
	if len(versions) != 2 {
		t.Fatalf("expected 2 versions after cleanup, got %d", len(versions))
	}

	if versions[0] != 4 || versions[1] != 5 {
		t.Errorf("expected versions [4, 5], got %v", versions)
	}

	// Verify old versions are actually removed from disk.
	for _, v := range []int64{1, 2, 3} {
		path := filepath.Join(dir, bundleFilename(v))
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("expected bundle v%d to be removed, but file exists", v)
		}
	}
}

func TestCleanup_NothingToRemove(t *testing.T) {
	dir := tempCacheDir(t)
	c, err := NewDiskCache(dir, WithMaxBundles(5))
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	// Store fewer bundles than the max.
	for v := int64(1); v <= 3; v++ {
		b := makeTestBundle(t, v)
		if err := c.Store(b); err != nil {
			t.Fatalf("Store(v%d): %v", v, err)
		}
	}

	if err := c.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}

	versions, err := c.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(versions) != 3 {
		t.Errorf("expected 3 versions after no-op cleanup, got %d", len(versions))
	}
}

func TestList_ReturnsSortedVersions(t *testing.T) {
	dir := tempCacheDir(t)
	c, err := NewDiskCache(dir)
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	expected := []int64{1, 5, 10, 50, 100}
	// Store in reverse order to test that List sorts.
	for i := len(expected) - 1; i >= 0; i-- {
		b := makeTestBundle(t, expected[i])
		if err := c.Store(b); err != nil {
			t.Fatalf("Store(v%d): %v", expected[i], err)
		}
	}

	versions, err := c.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	if len(versions) != len(expected) {
		t.Fatalf("expected %d versions, got %d", len(expected), len(versions))
	}
	for i, v := range versions {
		if v != expected[i] {
			t.Errorf("versions[%d] = %d, expected %d", i, v, expected[i])
		}
	}
}

func TestList_EmptyCache(t *testing.T) {
	dir := tempCacheDir(t)
	c, err := NewDiskCache(dir)
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	versions, err := c.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(versions) != 0 {
		t.Errorf("expected 0 versions in empty cache, got %d", len(versions))
	}
}

func TestLoad_SpecificVersion(t *testing.T) {
	dir := tempCacheDir(t)
	c, err := NewDiskCache(dir)
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	// Store multiple versions.
	for v := int64(1); v <= 5; v++ {
		b := makeTestBundle(t, v)
		if err := c.Store(b); err != nil {
			t.Fatalf("Store(v%d): %v", v, err)
		}
	}

	// Load each specific version and verify.
	for v := int64(1); v <= 5; v++ {
		loaded, err := c.Load(v)
		if err != nil {
			t.Fatalf("Load(v%d): %v", v, err)
		}
		if loaded.Manifest.Version != v {
			t.Errorf("Load(v%d): got version %d", v, loaded.Manifest.Version)
		}
	}
}

func TestLoad_NonexistentVersion(t *testing.T) {
	dir := tempCacheDir(t)
	c, err := NewDiskCache(dir)
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	_, err = c.Load(999)
	if err == nil {
		t.Fatal("expected error loading nonexistent version")
	}
}

func TestStore_NilBundle(t *testing.T) {
	dir := tempCacheDir(t)
	c, err := NewDiskCache(dir)
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	if err := c.Store(nil); err == nil {
		t.Fatal("expected error storing nil bundle")
	}
}

func TestStore_Overwrite(t *testing.T) {
	dir := tempCacheDir(t)
	c, err := NewDiskCache(dir)
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	// Store a bundle at version 1.
	b := makeTestBundle(t, 1)
	if err := c.Store(b); err != nil {
		t.Fatalf("Store: %v", err)
	}

	// Store again at the same version (overwrite).
	if err := c.Store(b); err != nil {
		t.Fatalf("Store overwrite: %v", err)
	}

	// Should still only have one version.
	versions, err := c.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(versions) != 1 {
		t.Errorf("expected 1 version after overwrite, got %d", len(versions))
	}
}

func TestWithMaxBundles_Default(t *testing.T) {
	dir := tempCacheDir(t)
	c, err := NewDiskCache(dir)
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	// Store 5 bundles with default max (3).
	for v := int64(1); v <= 5; v++ {
		b := makeTestBundle(t, v)
		if err := c.Store(b); err != nil {
			t.Fatalf("Store(v%d): %v", v, err)
		}
	}

	if err := c.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}

	versions, err := c.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(versions) != 3 {
		t.Errorf("expected default max of 3 versions, got %d", len(versions))
	}
	if versions[0] != 3 || versions[1] != 4 || versions[2] != 5 {
		t.Errorf("expected versions [3, 4, 5], got %v", versions)
	}
}

// mockVerifier is a test verifier that can be configured to pass or fail.
type mockVerifier struct {
	shouldFail bool
	callCount  int
}

func (m *mockVerifier) Verify(b *bundle.Bundle) error {
	m.callCount++
	if m.shouldFail {
		return fmt.Errorf("mock verification failure")
	}
	return nil
}

func TestWithVerifier_PassesOnLoad(t *testing.T) {
	dir := tempCacheDir(t)
	v := &mockVerifier{shouldFail: false}
	c, err := NewDiskCache(dir, WithVerifier(v))
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	b := makeTestBundle(t, 1)
	if err := c.Store(b); err != nil {
		t.Fatalf("Store: %v", err)
	}

	loaded, err := c.Load(1)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Manifest.Version != 1 {
		t.Errorf("expected version 1, got %d", loaded.Manifest.Version)
	}
	if v.callCount != 1 {
		t.Errorf("expected verifier to be called once, called %d times", v.callCount)
	}
}

func TestWithVerifier_FailsOnLoad(t *testing.T) {
	dir := tempCacheDir(t)
	v := &mockVerifier{shouldFail: true}
	c, err := NewDiskCache(dir, WithVerifier(v))
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	b := makeTestBundle(t, 1)
	if err := c.Store(b); err != nil {
		t.Fatalf("Store: %v", err)
	}

	_, err = c.Load(1)
	if err == nil {
		t.Fatal("expected error from failing verifier")
	}
}

func TestWithVerifier_CalledOnLatest(t *testing.T) {
	dir := tempCacheDir(t)
	v := &mockVerifier{shouldFail: false}
	c, err := NewDiskCache(dir, WithVerifier(v))
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	b := makeTestBundle(t, 1)
	if err := c.Store(b); err != nil {
		t.Fatalf("Store: %v", err)
	}

	_, err = c.Latest()
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if v.callCount != 1 {
		t.Errorf("expected verifier called once via Latest, called %d times", v.callCount)
	}
}

func TestList_IgnoresNonBundleFiles(t *testing.T) {
	dir := tempCacheDir(t)
	c, err := NewDiskCache(dir)
	if err != nil {
		t.Fatalf("NewDiskCache: %v", err)
	}

	// Store a real bundle.
	b := makeTestBundle(t, 1)
	if err := c.Store(b); err != nil {
		t.Fatalf("Store: %v", err)
	}

	// Create some non-bundle files that should be ignored.
	for _, name := range []string{
		"readme.txt",
		"bundle-.tar.gz",
		"bundle-abc.tar.gz",
		"bundle-0.tar.gz",
		"something-1.tar.gz",
		".hidden",
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("junk"), 0644); err != nil {
			t.Fatalf("creating test file %s: %v", name, err)
		}
	}

	versions, err := c.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(versions) != 1 {
		t.Errorf("expected 1 version (ignoring junk files), got %d: %v", len(versions), versions)
	}
}
