// Package cache provides a disk-based cache for AgentShield policy bundles.
// It stores bundle archives as versioned files and supports automatic cleanup
// of old versions to bound disk usage.
package cache

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/agentshield/agentshield/pkg/bundle"
)

// Verifier is the interface for optional bundle verification on load.
// It is satisfied by *verifier.Verifier from the verifier package.
type Verifier interface {
	Verify(b *bundle.Bundle) error
}

// DiskCache manages bundle files in a cache directory on disk.
// It is safe for concurrent use.
type DiskCache struct {
	mu         sync.Mutex
	dir        string
	maxBundles int
	verifier   Verifier
}

// Option configures a DiskCache.
type Option func(*DiskCache)

// WithMaxBundles sets the maximum number of bundles to keep in the cache.
// When Cleanup is called, older bundles beyond this limit are removed.
// The default is 3.
func WithMaxBundles(n int) Option {
	return func(c *DiskCache) {
		if n > 0 {
			c.maxBundles = n
		}
	}
}

// WithVerifier sets an optional bundle verifier that is called when loading
// bundles from the cache. If verification fails, the load returns an error.
func WithVerifier(v Verifier) Option {
	return func(c *DiskCache) {
		c.verifier = v
	}
}

// NewDiskCache creates a new DiskCache rooted at dir. The directory is created
// (along with any necessary parents) if it does not already exist.
func NewDiskCache(dir string, opts ...Option) (*DiskCache, error) {
	if dir == "" {
		return nil, fmt.Errorf("cache directory must not be empty")
	}

	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("creating cache directory: %w", err)
	}

	c := &DiskCache{
		dir:        dir,
		maxBundles: 3,
	}
	for _, o := range opts {
		o(c)
	}
	return c, nil
}

// bundleFilename returns the canonical filename for a bundle version.
func bundleFilename(version int64) string {
	return fmt.Sprintf("bundle-%d.tar.gz", version)
}

// parseVersion extracts the version number from a bundle filename.
// Returns 0 and false if the filename does not match the expected pattern.
func parseVersion(name string) (int64, bool) {
	if !strings.HasPrefix(name, "bundle-") || !strings.HasSuffix(name, ".tar.gz") {
		return 0, false
	}
	numStr := strings.TrimPrefix(name, "bundle-")
	numStr = strings.TrimSuffix(numStr, ".tar.gz")
	v, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil || v < 1 {
		return 0, false
	}
	return v, true
}

// Store saves a bundle to the cache directory as bundle-{version}.tar.gz.
// If a bundle with the same version already exists, it is overwritten.
func (c *DiskCache) Store(b *bundle.Bundle) error {
	if b == nil || b.Manifest == nil {
		return fmt.Errorf("cannot store nil bundle or bundle with nil manifest")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	filename := bundleFilename(b.Manifest.Version)
	path := filepath.Join(c.dir, filename)

	if err := bundle.SaveToFile(b, path); err != nil {
		return fmt.Errorf("saving bundle to cache: %w", err)
	}
	return nil
}

// Load reads a specific bundle version from the cache. If a verifier is
// configured, the bundle is verified before being returned.
func (c *DiskCache) Load(version int64) (*bundle.Bundle, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.loadLocked(version)
}

// loadLocked loads a bundle version while the mutex is already held.
func (c *DiskCache) loadLocked(version int64) (*bundle.Bundle, error) {
	filename := bundleFilename(version)
	path := filepath.Join(c.dir, filename)

	b, err := bundle.LoadFromFile(path)
	if err != nil {
		return nil, fmt.Errorf("loading bundle version %d: %w", version, err)
	}

	if c.verifier != nil {
		if err := c.verifier.Verify(b); err != nil {
			return nil, fmt.Errorf("verifying bundle version %d: %w", version, err)
		}
	}

	return b, nil
}

// Latest loads the most recent (highest version number) bundle from the cache.
// Returns an error if the cache is empty.
func (c *DiskCache) Latest() (*bundle.Bundle, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	versions, err := c.listLocked()
	if err != nil {
		return nil, err
	}
	if len(versions) == 0 {
		return nil, fmt.Errorf("no bundles in cache")
	}

	highest := versions[len(versions)-1]
	return c.loadLocked(highest)
}

// List returns a sorted (ascending) list of all cached bundle versions.
func (c *DiskCache) List() ([]int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.listLocked()
}

// listLocked scans the cache directory for bundle files and returns their
// versions in ascending order. The mutex must already be held.
func (c *DiskCache) listLocked() ([]int64, error) {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return nil, fmt.Errorf("reading cache directory: %w", err)
	}

	var versions []int64
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if v, ok := parseVersion(entry.Name()); ok {
			versions = append(versions, v)
		}
	}

	sort.Slice(versions, func(i, j int) bool {
		return versions[i] < versions[j]
	})

	return versions, nil
}

// Cleanup removes all but the newest N bundles from the cache, where N is the
// MaxBundles setting (default 3). Bundles are ordered by version number, and
// the oldest versions are removed first.
func (c *DiskCache) Cleanup() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	versions, err := c.listLocked()
	if err != nil {
		return err
	}

	if len(versions) <= c.maxBundles {
		return nil
	}

	// Remove the oldest versions beyond the limit.
	toRemove := versions[:len(versions)-c.maxBundles]
	for _, v := range toRemove {
		path := filepath.Join(c.dir, bundleFilename(v))
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("removing bundle version %d: %w", v, err)
		}
	}

	return nil
}
