// Package distribution handles building, signing, storing, and serving policy bundles
// for SDK consumption in the AgentShield control plane.
package distribution

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/agentshield/agentshield/pkg/bundle"
	"github.com/agentshield/agentshield/pkg/playbook"
)

// Config holds configuration for the Distributor.
type Config struct {
	// SigningKey is the Ed25519 private key used to sign bundles.
	SigningKey ed25519.PrivateKey

	// PublicKeyFingerprint identifies the signing key in manifests.
	PublicKeyFingerprint string

	// StorageDir is the directory where built bundles are stored.
	StorageDir string
}

// Distributor builds signed policy bundles and manages their storage for SDK distribution.
type Distributor struct {
	cfg Config
	mu  sync.RWMutex
}

// New creates a new Distributor with the given configuration.
func New(cfg Config) *Distributor {
	return &Distributor{cfg: cfg}
}

// BuildBundle creates a signed bundle from the given playbooks for a specific tenant.
// The version should be a monotonically increasing integer.
func (d *Distributor) BuildBundle(tenantID string, playbooks []*playbook.Playbook, version int64) (*bundle.Bundle, error) {
	if len(playbooks) == 0 {
		return nil, fmt.Errorf("no playbooks provided for bundle")
	}

	// Generate a bundle ID.
	bundleID, err := generateBundleID()
	if err != nil {
		return nil, fmt.Errorf("generating bundle ID: %w", err)
	}

	// Serialize playbooks to YAML-like JSON for bundle file contents.
	// Since we have pre-parsed playbooks, we encode them as JSON files within the bundle.
	rawFiles := make(map[string][]byte)
	for i, pb := range playbooks {
		data, err := json.Marshal(pb)
		if err != nil {
			return nil, fmt.Errorf("marshaling playbook %q: %w", pb.ID, err)
		}
		// Use playbook ID as the filename, falling back to index-based naming.
		name := pb.ID
		if name == "" {
			name = fmt.Sprintf("playbook-%d", i)
		}
		rawFiles["playbooks/"+name+".yaml"] = data
	}

	opts := bundle.BuildOptions{
		BundleID:  bundleID,
		TenantID:  tenantID,
		Version:   version,
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		SigningKey: d.cfg.SigningKey,
		SignedBy:   d.cfg.PublicKeyFingerprint,
	}

	b, err := bundle.BuildFromPlaybooks(playbooks, rawFiles, opts)
	if err != nil {
		return nil, fmt.Errorf("building bundle: %w", err)
	}

	return b, nil
}

// StoreBundle saves a bundle to the storage directory and returns the file path.
func (d *Distributor) StoreBundle(b *bundle.Bundle) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.cfg.StorageDir == "" {
		return "", fmt.Errorf("storage directory not configured")
	}

	// Ensure tenant directory exists.
	tenantDir := filepath.Join(d.cfg.StorageDir, b.Manifest.TenantID)
	if err := os.MkdirAll(tenantDir, 0755); err != nil {
		return "", fmt.Errorf("creating tenant storage dir: %w", err)
	}

	// Use version-based filename.
	filename := fmt.Sprintf("bundle-v%d.tar.gz", b.Manifest.Version)
	filePath := filepath.Join(tenantDir, filename)

	if err := bundle.SaveToFile(b, filePath); err != nil {
		return "", fmt.Errorf("saving bundle: %w", err)
	}

	return filePath, nil
}

// LatestBundle loads the most recent bundle for the given tenant from the storage directory.
func (d *Distributor) LatestBundle(tenantID string) (*bundle.Bundle, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if d.cfg.StorageDir == "" {
		return nil, fmt.Errorf("storage directory not configured")
	}

	tenantDir := filepath.Join(d.cfg.StorageDir, tenantID)
	entries, err := os.ReadDir(tenantDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("no bundles found for tenant %s", tenantID)
		}
		return nil, fmt.Errorf("reading tenant bundle dir: %w", err)
	}

	// Filter to bundle files and sort by name to find the latest version.
	var bundleFiles []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasPrefix(e.Name(), "bundle-v") && strings.HasSuffix(e.Name(), ".tar.gz") {
			bundleFiles = append(bundleFiles, e.Name())
		}
	}

	if len(bundleFiles) == 0 {
		return nil, fmt.Errorf("no bundles found for tenant %s", tenantID)
	}

	// Sort lexicographically; since filenames are "bundle-vN.tar.gz",
	// we need to sort by version number. For robustness, sort by name descending.
	sort.Strings(bundleFiles)
	latest := bundleFiles[len(bundleFiles)-1]

	latestPath := filepath.Join(tenantDir, latest)
	b, err := bundle.LoadFromFile(latestPath)
	if err != nil {
		return nil, fmt.Errorf("loading latest bundle: %w", err)
	}

	return b, nil
}

// generateBundleID creates a unique bundle identifier.
func generateBundleID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("bnd-%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
