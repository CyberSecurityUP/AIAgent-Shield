// Package bundle implements the AgentShield policy bundle format — a signed,
// versioned archive of playbooks that can be distributed, cached, and verified.
package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// FormatVersion is the current bundle format version.
const FormatVersion = 1

// Manifest describes a bundle's metadata. It is stored as manifest.json
// inside the bundle archive and is included in signature computation.
type Manifest struct {
	// FormatVersion is the bundle format version (currently 1).
	FormatVersion int `json:"format_version"`

	// BundleID is a unique identifier for this bundle.
	BundleID string `json:"bundle_id"`

	// TenantID identifies the tenant this bundle was built for.
	// Empty means a shared/default bundle.
	TenantID string `json:"tenant_id,omitempty"`

	// Version is a monotonically increasing bundle version.
	Version int64 `json:"version"`

	// CreatedAt is when the bundle was built.
	CreatedAt time.Time `json:"created_at"`

	// ExpiresAt is when the bundle expires. Zero means no expiry.
	ExpiresAt time.Time `json:"expires_at,omitempty"`

	// ContentHash is the SHA-256 hex digest of the sorted, concatenated
	// playbook content hashes (a Merkle-like root).
	ContentHash string `json:"content_hash"`

	// SignedBy identifies the signing key (public key fingerprint).
	SignedBy string `json:"signed_by"`

	// MinSDKVersion is the minimum SDK version required to load this bundle.
	// Empty means compatible with all versions.
	MinSDKVersion string `json:"min_sdk_version,omitempty"`

	// PlaybookCount is the number of playbooks in the bundle.
	PlaybookCount int `json:"playbook_count"`

	// Files maps relative paths to their individual SHA-256 hex digests.
	Files map[string]string `json:"files"`
}

// MarshalJSON returns the JSON encoding of the manifest.
func (m *Manifest) MarshalJSON() ([]byte, error) {
	type Alias Manifest
	return json.Marshal((*Alias)(m))
}

// Validate checks that the manifest has all required fields and is internally consistent.
func (m *Manifest) Validate() error {
	var errs []string

	if m.FormatVersion < 1 {
		errs = append(errs, "format_version must be >= 1")
	}
	if m.BundleID == "" {
		errs = append(errs, "bundle_id is required")
	}
	if m.Version < 1 {
		errs = append(errs, "version must be >= 1")
	}
	if m.CreatedAt.IsZero() {
		errs = append(errs, "created_at is required")
	}
	if m.ContentHash == "" {
		errs = append(errs, "content_hash is required")
	}
	if m.PlaybookCount < 0 {
		errs = append(errs, "playbook_count must be >= 0")
	}
	if m.PlaybookCount > 0 && len(m.Files) == 0 {
		errs = append(errs, "files map required when playbook_count > 0")
	}
	if !m.ExpiresAt.IsZero() && m.ExpiresAt.Before(m.CreatedAt) {
		errs = append(errs, "expires_at must be after created_at")
	}

	if len(errs) > 0 {
		return fmt.Errorf("manifest validation failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

// IsExpired returns true if the manifest has an expiry time and it has passed.
func (m *Manifest) IsExpired(now time.Time) bool {
	if m.ExpiresAt.IsZero() {
		return false
	}
	return now.After(m.ExpiresAt)
}

// ComputeContentHash computes the content hash from individual file hashes.
// Files are sorted by path to ensure deterministic output.
func ComputeContentHash(files map[string]string) string {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	h := sha256.New()
	for _, p := range paths {
		h.Write([]byte(p))
		h.Write([]byte(":"))
		h.Write([]byte(files[p]))
		h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// HashBytes returns the SHA-256 hex digest of data.
func HashBytes(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// ParseManifest parses a JSON-encoded manifest.
func ParseManifest(data []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parsing manifest: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// SigningPayload returns the canonical bytes used for signature computation.
// It is the SHA-256 of the manifest JSON concatenated with the content hash.
func (m *Manifest) SigningPayload() ([]byte, error) {
	data, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshaling manifest for signing: %w", err)
	}
	h := sha256.Sum256(data)
	return h[:], nil
}

// ValidateContentHash verifies that the manifest's ContentHash matches
// the hash computed from the Files map.
func (m *Manifest) ValidateContentHash() error {
	if len(m.Files) == 0 && m.ContentHash == "" {
		return nil
	}
	computed := ComputeContentHash(m.Files)
	if computed != m.ContentHash {
		return errors.New("content hash mismatch: bundle may be tampered")
	}
	return nil
}
