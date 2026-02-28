package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/agentshield/agentshield/pkg/playbook"
)

// Bundle is a signed, versioned collection of playbooks ready for distribution.
type Bundle struct {
	Manifest  *Manifest
	Playbooks []*playbook.Playbook
	Signature []byte

	// Raw file contents indexed by relative path (for verification).
	files map[string][]byte
}

// BuildOptions configures how a bundle is built.
type BuildOptions struct {
	BundleID      string
	TenantID      string
	Version       int64
	ExpiresAt     time.Time
	MinSDKVersion string
	SigningKey     ed25519.PrivateKey
	SignedBy      string // public key fingerprint
}

// Build creates a new bundle from a directory of YAML playbook files and signs it.
func Build(playbooksDir string, opts BuildOptions) (*Bundle, error) {
	entries, err := os.ReadDir(playbooksDir)
	if err != nil {
		return nil, fmt.Errorf("reading playbooks dir: %w", err)
	}

	b := &Bundle{
		files: make(map[string][]byte),
	}
	fileHashes := make(map[string]string)

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}

		path := filepath.Join(playbooksDir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", name, err)
		}

		pb, err := playbook.ParseYAML(data)
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %w", name, err)
		}

		relPath := "playbooks/" + name
		b.Playbooks = append(b.Playbooks, pb)
		b.files[relPath] = data
		fileHashes[relPath] = HashBytes(data)
	}

	if len(b.Playbooks) == 0 {
		return nil, fmt.Errorf("no playbook files found in %s", playbooksDir)
	}

	// Build manifest.
	now := time.Now().UTC()
	b.Manifest = &Manifest{
		FormatVersion: FormatVersion,
		BundleID:      opts.BundleID,
		TenantID:      opts.TenantID,
		Version:       opts.Version,
		CreatedAt:     now,
		ExpiresAt:     opts.ExpiresAt,
		ContentHash:   ComputeContentHash(fileHashes),
		SignedBy:      opts.SignedBy,
		MinSDKVersion: opts.MinSDKVersion,
		PlaybookCount: len(b.Playbooks),
		Files:         fileHashes,
	}

	if err := b.Manifest.Validate(); err != nil {
		return nil, fmt.Errorf("manifest validation: %w", err)
	}

	// Sign the bundle.
	if opts.SigningKey != nil {
		payload, err := b.Manifest.SigningPayload()
		if err != nil {
			return nil, fmt.Errorf("computing signing payload: %w", err)
		}
		b.Signature = ed25519.Sign(opts.SigningKey, payload)
	}

	return b, nil
}

// BuildFromPlaybooks creates a bundle from pre-parsed playbooks and their raw YAML bytes.
func BuildFromPlaybooks(playbooks []*playbook.Playbook, rawFiles map[string][]byte, opts BuildOptions) (*Bundle, error) {
	if len(playbooks) == 0 {
		return nil, fmt.Errorf("no playbooks provided")
	}

	b := &Bundle{
		Playbooks: playbooks,
		files:     make(map[string][]byte),
	}
	fileHashes := make(map[string]string)

	for path, data := range rawFiles {
		b.files[path] = data
		fileHashes[path] = HashBytes(data)
	}

	now := time.Now().UTC()
	b.Manifest = &Manifest{
		FormatVersion: FormatVersion,
		BundleID:      opts.BundleID,
		TenantID:      opts.TenantID,
		Version:       opts.Version,
		CreatedAt:     now,
		ExpiresAt:     opts.ExpiresAt,
		ContentHash:   ComputeContentHash(fileHashes),
		SignedBy:      opts.SignedBy,
		MinSDKVersion: opts.MinSDKVersion,
		PlaybookCount: len(playbooks),
		Files:         fileHashes,
	}

	if err := b.Manifest.Validate(); err != nil {
		return nil, fmt.Errorf("manifest validation: %w", err)
	}

	if opts.SigningKey != nil {
		payload, err := b.Manifest.SigningPayload()
		if err != nil {
			return nil, fmt.Errorf("computing signing payload: %w", err)
		}
		b.Signature = ed25519.Sign(opts.SigningKey, payload)
	}

	return b, nil
}

// Save writes the bundle as a tar.gz archive to the given writer.
//
// Archive layout:
//
//	manifest.json
//	signature.sig
//	playbooks/*.yaml
func Save(b *Bundle, w io.Writer) error {
	gw := gzip.NewWriter(w)
	defer gw.Close()

	tw := tar.NewWriter(gw)
	defer tw.Close()

	// Write manifest.json.
	manifestData, err := json.MarshalIndent(b.Manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling manifest: %w", err)
	}
	if err := writeTarEntry(tw, "manifest.json", manifestData); err != nil {
		return err
	}

	// Write signature.sig.
	if len(b.Signature) > 0 {
		if err := writeTarEntry(tw, "signature.sig", b.Signature); err != nil {
			return err
		}
	}

	// Write playbook files.
	for path, data := range b.files {
		if err := writeTarEntry(tw, path, data); err != nil {
			return err
		}
	}

	return nil
}

// SaveToFile writes the bundle as a tar.gz file at the given path.
func SaveToFile(b *Bundle, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("creating bundle file: %w", err)
	}
	defer f.Close()
	return Save(b, f)
}

// Load reads a bundle from a tar.gz archive.
// It does NOT verify the signature — use the verifier package for that.
func Load(r io.Reader) (*Bundle, error) {
	gr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("opening gzip: %w", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	b := &Bundle{
		files: make(map[string][]byte),
	}

	var manifestData []byte

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading tar entry: %w", err)
		}

		// Guard against zip-slip / path traversal.
		clean := filepath.Clean(hdr.Name)
		if strings.Contains(clean, "..") {
			return nil, fmt.Errorf("invalid path in bundle: %s", hdr.Name)
		}

		data, err := io.ReadAll(io.LimitReader(tr, 10<<20)) // 10MB max per file
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", hdr.Name, err)
		}

		switch {
		case hdr.Name == "manifest.json":
			manifestData = data
		case hdr.Name == "signature.sig":
			b.Signature = data
		case strings.HasPrefix(hdr.Name, "playbooks/") &&
			(strings.HasSuffix(hdr.Name, ".yaml") || strings.HasSuffix(hdr.Name, ".yml")):
			b.files[hdr.Name] = data
		}
	}

	if manifestData == nil {
		return nil, fmt.Errorf("bundle missing manifest.json")
	}

	// Parse manifest (validates it).
	manifest, err := ParseManifest(manifestData)
	if err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}
	b.Manifest = manifest

	// Parse playbooks.
	for path, data := range b.files {
		pb, err := playbook.ParseYAML(data)
		if err != nil {
			return nil, fmt.Errorf("parsing playbook %s: %w", path, err)
		}
		b.Playbooks = append(b.Playbooks, pb)
	}

	return b, nil
}

// LoadFromFile reads a bundle from a tar.gz file at the given path.
func LoadFromFile(path string) (*Bundle, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening bundle file: %w", err)
	}
	defer f.Close()
	return Load(f)
}

// LoadFromBytes reads a bundle from in-memory bytes.
func LoadFromBytes(data []byte) (*Bundle, error) {
	return Load(bytes.NewReader(data))
}

// Files returns the raw file contents of the bundle.
func (b *Bundle) Files() map[string][]byte {
	return b.files
}

// writeTarEntry writes a single file entry to a tar writer.
func writeTarEntry(tw *tar.Writer, name string, data []byte) error {
	hdr := &tar.Header{
		Name:    name,
		Size:    int64(len(data)),
		Mode:    0644,
		ModTime: time.Now(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("writing tar header for %s: %w", name, err)
	}
	if _, err := tw.Write(data); err != nil {
		return fmt.Errorf("writing tar data for %s: %w", name, err)
	}
	return nil
}
