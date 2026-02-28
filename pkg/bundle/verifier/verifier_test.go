package verifier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentshield/agentshield/pkg/bundle"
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

func buildTestBundle(t *testing.T, priv ed25519.PrivateKey, opts bundle.BuildOptions) *bundle.Bundle {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "test.yaml"), []byte(testPlaybookYAML), 0644); err != nil {
		t.Fatalf("writing test playbook: %v", err)
	}
	b, err := bundle.Build(dir, opts)
	if err != nil {
		t.Fatalf("building bundle: %v", err)
	}
	return b
}

func roundTrip(t *testing.T, b *bundle.Bundle) *bundle.Bundle {
	t.Helper()
	var buf bytes.Buffer
	if err := bundle.Save(b, &buf); err != nil {
		t.Fatalf("saving bundle: %v", err)
	}
	loaded, err := bundle.LoadFromBytes(buf.Bytes())
	if err != nil {
		t.Fatalf("loading bundle: %v", err)
	}
	return loaded
}

func TestVerify_ValidBundle(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b := buildTestBundle(t, priv, bundle.BuildOptions{
		BundleID:  "valid-test",
		Version:   1,
		SigningKey: priv,
		SignedBy:   bundle.HashBytes(pub),
	})
	b = roundTrip(t, b)

	v := New(pub)
	if err := v.Verify(b); err != nil {
		t.Fatalf("expected valid bundle, got: %v", err)
	}
}

func TestVerify_TamperedPlaybook(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b := buildTestBundle(t, priv, bundle.BuildOptions{
		BundleID:  "tampered-test",
		Version:   1,
		SigningKey: priv,
		SignedBy:   bundle.HashBytes(pub),
	})
	b = roundTrip(t, b)

	// Tamper with a playbook file.
	files := b.Files()
	for k := range files {
		files[k] = append(files[k], []byte("\n# tampered")...)
		break
	}

	v := New(pub)
	err := v.Verify(b)
	if err == nil {
		t.Fatal("expected error for tampered playbook")
	}
	if !IsVerificationError(err) {
		t.Errorf("expected VerificationError, got: %T", err)
	}
}

func TestVerify_WrongKey(t *testing.T) {
	_, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)

	b := buildTestBundle(t, priv1, bundle.BuildOptions{
		BundleID:  "wrong-key-test",
		Version:   1,
		SigningKey: priv1,
		SignedBy:   "signer-1",
	})
	b = roundTrip(t, b)

	v := New(pub2)
	err := v.Verify(b)
	if err == nil {
		t.Fatal("expected error for wrong key")
	}
	if !IsVerificationError(err) {
		t.Errorf("expected VerificationError, got: %T", err)
	}
}

func TestVerify_Expired(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	// Build with future expiry first.
	b := buildTestBundle(t, priv, bundle.BuildOptions{
		BundleID:  "expired-test",
		Version:   1,
		ExpiresAt: time.Now().Add(24 * time.Hour),
		SigningKey: priv,
		SignedBy:   bundle.HashBytes(pub),
	})
	b = roundTrip(t, b)

	// Verify at a time after expiry.
	v := New(pub)
	err := v.VerifyAt(b, time.Now().Add(48*time.Hour))
	if err == nil {
		t.Fatal("expected error for expired bundle")
	}
}

func TestVerify_ExpiredAllowed(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b := buildTestBundle(t, priv, bundle.BuildOptions{
		BundleID:  "expired-allowed-test",
		Version:   1,
		ExpiresAt: time.Now().Add(24 * time.Hour),
		SigningKey: priv,
		SignedBy:   bundle.HashBytes(pub),
	})
	b = roundTrip(t, b)

	v := New(pub, WithAllowExpired(true))
	// Even checking after expiry should pass with AllowExpired.
	if err := v.VerifyAt(b, time.Now().Add(48*time.Hour)); err != nil {
		t.Fatalf("expected expired bundle to pass with AllowExpired: %v", err)
	}
}

func TestVerify_Unsigned(t *testing.T) {
	b := buildTestBundle(t, nil, bundle.BuildOptions{
		BundleID: "unsigned-test",
		Version:  1,
	})
	b = roundTrip(t, b)

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	v := New(pub)
	err := v.Verify(b)
	if err == nil {
		t.Fatal("expected error for unsigned bundle")
	}
}

func TestVerify_UnsignedAllowed(t *testing.T) {
	b := buildTestBundle(t, nil, bundle.BuildOptions{
		BundleID: "unsigned-allowed-test",
		Version:  1,
	})
	b = roundTrip(t, b)

	v := New(nil, WithAllowUnsigned(true))
	if err := v.Verify(b); err != nil {
		t.Fatalf("expected unsigned bundle to pass with AllowUnsigned: %v", err)
	}
}

func TestVerify_FormatVersionTooNew(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b := buildTestBundle(t, priv, bundle.BuildOptions{
		BundleID:  "version-test",
		Version:   1,
		SigningKey: priv,
		SignedBy:   bundle.HashBytes(pub),
	})

	// Bump format version beyond what the verifier supports.
	b.Manifest.FormatVersion = 999

	// Re-sign after manifest change.
	payload, _ := b.Manifest.SigningPayload()
	b.Signature = ed25519.Sign(priv, payload)

	// Need to fix content hash too since we modified manifest after build.
	// Actually the format version is in the manifest, but the content hash
	// depends on files only, so it's still valid. But we changed the manifest,
	// so the signature payload changed. Let's round-trip to be safe.
	var buf bytes.Buffer
	bundle.Save(b, &buf)
	loaded, _ := bundle.LoadFromBytes(buf.Bytes())

	v := New(pub, WithMaxFormatVersion(1))
	err := v.Verify(loaded)
	if err == nil {
		t.Fatal("expected error for unsupported format version")
	}
}

func TestVerify_NilBundle(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	v := New(pub)
	if err := v.Verify(nil); err == nil {
		t.Fatal("expected error for nil bundle")
	}
}

func TestVerify_NilManifest(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	v := New(pub)
	b := &bundle.Bundle{}
	if err := v.Verify(b); err == nil {
		t.Fatal("expected error for nil manifest")
	}
}

func TestVerifyAt_NotExpiredYet(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	future := time.Now().Add(24 * time.Hour)
	b := buildTestBundle(t, priv, bundle.BuildOptions{
		BundleID:  "future-test",
		Version:   1,
		ExpiresAt: future,
		SigningKey: priv,
		SignedBy:   bundle.HashBytes(pub),
	})
	b = roundTrip(t, b)

	v := New(pub)
	// Check at a time before expiry.
	if err := v.VerifyAt(b, time.Now()); err != nil {
		t.Fatalf("expected bundle to be valid before expiry: %v", err)
	}

	// Check at a time after expiry.
	err := v.VerifyAt(b, future.Add(time.Hour))
	if err == nil {
		t.Fatal("expected error when checking after expiry")
	}
}

func TestIsVerificationError(t *testing.T) {
	ve := &VerificationError{Reason: "test"}
	if !IsVerificationError(ve) {
		t.Error("expected IsVerificationError to return true")
	}
	if IsVerificationError(nil) {
		t.Error("expected IsVerificationError to return false for nil")
	}
}
