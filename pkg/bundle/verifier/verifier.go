// Package verifier provides Ed25519 signature verification for AgentShield bundles.
// It checks: signature validity, content hash integrity, expiry, and format version.
package verifier

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/agentshield/agentshield/pkg/bundle"
)

// Verifier validates bundle signatures and integrity.
type Verifier struct {
	publicKey     ed25519.PublicKey
	maxFormatVer  int
	sdkVersion    string
	allowExpired  bool
	allowUnsigned bool
}

// Option configures a Verifier.
type Option func(*Verifier)

// WithMaxFormatVersion sets the maximum bundle format version the SDK supports.
func WithMaxFormatVersion(v int) Option {
	return func(ver *Verifier) { ver.maxFormatVer = v }
}

// WithSDKVersion sets the current SDK version for minimum version checks.
func WithSDKVersion(v string) Option {
	return func(ver *Verifier) { ver.sdkVersion = v }
}

// WithAllowExpired permits loading expired bundles (for testing/fallback).
func WithAllowExpired(allow bool) Option {
	return func(ver *Verifier) { ver.allowExpired = allow }
}

// WithAllowUnsigned permits loading unsigned bundles (for development only).
func WithAllowUnsigned(allow bool) Option {
	return func(ver *Verifier) { ver.allowUnsigned = allow }
}

// New creates a Verifier with the given Ed25519 public key and options.
func New(publicKey ed25519.PublicKey, opts ...Option) *Verifier {
	v := &Verifier{
		publicKey:    publicKey,
		maxFormatVer: bundle.FormatVersion,
	}
	for _, o := range opts {
		o(v)
	}
	return v
}

// VerificationError contains details about why verification failed.
type VerificationError struct {
	Reason string
	Err    error
}

func (e *VerificationError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("bundle verification failed: %s: %v", e.Reason, e.Err)
	}
	return fmt.Sprintf("bundle verification failed: %s", e.Reason)
}

func (e *VerificationError) Unwrap() error {
	return e.Err
}

// Verify performs full verification of a loaded bundle:
//  1. Signature (Ed25519)
//  2. Content hash (SHA-256 Merkle)
//  3. Format version compatibility
//  4. Expiry check
//  5. Individual file integrity
func (v *Verifier) Verify(b *bundle.Bundle) error {
	return v.VerifyAt(b, time.Now())
}

// VerifyAt performs verification at a specific point in time (for testing).
func (v *Verifier) VerifyAt(b *bundle.Bundle, now time.Time) error {
	if b == nil {
		return &VerificationError{Reason: "nil bundle"}
	}
	if b.Manifest == nil {
		return &VerificationError{Reason: "nil manifest"}
	}

	// 1. Verify signature.
	if err := v.verifySignature(b); err != nil {
		return err
	}

	// 2. Verify content hash.
	if err := v.verifyContentHash(b); err != nil {
		return err
	}

	// 3. Verify format version.
	if b.Manifest.FormatVersion > v.maxFormatVer {
		return &VerificationError{
			Reason: fmt.Sprintf("bundle format version %d exceeds max supported %d",
				b.Manifest.FormatVersion, v.maxFormatVer),
		}
	}

	// 4. Check expiry.
	if !v.allowExpired && b.Manifest.IsExpired(now) {
		return &VerificationError{
			Reason: fmt.Sprintf("bundle expired at %s", b.Manifest.ExpiresAt.Format(time.RFC3339)),
		}
	}

	// 5. Verify individual file integrity.
	if err := v.verifyFileIntegrity(b); err != nil {
		return err
	}

	return nil
}

func (v *Verifier) verifySignature(b *bundle.Bundle) error {
	if len(b.Signature) == 0 {
		if v.allowUnsigned {
			return nil
		}
		return &VerificationError{Reason: "bundle is not signed"}
	}

	if v.publicKey == nil {
		return &VerificationError{Reason: "no public key configured for verification"}
	}

	payload, err := b.Manifest.SigningPayload()
	if err != nil {
		return &VerificationError{Reason: "computing signing payload", Err: err}
	}

	if !ed25519.Verify(v.publicKey, payload, b.Signature) {
		return &VerificationError{Reason: "signature verification failed: invalid signature"}
	}

	return nil
}

func (v *Verifier) verifyContentHash(b *bundle.Bundle) error {
	if err := b.Manifest.ValidateContentHash(); err != nil {
		return &VerificationError{Reason: "content hash mismatch", Err: err}
	}
	return nil
}

func (v *Verifier) verifyFileIntegrity(b *bundle.Bundle) error {
	files := b.Files()
	for path, expectedHash := range b.Manifest.Files {
		data, ok := files[path]
		if !ok {
			return &VerificationError{
				Reason: fmt.Sprintf("missing file %s listed in manifest", path),
			}
		}
		actualHash := bundle.HashBytes(data)
		if actualHash != expectedHash {
			return &VerificationError{
				Reason: fmt.Sprintf("file %s hash mismatch: expected %s, got %s",
					path, expectedHash, actualHash),
			}
		}
	}
	return nil
}

// IsVerificationError returns true if the error is a VerificationError.
func IsVerificationError(err error) bool {
	var ve *VerificationError
	return errors.As(err, &ve)
}
