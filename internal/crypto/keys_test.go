package crypto

import (
	"crypto/ed25519"
	"testing"
)

func TestGenerateKeyPair(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Errorf("public key length = %d, want %d", len(pub), ed25519.PublicKeySize)
	}
	if len(priv) != ed25519.PrivateKeySize {
		t.Errorf("private key length = %d, want %d", len(priv), ed25519.PrivateKeySize)
	}

	// Keys should be unique.
	pub2, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("second GenerateKeyPair() error = %v", err)
	}
	if pub.Equal(pub2) {
		t.Error("two generated key pairs should not have the same public key")
	}
}

func TestSignAndVerify(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}

	message := []byte("hello, agentshield")
	sig := SignMessage(priv, message)

	if len(sig) != ed25519.SignatureSize {
		t.Errorf("signature length = %d, want %d", len(sig), ed25519.SignatureSize)
	}

	if !VerifySignature(pub, message, sig) {
		t.Error("VerifySignature() returned false for valid signature")
	}
}

func TestVerifyRejectsTamperedMessage(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}

	message := []byte("original message")
	sig := SignMessage(priv, message)

	tampered := []byte("tampered message")
	if VerifySignature(pub, tampered, sig) {
		t.Error("VerifySignature() should reject signature for tampered message")
	}
}

func TestVerifyRejectsWrongKey(t *testing.T) {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}
	pub2, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("second GenerateKeyPair() error = %v", err)
	}

	message := []byte("test message")
	sig := SignMessage(priv, message)

	if VerifySignature(pub2, message, sig) {
		t.Error("VerifySignature() should reject signature from different key")
	}
}

func TestEncodeDecodePublicKey(t *testing.T) {
	pub, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}

	encoded := EncodePublicKey(pub)
	if encoded == "" {
		t.Fatal("EncodePublicKey() returned empty string")
	}

	decoded, err := DecodePublicKey(encoded)
	if err != nil {
		t.Fatalf("DecodePublicKey() error = %v", err)
	}

	if !pub.Equal(decoded) {
		t.Error("round-trip public key does not match original")
	}
}

func TestDecodePublicKeyInvalidBase64(t *testing.T) {
	_, err := DecodePublicKey("not-valid-base64!!!")
	if err == nil {
		t.Error("DecodePublicKey() should return error for invalid base64")
	}
}

func TestDecodePublicKeyWrongLength(t *testing.T) {
	_, err := DecodePublicKey("AAAA") // too short
	if err == nil {
		t.Error("DecodePublicKey() should return error for wrong key length")
	}
}

func TestEncodeDecodePrivateKey(t *testing.T) {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}

	encoded := EncodePrivateKey(priv)
	if encoded == "" {
		t.Fatal("EncodePrivateKey() returned empty string")
	}

	decoded, err := DecodePrivateKey(encoded)
	if err != nil {
		t.Fatalf("DecodePrivateKey() error = %v", err)
	}

	if !priv.Equal(decoded) {
		t.Error("round-trip private key does not match original")
	}
}

func TestDecodePrivateKeyInvalidBase64(t *testing.T) {
	_, err := DecodePrivateKey("not-valid-base64!!!")
	if err == nil {
		t.Error("DecodePrivateKey() should return error for invalid base64")
	}
}

func TestDecodePrivateKeyWrongLength(t *testing.T) {
	_, err := DecodePrivateKey("AAAA") // too short
	if err == nil {
		t.Error("DecodePrivateKey() should return error for wrong key length")
	}
}

func TestSignVerifyWithEncodedKeys(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}

	// Encode keys.
	pubEnc := EncodePublicKey(pub)
	privEnc := EncodePrivateKey(priv)

	// Decode keys.
	pubDec, err := DecodePublicKey(pubEnc)
	if err != nil {
		t.Fatalf("DecodePublicKey() error = %v", err)
	}
	privDec, err := DecodePrivateKey(privEnc)
	if err != nil {
		t.Fatalf("DecodePrivateKey() error = %v", err)
	}

	// Sign with decoded key and verify with decoded key.
	msg := []byte("round trip test")
	sig := SignMessage(privDec, msg)
	if !VerifySignature(pubDec, msg, sig) {
		t.Error("signature verification failed after key round-trip")
	}
}
