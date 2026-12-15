package integrity

import (
	"testing"
)

func signedSample(t *testing.T) (*Signer, Manifest) {
	t.Helper()
	signer, err := NewSigner([]byte("baseline-secret-key"))
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	m, err := BuildManifest(1, testTime, []ProtectedState{
		sampleState(CategoryAppConfig, "a", "1"),
		sampleState(CategorySecurityPolicy, "egress", "deny"),
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	signed, err := signer.Sign(m)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return signer, signed
}

func TestSignVerifyRoundTrip(t *testing.T) {
	signer, signed := signedSample(t)
	if signed.Signature == "" {
		t.Fatal("signed manifest has no signature")
	}
	if err := signer.Verify(signed); err != nil {
		t.Fatalf("round-trip verify failed: %v", err)
	}
}

func TestVerifyDetectsTamper(t *testing.T) {
	signer, signed := signedSample(t)

	// Tamper with an entry hash (the attack a baseline must catch).
	t.Run("swapped hash", func(t *testing.T) {
		bad := cloneManifest(signed)
		bad.Entries[0].Hash = "deadbeef"
		if err := signer.Verify(bad); err != ErrBadSignature {
			t.Fatalf("tampered hash should fail, got %v", err)
		}
	})
	// Add an entry not covered by the signature.
	t.Run("added entry", func(t *testing.T) {
		bad := cloneManifest(signed)
		bad.Entries = append(bad.Entries, Entry{Category: CategoryAppConfig, Key: "x", Hash: "00"})
		if err := signer.Verify(bad); err != ErrBadSignature {
			t.Fatalf("added entry should fail, got %v", err)
		}
	})
	// Remove an entry.
	t.Run("removed entry", func(t *testing.T) {
		bad := cloneManifest(signed)
		bad.Entries = bad.Entries[:1]
		if err := signer.Verify(bad); err != ErrBadSignature {
			t.Fatalf("removed entry should fail, got %v", err)
		}
	})
	// Bump the version.
	t.Run("version bump", func(t *testing.T) {
		bad := cloneManifest(signed)
		bad.Version = 99
		if err := signer.Verify(bad); err != ErrBadSignature {
			t.Fatalf("version change should fail, got %v", err)
		}
	})
}

func TestVerifyRejectsUnsignedAndWrongKey(t *testing.T) {
	_, signed := signedSample(t)

	unsigned := cloneManifest(signed)
	unsigned.Signature = ""
	s2, _ := NewSigner([]byte("baseline-secret-key"))
	if err := s2.Verify(unsigned); err != ErrUnsigned {
		t.Fatalf("unsigned manifest should be ErrUnsigned, got %v", err)
	}

	other, _ := NewSigner([]byte("a-different-key"))
	if err := other.Verify(signed); err != ErrBadSignature {
		t.Fatalf("wrong key should fail, got %v", err)
	}
}

func TestSignerKeyGuards(t *testing.T) {
	if _, err := NewSigner(nil); err != ErrNoKey {
		t.Fatalf("empty key should be ErrNoKey, got %v", err)
	}
	if _, err := NewRandomSigner(); err != nil {
		t.Fatalf("random signer: %v", err)
	}
}

func cloneManifest(m Manifest) Manifest {
	c := m
	c.Entries = append([]Entry(nil), m.Entries...)
	return c
}
