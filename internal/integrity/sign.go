package integrity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// Signing reuses the proven HMAC-SHA256 pattern from internal/tripwire: a single
// secret key authenticates a manifest, with no per-manifest state and no
// database. A baseline is therefore a self-describing, verifiable artifact — a
// tampered manifest fails Verify without consulting the original state.
//
// This proves integrity of the *record*, not truth of the world (invariant 10):
// a valid signature means "this baseline is the one we sealed", not "this state
// is good".

var (
	// ErrNoKey means a Signer was constructed without a signing key.
	ErrNoKey = errors.New("integrity: empty signing key")
	// ErrUnsigned means a manifest carried no signature when one was required.
	ErrUnsigned = errors.New("integrity: manifest is unsigned")
	// ErrBadSignature means the HMAC did not authenticate: a forged or tampered
	// manifest, or one signed with a different key.
	ErrBadSignature = errors.New("integrity: signature mismatch")
	// ErrWrongSchema means the manifest schema is not the one this binary signs.
	ErrWrongSchema = errors.New("integrity: unexpected manifest schema")
)

// Signer seals and verifies baseline manifests under one secret key. It holds no
// per-manifest state, so it is cheap and safe for concurrent use.
type Signer struct {
	key []byte
}

// NewSigner returns a Signer over a copy of the given secret key. The key must
// be non-empty; keep it secret and stable so baselines sealed across restarts
// stay verifiable.
func NewSigner(key []byte) (*Signer, error) {
	if len(key) == 0 {
		return nil, ErrNoKey
	}
	k := make([]byte, len(key))
	copy(k, key)
	return &Signer{key: k}, nil
}

// NewRandomSigner returns a Signer over a fresh 256-bit random key, for
// ephemeral per-process baselines (and tests).
func NewRandomSigner() (*Signer, error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return nil, err
	}
	return &Signer{key: k[:]}, nil
}

// Sign returns a copy of m with its Signature set to the HMAC over the
// manifest's canonical form. It refuses a manifest with an unexpected schema so
// a version mismatch cannot be silently signed.
func (s *Signer) Sign(m Manifest) (Manifest, error) {
	if m.Schema != ManifestSchema {
		return Manifest{}, ErrWrongSchema
	}
	m.Signature = ""
	canon, err := m.canonicalBytes()
	if err != nil {
		return Manifest{}, err
	}
	m.Signature = hex.EncodeToString(s.mac(canon))
	return m, nil
}

// Verify authenticates a signed manifest. It returns ErrUnsigned for a missing
// signature, ErrBadSignature for a forged or tampered one, and nil only when the
// signature matches the manifest's current contents exactly.
func (s *Signer) Verify(m Manifest) error {
	if m.Schema != ManifestSchema {
		return ErrWrongSchema
	}
	if m.Signature == "" {
		return ErrUnsigned
	}
	want, err := hex.DecodeString(m.Signature)
	if err != nil {
		return ErrBadSignature
	}
	m.Signature = ""
	canon, err := m.canonicalBytes()
	if err != nil {
		return err
	}
	if !hmac.Equal(want, s.mac(canon)) {
		return ErrBadSignature
	}
	return nil
}

func (s *Signer) mac(payload []byte) []byte {
	h := hmac.New(sha256.New, s.key)
	_, _ = h.Write(payload)
	return h.Sum(nil)
}
