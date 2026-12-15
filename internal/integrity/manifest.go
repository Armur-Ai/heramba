package integrity

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash"
	"sort"
	"time"
)

// ManifestSchema is the baseline-manifest wire version. Bump it only on an
// incompatible change so an older reader can reject a newer manifest rather than
// misread it.
const ManifestSchema = 1

// Entry is one line of a baseline manifest: the cryptographic fingerprint of a
// protected state at baseline time. It records the hash, not the content, so a
// manifest can be stored and shared without leaking the watched bytes.
type Entry struct {
	Category Category `json:"category"`
	Key      string   `json:"key"`
	Hash     string   `json:"hash"` // hex SHA-256 over domain-separated (category,key,content)
	Size     int      `json:"size"` // content length in bytes, for human-readable drift detail
}

// Ref returns the stable identity this entry fingerprints.
func (e Entry) Ref() Ref { return Ref{Category: e.Category, Key: e.Key} }

// Manifest is a baseline: the set of fingerprints that define "known-good" at a
// version. It is signed (see Signer) so tamper with any field — a swapped hash,
// an added or removed entry — is detectable without consulting the originals.
type Manifest struct {
	Schema    int       `json:"schema"`
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	Entries   []Entry   `json:"entries"`
	Signature string    `json:"signature,omitempty"` // hex HMAC-SHA256 over the canonical form
}

// HashContent returns the hex SHA-256 fingerprint of a protected state. The
// category and key are folded into the hash with explicit length prefixes
// (domain separation), so no two distinct (category,key,content) triples can
// collide by concatenation ambiguity.
func HashContent(cat Category, key string, content []byte) string {
	h := sha256.New()
	writeField(h, []byte(cat))
	writeField(h, []byte(key))
	writeField(h, content)
	return hex.EncodeToString(h.Sum(nil))
}

func writeField(h hash.Hash, b []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(b)))
	_, _ = h.Write(n[:])
	_, _ = h.Write(b)
}

// BuildManifest fingerprints the given protected states into an unsigned
// manifest at the given version. Entries are sorted deterministically (category
// then key) so the same states always produce byte-identical manifests. Every
// state is validated first, and a duplicate Ref is rejected: a baseline with two
// fingerprints for the same item would be ambiguous. Sign the result before use.
func BuildManifest(version int, now time.Time, states []ProtectedState) (Manifest, error) {
	entries := make([]Entry, 0, len(states))
	seen := make(map[Ref]struct{}, len(states))
	for _, s := range states {
		if err := s.Validate(); err != nil {
			return Manifest{}, err
		}
		ref := s.Ref()
		if _, dup := seen[ref]; dup {
			return Manifest{}, invalidState("duplicate protected state %q", ref)
		}
		seen[ref] = struct{}{}
		entries = append(entries, Entry{
			Category: s.Category,
			Key:      s.Key,
			Hash:     HashContent(s.Category, s.Key, s.Content),
			Size:     len(s.Content),
		})
	}
	sortEntries(entries)
	return Manifest{
		Schema:    ManifestSchema,
		Version:   version,
		CreatedAt: now.UTC(),
		Entries:   entries,
	}, nil
}

func sortEntries(entries []Entry) {
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].Category != entries[j].Category {
			return entries[i].Category < entries[j].Category
		}
		return entries[i].Key < entries[j].Key
	})
}

// index maps each entry's Ref to the entry for O(1) comparison lookups.
func (m Manifest) index() map[Ref]Entry {
	idx := make(map[Ref]Entry, len(m.Entries))
	for _, e := range m.Entries {
		idx[e.Ref()] = e
	}
	return idx
}

// canonicalBytes returns the deterministic byte form of the manifest used for
// signing and verification: the manifest with its signature field cleared,
// marshalled with entries already in sorted order. Struct-field order in
// encoding/json is stable, so the output is reproducible across processes.
func (m Manifest) canonicalBytes() ([]byte, error) {
	c := m
	c.Signature = ""
	c.Entries = append([]Entry(nil), m.Entries...)
	sortEntries(c.Entries)
	return json.Marshal(c)
}
