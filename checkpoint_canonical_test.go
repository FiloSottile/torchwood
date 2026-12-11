package torchwood_test

import (
	"bytes"
	"encoding/base64"
	"testing"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
)

// nonCanonicalHashLine returns a base64 encoding of hash that differs from
// the canonical encoding only in the unused trailing bits of the last
// character before padding, and that still decodes (non-strictly) to hash.
func nonCanonicalHashLine(t *testing.T, hash []byte) string {
	t.Helper()
	canonical := base64.StdEncoding.EncodeToString(hash)
	lastCharIdx := len(canonical) - 2 // one padding char for a 32-byte hash
	lastChar := canonical[lastCharIdx]
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for _, c := range alphabet {
		if byte(c) == lastChar {
			continue
		}
		candidate := canonical[:lastCharIdx] + string(c) + canonical[lastCharIdx+1:]
		decoded, err := base64.StdEncoding.DecodeString(candidate)
		if err != nil || !bytes.Equal(decoded, hash) {
			continue
		}
		if _, err := base64.StdEncoding.Strict().DecodeString(candidate); err == nil {
			continue // still canonical, not what we want
		}
		return candidate
	}
	t.Fatal("could not construct a non-canonical encoding for this hash")
	return ""
}

// Per c2sp.org/tlog-checkpoint (following C2SP/C2SP#370, merged 2026-10-01),
// "decoders MUST reject non-canonical encodings" of the root hash. Go's
// base64.StdEncoding ignores non-zero trailing bits, so two byte-different
// checkpoint texts can decode to the same tree hash and both be accepted as
// valid -- a log or witness could then cosign two distinct byte
// representations of what is meant to be the same, single checkpoint.
func TestParseCheckpointRejectsNonCanonicalHash(t *testing.T) {
	hash := tlog.RecordHash([]byte("entry"))
	want := torchwood.Checkpoint{
		Origin:    "example.com/origin",
		Tree:      tlog.Tree{N: 1, Hash: hash},
		Extension: "",
	}
	canonicalText := want.String()

	// Sanity check: the canonical encoding must still parse.
	got, err := torchwood.ParseCheckpoint(canonicalText)
	if err != nil {
		t.Fatalf("ParseCheckpoint rejected a canonical checkpoint: %v", err)
	}
	if got != want {
		t.Fatalf("ParseCheckpoint = %+v, want %+v", got, want)
	}

	badLine := nonCanonicalHashLine(t, hash[:])
	lines := []byte(canonicalText)
	canonicalLine := base64.StdEncoding.EncodeToString(hash[:])
	nonCanonicalText := string(bytes.Replace(lines, []byte(canonicalLine), []byte(badLine), 1))
	if nonCanonicalText == canonicalText {
		t.Fatal("test setup failed to change the hash line")
	}

	if _, err := torchwood.ParseCheckpoint(nonCanonicalText); err == nil {
		t.Fatal("ParseCheckpoint accepted a non-canonical base64 encoding of the root hash")
	}
}
