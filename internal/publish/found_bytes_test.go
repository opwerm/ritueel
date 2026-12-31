package publish_test

import (
	"bytes"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/publish"
)

// What a run saves of found keys is the named keys with the good signatures of their main key, and nothing else of the copy.
func TestTheBytesOfFoundKeysHoldTheNamedKeysAndNoUserID(t *testing.T) {
	bare := func(variant int) []byte {
		return made(t, func(s *exporttest.Spec) { s.Subkeys, s.Variant = exporttest.NoSubkey, variant })
	}
	before, after := revoked(t, 0)
	full, other := after, made(t, func(s *exporttest.Spec) { s.Variant = 1 })
	subs, others := subkeysOf(t, full), subkeysOf(t, other)
	found := append(sortedAt(t, bare(0), full), sortedAt(t, bare(1), other)...)
	pick := func(fps ...string) []publish.Found {
		return slices.DeleteFunc(slices.Clone(found), func(f publish.Found) bool { return !slices.Contains(fps, f.Fingerprint) })
	}

	block, err := publish.FoundBytes(pick(subs[1], others[0]))
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(block, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")); n != 2 || bytes.Contains(block, []byte(address)) {
		t.Errorf("%d blocks for two main keys:\n%s", n, block)
	}
	mains := []string{keyOf(t, "A", true, full).Fingerprint, keyOf(t, "B", false, other).Fingerprint}
	back, err := openpgp.ReadServedKeys(block, mains)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{subs[1], others[0]} {
		k := back.Keys[mains[i]]
		if k == nil || len(k.Subkeys) != 1 || k.Subkeys[0].Fingerprint != want {
			t.Fatalf("the block of the main key %d: %+v", i, k)
		}
	}
	// the end that the server has comes along
	if len(before) >= len(after) || !back.Keys[mains[0]].Subkeys[0].Revoked {
		t.Error("the revocation of the key is not in the file")
	}
	if _, err := publish.FoundBytes([]publish.Found{{Fingerprint: subs[1], Main: found[0].Main}}); err == nil {
		t.Error("a key that no copy shows was written")
	}
}
