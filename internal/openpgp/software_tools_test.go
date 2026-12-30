package openpgp_test

import (
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/verifier"
)

// The keyring file of a key for software holds two keys, one after the other (record 0009). apt reads such a file with
// gpgv, and a tool that uses Sequoia reads it with sqv: each must accept a release that a subkey of the first key or of
// the second key signed, from the one file. The subkeys here are made by the test: ritueel binds none for software yet.
func TestAKeyringOfTwoReleaseKeysIsReadByGpgvAndSqv(t *testing.T) {
	wt := nowWorldTimes()
	worlds := []world{buildWorld(t, wt), buildWorld(t, wt)}
	for i, w := range worlds {
		// one key with its signing subkey, and the other as a new keyring file holds it, in the order of the file
		ring := [][]byte{worlds[0].cert, worlds[1].cert}
		ring[i] = w.keyring
		keyring := slices.Concat(ring...)
		now := nowSec()
		sig := w.signMessage(t, now.Add(-time.Hour), message)
		if err := verifier.GPGVVerify(t, keyring, sig, message, w.fp(t)); err != nil {
			t.Errorf("gpgv, key %d of the keyring: %v", i, err)
		}
		if err := verifier.SQVVerify(t, keyring, sig, message, w.fp(t), now); err != nil {
			t.Errorf("sqv, key %d of the keyring: %v", i, err)
		}
	}
}
