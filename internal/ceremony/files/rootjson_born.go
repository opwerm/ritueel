package files

import (
	"fmt"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/wanted"
)

// A key that is born on a root card is a person's main key that the card makes (record 0008, rules 19 to 22). Its
// root.json has the store piv, an OpenPGP primary and no X.509 key, and says the card and the row of the key, the
// key that certified it and the digest of the vouch file. Its attestation files stand beside it.

// readBornCardKeys is the switch of the root.json of a key that is born on a root card, which only tests turn on.
// With it off, the members store_ref, vouched_by and vouches are unknown members, and are not written.
var readBornCardKeys = false

// bornOn reports whether born keys are read: with their own switch, or with [wanted.CardBornKeys], the one switch of
// the keys that are born on root cards.
func bornOn() bool { return readBornCardKeys || wanted.CardBornKeys() }

// BornCardKeysForTest turns the switch on until the test ends. It panics in a program that is not a test binary. A
// test that calls it does not run in parallel with another test of the same binary.
func BornCardKeysForTest(tb testing.TB) {
	if !testing.Testing() {
		panic("files: the keys that are born on root cards are turned on by tests only")
	}
	tb.Helper()
	was := readBornCardKeys
	readBornCardKeys = true
	tb.Cleanup(func() { readBornCardKeys = was })
}

// The rows of a root card that hold the keys of a bundle: row 1 is the card's own (record 0003, rule 3).
const (
	firstKeyRow = 2
	lastKeyRow  = 6
)

// bornNoEmpty are the members of a born key that are left out rather than written as an empty text.
var bornNoEmpty = []string{"vouched_by", "store_ref.serial", "vouches.openpgp_sha256"}

// StoreRef is the member store_ref of a key on a PIV card: the card's serial and the key's row in the slot map.
type StoreRef struct {
	Serial string `json:"serial"`
	Row    int64  `json:"row"`
}

// Vouches is the member vouches of a born key: the digest of its OpenPGP vouch file as first made.
type Vouches struct {
	OpenPGPSHA256 string `json:"openpgp_sha256"`
}

// Born reports whether the root.json is of a key that is born on a root card. It is false when the switch is off.
func (r *RootJSON) Born() bool {
	return bornOn() && r != nil && (r.StoreRef != nil || r.VouchedBy != "" || r.Vouches != nil)
}

func (r *RootJSON) validateBorn(c checker) error {
	if !bornOn() {
		if r.StoreRef != nil || r.VouchedBy != "" || r.Vouches != nil {
			return formatError(c.what, "store_ref", "store_ref, vouched_by and vouches are not written by this version")
		}
		return nil
	}
	if !r.Born() {
		return nil
	}
	switch {
	case r.Store != StorePIV:
		return formatError(c.what, "store", "is piv for a key that is born on a root card")
	case r.OpenPGPFingerprint == "":
		return c.missing("openpgp_fingerprint")
	case r.X509SPKISHA256 != "":
		return formatError(c.what, "x509_spki_sha256", "is absent for a main key of a person")
	case r.RemovalSHA256 != "":
		return formatError(c.what, "removal_sha256", "is absent for a main key of a person")
	case r.Adopted:
		return formatError(c.what, "adopted", "is absent for a key that is born on a card")
	case r.StoreRef == nil:
		return c.missing("store_ref")
	case wanted.SerialKey(r.StoreRef.Serial) == "":
		return formatError(c.what, "store_ref.serial", "is not a serial of 1 to %d digits", wanted.MaxSerialDigits)
	case r.StoreRef.Row < firstKeyRow || r.StoreRef.Row > lastKeyRow:
		return formatError(c.what, "store_ref.row", "is not a row from %d to %d", firstKeyRow, lastKeyRow)
	case r.VouchedBy == "":
		return c.missing("vouched_by")
	case r.Vouches == nil:
		return c.missing("vouches")
	}
	if err := c.label("vouched_by", r.VouchedBy); err != nil {
		return err
	}
	if r.VouchedBy == r.Label {
		return formatError(c.what, "vouched_by", "is the label of another key: a key does not vouch for itself")
	}
	return c.digest("vouches.openpgp_sha256", r.Vouches.OpenPGPSHA256, true)
}

// BornAttestationPaths are the paths of the attestation files of a born key (docs/reference/cards.md, "Files"):
// the certificate of the slot of its OpenPGP primary, the certificate of the card and what ritueel read. The slot
// is that of the second column of the key's row.
func BornAttestationPaths(r *RootJSON) []string {
	if !r.Born() || r.StoreRef == nil {
		return nil
	}
	dir := "roots/" + r.Label + "/attestation/"
	slot := 0x83 + 4*(r.StoreRef.Row-firstKeyRow)
	return []string{dir + fmt.Sprintf("slot-%02x.pem", slot), dir + "card.pem", dir + "result.json"}
}

// CheckBornArtifacts refuses a born key whose record does not list each of its attestation files.
func CheckBornArtifacts(r *RootJSON, artifacts []FileRef) error {
	for _, p := range BornAttestationPaths(r) {
		if !slices.ContainsFunc(artifacts, func(a FileRef) bool { return a.Path == p }) {
			return formatError("ceremony record", "artifacts", "does not list %s, an attestation file of a key that is born on a card", p)
		}
	}
	return nil
}
