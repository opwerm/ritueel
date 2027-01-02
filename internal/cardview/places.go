package cardview

import (
	"slices"

	evidencepiv "ritueel.id/ritueel/internal/handoff/evidence/piv"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// The three key places of the OpenPGP application.
const (
	PlaceSignature      = "signature"
	PlaceDecryption     = "decryption"
	PlaceAuthentication = "authentication"
)

func pivIDs() []string { return evidencepiv.Slots() }

func openPGPIDs() []string { return []string{PlaceSignature, PlaceDecryption, PlaceAuthentication} }

// PIVPlaces are the 24 places of a PIV read.
func PIVPlaces(st rootcard.State) []Place {
	var out []Place
	for _, s := range st.AllSlots() {
		p := Place{ID: s.Slot, Algorithm: s.Algorithm, Public: slices.Clone(s.SPKI), Origin: s.Origin, Certificate: s.Certificate}
		switch s.Key {
		case rootcard.Yes:
			p.Presence = PlaceHasKey
		case rootcard.No:
			p.Presence = PlaceNoKey
		}
		out = append(out, p)
	}
	return out
}

// OpenPGPPlaces are the 3 places of an OpenPGP read: the key slots, and the public keys that could be read. A slot
// that holds a key and has no public key here is a key that the card does not show, for an algorithm that the layer
// does not know. A failure of the card is not that: then the read is not whole (see [Card.Whole]).
func OpenPGPPlaces(slots [3]openpgpapp.KeySlot, publics map[openpgpapp.Slot]openpgpapp.PublicKey) []Place {
	ids := openPGPIDs()
	var out []Place
	for _, s := range slots {
		// A slot that the read did not fill has no number and gives no place, which is a place not seen.
		if s.Slot < openpgpapp.SlotSignature || s.Slot > openpgpapp.SlotAuthentication {
			continue
		}
		p := Place{ID: ids[s.Slot-openpgpapp.SlotSignature]}
		switch s.Origin {
		case openpgpapp.KeyAbsent:
			p.Presence = PlaceNoKey
		case openpgpapp.KeyGenerated, openpgpapp.KeyImported:
			p.Presence, p.Origin = PlaceHasKey, "generated"
			if s.Origin == openpgpapp.KeyImported {
				p.Origin = "imported"
			}
			if s.HasFingerprint() {
				p.Fingerprint = slices.Clone(s.Fingerprint[:])
			}
			if k, ok := publics[s.Slot]; ok {
				p.Algorithm, p.Public = k.Algorithm.String(), slices.Clone(k.Bytes)
			}
		}
		out = append(out, p)
	}
	return out
}
