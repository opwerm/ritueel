package cardview

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"slices"

	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/wanted"
)

func triValid(t Tri) bool { return t >= Unknown && t <= No }

// cardValid is false when the read of the card holds a value or a place that this package does not know.
func cardValid(c Card) bool {
	for _, t := range []Tri{c.Passkeys, c.PIVBlocked, c.OpenPGPBlocked, c.PasskeysBlocked, c.ConfigLocked, c.FIPS, c.BioMultiProtocol} {
		if !triValid(t) {
			return false
		}
	}
	for _, group := range []struct {
		ids    []string
		places []Place
	}{{pivIDs(), c.PIV}, {openPGPIDs(), c.OpenPGP}} {
		seen := map[string]bool{}
		for _, p := range group.places {
			if !slices.Contains(group.ids, p.ID) || seen[p.ID] || p.Presence < PlaceNotSeen || p.Presence > PlaceHasKey ||
				p.Certificate < rootcard.NoCertificate || p.Certificate > rootcard.OtherCertificate {
				return false
			}
			seen[p.ID] = true
		}
	}
	return true
}

// recordsValid is false when the folders, the list or the plans hold a value that this package does not know, lack
// one that it needs, or hold a key in use that it cannot compare with the card.
func recordsValid(in Input) bool {
	serial := func(s string) bool { return wanted.SerialKey(s) != "" }
	for _, h := range in.ListCards {
		if !serial(h.Serial) {
			return false
		}
	}
	for _, f := range in.Folders {
		for _, k := range f.Keys {
			if k.Role < RoleRoot || k.Role > RoleOther || k.State < KeyInUse || k.State > KeyNeverUsed ||
				k.Part != 0 && k.Part != PartPIV && k.Part != PartOpenPGP ||
				!triValid(k.HomesTold) && k.HomesTold != NoCard || !triValid(k.Partner) ||
				// A key that lives on no card has no home.
				k.HomesTold == NoCard && len(k.Homes) > 0 {
				return false
			}
			// No card has the serial number 0.
			if slices.ContainsFunc(k.Homes, func(h Home) bool { return !serial(h.Serial) || wanted.SerialKey(h.Serial) == "0" }) {
				return false
			}
			// A key and a digest of another one would make two keys known.
			if len(k.Public) > 0 && k.PublicSHA256 != "" && !slices.Contains(digestsOfForms(k.Public), k.PublicSHA256) {
				return false
			}
			// For a key in use the homes are told, or it is said that nobody knows them (see [walk.unknownHomes]). Told
			// and none is a fault.
			if inUse(k) && (k.HomesTold == Unknown || k.HomesTold == Yes && len(k.Homes) == 0 || !comparable(k)) {
				return false
			}
		}
		for _, r := range f.Cards {
			kinds := []wanted.CardKind{wanted.CardRoot, wanted.CardDayToDay, wanted.CardServer, wanted.CardRehearsal}
			if !serial(r.Serial) || !slices.Contains(kinds, r.Kind) || r.OldMail != Yes && r.OldMail != No {
				return false
			}
		}
	}
	for _, s := range in.Stops {
		if s.CardsTold != Yes || slices.ContainsFunc(s.Serials, func(x string) bool { return !serial(x) }) {
			return false
		}
	}
	return true
}

// comparable is true when a key can be compared with what a card shows: a public key in a form that is known, or else
// a whole SHA-256, or else, for an OpenPGP key only, its fingerprint. A PIV place has no fingerprint.
func comparable(k Key) bool {
	switch {
	case len(k.Public) > 0:
		return knownForm(k.Public)
	case k.PublicSHA256 != "":
		d, err := hex.DecodeString(k.PublicSHA256)
		return err == nil && len(d) == sha256.Size && hex.EncodeToString(d) == k.PublicSHA256
	}
	return k.Part == PartOpenPGP && len(k.Fingerprint) == 20
}

// nist is the key of an uncompressed point on a curve of NIST, nil for other bytes.
func nist(point []byte) *ecdh.PublicKey {
	for _, curve := range []ecdh.Curve{ecdh.P256(), ecdh.P384(), ecdh.P521()} {
		if k, err := curve.NewPublicKey(point); err == nil {
			return k
		}
	}
	return nil
}

// knownForm is true for a DER SubjectPublicKeyInfo, an uncompressed point, and the 32 bytes of Ed25519 or X25519,
// with or without 0x40 before them.
func knownForm(public []byte) bool {
	if _, err := x509.ParsePKIXPublicKey(public); err == nil {
		return true
	}
	return len(public) == 32 || len(public) == 33 && public[0] == 0x40 || nist(public) != nil
}

// canonical is the one form of a public key, whatever form it came in.
func canonical(public []byte) []byte {
	if len(public) == 0 {
		return nil
	}
	if k, err := x509.ParsePKIXPublicKey(public); err == nil {
		switch k := k.(type) {
		case *ecdsa.PublicKey:
			if e, err := k.ECDH(); err == nil {
				return e.Bytes()
			}
		case ed25519.PublicKey:
			return k
		case *ecdh.PublicKey:
			return k.Bytes()
		}
		return public
	}
	// The OpenPGP format writes a point of Curve25519 with 0x40 before it.
	if len(public) == 33 && public[0] == 0x40 {
		return public[1:]
	}
	return public
}

func sum(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

// digestsOfForms are the digests of every form in which a record can hold a key: as given, the point or raw key, its
// DER, and with 0x40 before it. The records of ritueel hold the digest of the DER also for an OpenPGP key.
func digestsOfForms(public []byte) []string {
	raw := canonical(public)
	out := []string{sum(public), sum(raw)}
	add := func(k any) {
		if der, err := x509.MarshalPKIXPublicKey(k); err == nil {
			out = append(out, sum(der))
		}
	}
	if k := nist(raw); k != nil {
		add(k)
	}
	if len(raw) == 32 {
		add(ed25519.PublicKey(raw))
		if k, err := ecdh.X25519().NewPublicKey(raw); err == nil {
			add(k)
		}
		out = append(out, sum(append([]byte{0x40}, raw...)))
	}
	return out
}
