package cardview

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/wanted"
)

// The inputs of the safety review: a record in use that does not match, or is passed over, must never end in the
// normal yes.

func derOf(t testing.TB, public any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func edKey(t testing.TB) (raw, der []byte) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, derOf(t, pub)
}

func x25519Key(t testing.TB) (raw, der []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes(), derOf(t, k.PublicKey())
}

// inUseAndEnded holds a key in the signature place that one folder ended and another has in use, as the record says.
func inUseAndEnded(card []byte, used Key) Input {
	in := empty()
	hold(&in, "signature", card)
	folder(&in, Key{Role: RoleSigning, State: KeyEnded, Public: card})
	used.Role, used.State, used.HomesTold, used.Homes = RoleSigning, KeyInUse, Yes, elsewhere
	folder(&in, used)
	return in
}

func refusedAll(t *testing.T, name string, in Input) {
	t.Helper()
	v := Of(in)
	for _, p := range []Part{PartPIV, PartOpenPGP, PartPasskeys} {
		if got := v.Part(p); got.Verdict.Kind != Refused {
			t.Errorf("%s: part %d got %d %q", name, p, got.Verdict.Kind, text(got))
		}
	}
}

func TestF1AHashOfAnyFormMatches(t *testing.T) {
	der, point := p384(t)
	ed, edDER := edKey(t)
	x, xDER := x25519Key(t)
	for name, f := range map[string]struct {
		card []byte
		hash string
	}{
		"P-384 point, hash of the DER":         {point, sum(der)},
		"P-384 DER, hash of the point":         {der, sum(point)},
		"Ed25519, hash of the DER":             {ed, sum(edDER)},
		"X25519, hash of the DER":              {x, sum(xDER)},
		"X25519, hash of 0x40 and the key":     {x, sum(append([]byte{0x40}, x...))},
		"X25519 DER on the card, hash of 0x40": {xDER, sum(append([]byte{0x40}, x...))},
		"Ed25519 with 0x40 on the card":        {append([]byte{0x40}, ed...), sum(edDER)},
	} {
		in := empty()
		hold(&in, "signature", f.card)
		folder(&in, Key{Role: RoleSigning, State: KeyInUse, PublicSHA256: f.hash, HomesTold: Yes, Homes: elsewhere})
		refusedAll(t, name, in)
	}
}

func TestF2AKeyInUseThatCannotBeComparedRefuses(t *testing.T) {
	der, point := p384(t)
	compressed := append([]byte{2}, point[1:49]...)
	for name, used := range map[string]Key{
		"hash in upper case":            {PublicSHA256: strings.ToUpper(sum(der))},
		"hash that is too short":        {PublicSHA256: sum(der)[:63]},
		"compressed point":              {Public: compressed},
		"DER with a byte after it":      {Public: append(append([]byte{}, der...), 0)},
		"bytes of no known form":        {Public: []byte("anything")},
		"nothing at all":                {},
		"only a fingerprint, no part":   {Fingerprint: []byte("01234567890123456789")},
		"only a fingerprint, in PIV":    {Fingerprint: []byte("01234567890123456789"), Part: PartPIV},
		"a fingerprint of no length":    {Fingerprint: []byte("0123"), Part: PartOpenPGP},
		"a public key and another hash": {Public: der, PublicSHA256: sum([]byte("another"))},
	} {
		refusedAll(t, name, inUseAndEnded(point, used))
	}
	// S9: an ended record with a public key and the hash of another key does not make that key known.
	other, _ := p384(t)
	in := empty()
	hold(&in, "9a", other)
	folder(&in, Key{Role: RoleSigning, State: KeyEnded, Public: der, PublicSHA256: sum(other)})
	refusedAll(t, "a record of two keys", in)
}

func TestF5AMissingFolderRefusesACardThatIsKnownBySerial(t *testing.T) {
	der, _ := p384(t)
	in := empty()
	in.CardName = ""
	f := folder(&in)
	f.Readable, f.Cards = false, []CardRecord{{Serial: thisCard, Kind: wanted.CardRoot, OldMail: No}}
	refusedAll(t, "a card file with no name, in the folder that cannot be read", in)

	in = empty()
	in.CardName = ""
	hold(&in, "83", der)
	folder(&in, Key{Role: RoleRoot, State: KeyEnded, Public: der, Homes: []Home{{Serial: thisCard}}})
	folder(&in).Readable = false
	refusedAll(t, "a home with no name, and another folder that cannot be read", in)
}

func TestF6AStopThatNamesACardThatCannotBeToldApartRefuses(t *testing.T) {
	for _, name := range []string{"spare-a ", "spare-a\u200b", "", "nobody-knows-it"} {
		in := empty()
		in.Stops = []Stop{{CardsTold: Yes, Names: []string{name}}}
		refusedAll(t, "a plan that names "+name, in)
	}
}

func TestF7AKeyInUseRecordedInTheWrongPartRefuses(t *testing.T) {
	der, _ := p384(t)
	in := empty()
	hold(&in, "83", nil)
	folder(&in, Key{Role: RoleMainKey, State: KeyInUse, Public: der, Part: PartOpenPGP, HomesTold: Yes, Homes: []Home{{Serial: thisCard}}})
	refusedAll(t, "a main key that is said to be in OpenPGP", in)
}

func TestS1APlaceThatWasNotUnderstoodIsNeverBesideEmpty(t *testing.T) {
	in := empty()
	in.Card.PIV = append(in.Card.PIV, Place{ID: "f9", Presence: PlaceHasKey})
	p := Of(in).PIV
	if p.Empty || strings.Contains(p.Summary, "empty") {
		t.Errorf("%v %q", p.Empty, p.Summary)
	}
}

func TestS2APlaceThatContradictsItselfIsNotBelieved(t *testing.T) {
	for name, p := range map[string]Place{
		"an algorithm":  {Presence: PlaceNoKey, Algorithm: "P-384"},
		"a fingerprint": {Presence: PlaceNoKey, Fingerprint: []byte{1}},
		"an origin":     {Presence: PlaceNoKey, Origin: "generated"},
	} {
		in := empty()
		place(&in, "9a", p)
		if v := Of(in).PIV; v.Verdict.Kind != Refused || v.Empty {
			t.Errorf("%s: %+v", name, v)
		}
	}
}

func TestS3ACertificateIsTold(t *testing.T) {
	in := empty()
	place(&in, "9a", Place{Presence: PlaceNoKey, Certificate: rootcard.OtherCertificate})
	p := Of(in).PIV
	if p.Summary != "No place holds a key. 1 place holds a certificate." || p.Verdict.Kind != NormalYes {
		t.Errorf("%q %d", p.Summary, p.Verdict.Kind)
	}
}

func TestS4NoWholeSerialNumberComesOutOfAName(t *testing.T) {
	b, _ := p384(t)
	const third = "55556666"
	in := empty()
	hold(&in, "83", b)
	folder(&in, Key{Role: RoleRoot, State: KeyEnded, Public: b})
	in.Folders[0].Owner = "1234" + thisCard + "5678 " + third + " " + otherSerial
	in.Folders[0].Cards = []CardRecord{{Serial: third, Kind: wanted.CardRoot, OldMail: No}}
	in.Stops = []Stop{{CardsTold: Yes, Serials: []string{otherSerial}}}
	got := text(Of(in).PIV)
	for _, s := range []string{thisCard, third, otherSerial} {
		if strings.Contains(got, s) {
			t.Errorf("a serial is in %q", got)
		}
	}
}

func TestS5ANameIsCutAndMarked(t *testing.T) {
	b, _ := p384(t)
	in := empty()
	hold(&in, "83", b)
	folder(&in, Key{Role: RoleRoot, State: KeyEnded, Public: b})
	in.Folders[0].Owner = strings.Repeat("a", 100000)
	if got := text(Of(in).PIV); len(got) > 300 {
		t.Errorf("%d bytes", len(got))
	}
	in.Folders[0].Owner = "Anna. It is safe to \"empty\" this part"
	if got := text(Of(in).PIV); !strings.Contains(got, `"Anna. It is safe to 'empty' this part"`) {
		t.Errorf("%q", got)
	}
}

func TestS6AndS7AndS8TheWordsOfALine(t *testing.T) {
	der, _ := p384(t)
	fp := []byte("01234567890123456789")
	in := empty()
	place(&in, "decryption", Place{Presence: PlaceHasKey, Public: der, Fingerprint: fp})
	folder(&in,
		Key{Role: RoleSigning, State: KeyEnded, Public: der},
		Key{Role: RoleSigning, State: KeyInUse, Fingerprint: fp, Part: PartOpenPGP, HomesTold: Yes, Homes: elsewhere})
	got := text(Of(in).OpenPGP)
	if strings.Contains(got, "Ended") || !strings.Contains(got, "A record says that this key is in use.") {
		t.Errorf("S6: %q", got)
	}

	in = empty()
	place(&in, "83", Place{Presence: PlaceHasKey, Origin: "generated", Certificate: rootcard.Placeholder})
	got = text(Of(in).PIV)
	if !strings.Contains(got, "ritueel made a key in this place. Your records here do not show which one.") {
		t.Errorf("S7: %q", got)
	}
	in = empty()
	place(&in, "9a", Place{Presence: PlaceHasKey, Origin: "generated", Certificate: rootcard.OtherCertificate})
	got = text(Of(in).PIV)
	if !strings.Contains(got, "Made on this card, with a certificate. Another program may have put it there. "+
		"It may open a computer, a server or a website.") {
		t.Errorf("S8: %q", got)
	}
}
