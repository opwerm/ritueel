package publish_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/publish/servertest"
)

// pkt is one packet of a key, as it stands.
type pkt struct {
	tag       uint8
	body, raw []byte
}

func packets(t *testing.T, cert []byte) []pkt {
	t.Helper()
	var out []pkt
	r := packet.NewOpaqueReader(bytes.NewReader(cert))
	for {
		p, err := r.Next()
		if err != nil {
			return out
		}
		var raw bytes.Buffer
		if err := p.Serialize(&raw); err != nil {
			t.Fatal(err)
		}
		out = append(out, pkt{p.Tag, p.Contents, raw.Bytes()})
	}
}

func join(ps []pkt) []byte {
	var out []byte
	for _, p := range ps {
		out = append(out, p.raw...)
	}
	return out
}

const (
	tagSignature = 2
	tagSubkey    = 14
)

// lastSubkey is where the last subkey of a key starts: what stands from there is the subkey and its signatures.
func lastSubkey(t *testing.T, ps []pkt) int {
	t.Helper()
	for i := len(ps) - 1; i >= 0; i-- {
		if ps[i].tag == tagSubkey {
			return i
		}
	}
	t.Fatal("no subkey")
	return 0
}

// forge changes the last byte of a signature, which is a part of the number that proves it.
func forge(p pkt) pkt {
	p.raw = bytes.Clone(p.raw)
	p.raw[len(p.raw)-1] ^= 1
	return p
}

// revoked is the key with its last subkey ended by its own main key, as another program ends one.
func revoked(t *testing.T, variant int) (before, after []byte) {
	t.Helper()
	made := exporttest.Make(t, exporttest.Spec{
		Variant: variant, Identities: []exporttest.Identity{{Name: "Ada Example", Email: address}},
		Subkeys: exporttest.EncryptionAndSigning,
	})
	ring, err := pgp.ReadKeyRing(bytes.NewReader(made.File))
	if err != nil {
		t.Fatal(err)
	}
	e := ring[0]
	public := func() []byte {
		var b bytes.Buffer
		if err := e.Serialize(&b); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	before = public()
	cfg := &packet.Config{Time: func() time.Time { return exporttest.Epoch.Add(time.Minute) }}
	if err := e.RevokeSubkey(&e.Subkeys[len(e.Subkeys)-1], packet.KeySuperseded, "", cfg); err != nil {
		t.Fatal(err)
	}
	return before, public()
}

// sortedAt is what Sort finds when the server has the copy and the own copy is own.
func sortedAt(t *testing.T, own, server []byte) []publish.Found {
	t.Helper()
	w := servertest.New(older)
	w.At(older).Keys[keyOf(t, "A", true, own).Fingerprint] = server
	keys := []*publish.Key{keyOf(t, "A", true, own)}
	seen := publish.Look(t.Context(), w, []string{older}, keys)
	return publish.Sort(seen, nil, func(string) bool { return false }, exporttest.Epoch.Add(time.Hour))
}

func subkeysOf(t *testing.T, cert []byte) []string {
	t.Helper()
	view, err := openpgp.ReadPublicCopy(cert)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, s := range view.Subkeys {
		out = append(out, s.Fingerprint)
	}
	return out
}

func foundNames(fs []publish.Found) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Fingerprint+" "+string(f.Group))
	}
	slices.Sort(out)
	return out
}

func TestAKeyCountsOnlyWithAGoodSignatureOfItsOwnMainKey(t *testing.T) {
	own := made(t, func(s *exporttest.Spec) { s.Subkeys = exporttest.NoSubkey })
	full := made(t, nil)
	other := made(t, func(s *exporttest.Spec) { s.Variant = 1 })
	subs := subkeysOf(t, full)
	ps, at := packets(t, full), 0
	at = lastSubkey(t, ps)
	if at+1 >= len(ps) || ps[at+1].tag != tagSignature {
		t.Fatal("the last subkey has no signature")
	}
	forged := slices.Clone(ps)
	forged[at+1] = forge(ps[at+1])

	ops := packets(t, other)
	foreign := join(append(slices.Clone(ps), ops[lastSubkey(t, ops):]...))

	bare := append(slices.Clone(ps[:at+1]), ps[at+2:]...)

	only := func(names ...string) []string {
		var out []string
		for _, n := range names {
			out = append(out, n+" "+string(publish.PlaceUnknown))
		}
		slices.Sort(out)
		return out
	}
	for name, tc := range map[string]struct {
		server []byte
		want   []string
	}{
		"both signatures are good":       {full, only(subs...)},
		"a forged signature":             {join(forged), only(subs[0])},
		"a key of another main key":      {foreign, only(subs...)},
		"a key with no signature at all": {join(bare), only(subs[0])},
	} {
		t.Run(name, func(t *testing.T) {
			if got := foundNames(sortedAt(t, own, tc.server)); !slices.Equal(got, tc.want) {
				t.Errorf("found %s, want %s", strings.Join(got, ", "), strings.Join(tc.want, ", "))
			}
		})
	}
}

func TestAKeyThatItsMainKeyEndedIsEndedAndAForgedEndDoesNotCount(t *testing.T) {
	before, after := revoked(t, 0)
	subs := subkeysOf(t, before)
	last := subs[len(subs)-1]
	groupOf := func(fs []publish.Found) publish.Group {
		i := slices.IndexFunc(fs, func(f publish.Found) bool { return f.Fingerprint == last })
		if i < 0 {
			t.Fatalf("the key is not found: %+v", fs)
		}
		return fs[i].Group
	}
	if got := groupOf(sortedAt(t, before, after)); got != publish.AlreadyEnded {
		t.Errorf("ended: %s", got)
	}
	// the revocation is the signature that stands in the ended copy only
	ps := packets(t, after)
	for i, p := range ps {
		if p.tag == tagSignature && len(p.body) > 1 && p.body[1] == 0x28 {
			ps[i] = forge(p)
		}
	}
	if got := groupOf(sortedAt(t, before, join(ps))); got != publish.PlaceUnknown {
		t.Errorf("a forged end: %s", got)
	}
}
