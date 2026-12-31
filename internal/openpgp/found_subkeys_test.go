package openpgp_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// foundWorld is a published key that a server shows with three subkeys, while the own copy has only the signing one.
type foundWorld struct {
	renewWorld
	own []byte // the own copy, with the certification by another key
}

func newFoundWorld(t testing.TB) foundWorld {
	t.Helper()
	w := foundWorld{renewWorld: newRenewWorld(t)}
	w.own = w.without(t, w.full, w.auth, w.enc)
	return w
}

// without cuts subkeys with their signatures out of a certificate.
func (w foundWorld) without(t testing.TB, cert []byte, fps ...string) []byte {
	t.Helper()
	for _, fp := range fps {
		cert = bytes.Replace(cert, w.packets(t, cert, fp), nil, 1)
	}
	return cert
}

// packets are the packets of one subkey in a certificate, by the packet reader of the tests.
func (w foundWorld) packets(t testing.TB, cert []byte, fp string) []byte {
	t.Helper()
	var out []fkPacket
	in := false
	for _, p := range fkSplit(t, cert) {
		if p.Tag != tagSignature {
			in = p.Tag == tagSubkey && fingerprintOfBody(p.Body) == fp
		}
		if in {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no subkey %s", fp)
	}
	return fkJoin(out...)
}

func (w foundWorld) served(t testing.TB, copy []byte) *openpgp.ServedKey {
	t.Helper()
	k, err := openpgp.ReadPublicCopy(copy)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (w foundWorld) found(t testing.TB, copy []byte, fp string) openpgp.FoundSubkey {
	t.Helper()
	f, ok := w.served(t, copy).Found(fp)
	if !ok || f.Fingerprint != fp {
		t.Fatalf("%s is not found: %+v", fp, f)
	}
	return f
}

// revoked is the certificate with one subkey ended by the main key.
func (w foundWorld) revoked(t testing.TB, cert []byte, fp string) []byte {
	t.Helper()
	own, _, err := openpgp.SplitCertifications(cert)
	if err != nil {
		t.Fatal(err)
	}
	k, err := fkReadCertificate(own)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := openpgp.NewAdoptedIssuer(k, w.b.s)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := openpgp.PlanSubkeyRevocation(k, w.bound.Add(time.Hour), fp, openpgp.Superseded)
	if err != nil {
		t.Fatal(err)
	}
	r, err := openpgp.RevokeAdoptedSubkey(rand.Reader, issuer, plan)
	if err != nil {
		t.Fatal(err)
	}
	out, err := openpgp.MergeSubkeyRevocations(cert, r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAFoundSubkeyGoesIntoTheOwnCertificateWithItsSignaturesOnly(t *testing.T) {
	w := newFoundWorld(t)
	server := w.revoked(t, w.full, w.enc)
	auth, enc := w.found(t, server, w.auth), w.found(t, server, w.enc)
	if !bytes.Equal(auth.Packets, w.packets(t, server, w.auth)) || !bytes.Equal(enc.Packets, w.packets(t, server, w.enc)) {
		t.Error("the packets are not those of the copy")
	}
	got, err := openpgp.MergeFoundSubkeys(w.own, auth, enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, slices.Concat(w.own, auth.Packets, enc.Packets)) {
		t.Error("the certificate is not the own one with the packets at its end")
	}
	k := w.served(t, got)
	if len(k.Subkeys) != 3 || k.Subkeys[1].Revoked || !k.Subkeys[2].Revoked {
		t.Errorf("%+v", k.Subkeys)
	}
}

func TestWhatIsNotSignedByTheMainKeyIsNeverFound(t *testing.T) {
	w := newFoundWorld(t)
	good := w.packets(t, w.full, w.auth)
	in := func(packets []byte) []byte { return slices.Concat(w.own, packets) }
	ps := fkSplit(t, good)
	flipped := func(at int) []byte {
		body := bytes.Clone(ps[1].Body)
		body[at] ^= 1
		return fkJoin(ps[0], fkPacket{ps[1].Tag, body})
	}
	key := genKey(t)
	stranger := wrap(tagSubkey, keyBody(&key.PublicKey, ceremony))
	for name, copy := range map[string][]byte{
		"a forged binding":                       in(flipped(len(ps[1].Body) - 1)),
		"a binding with other words":             in(flipped(8)),
		"a subkey with no signature":             in(fkJoin(ps[0])),
		"the binding of another subkey":          in(slices.Concat(stranger, fkJoin(ps[1]))),
		"a revocation alone":                     in(slices.Concat(fkJoin(ps[0]), revocationOnly(t, w))),
		"a signature by another key, not by its": in(slices.Concat(fkJoin(ps[0]), w.certs[0].Signature())),
	} {
		k, err := openpgp.ReadPublicCopy(copy)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if f, ok := k.Found(w.auth); ok || f.Packets != nil {
			t.Errorf("%s: it is found", name)
		}
		if len(k.Subkeys) != 1 {
			t.Errorf("%s: %d subkeys", name, len(k.Subkeys))
		}
	}
	// What stands beside good signatures is left out, and the good ones stay.
	extra := in(slices.Concat(good, w.certs[0].Signature(), flippedLast(good, len(fkJoin(ps[0])))))
	if f := w.found(t, extra, w.auth); !bytes.Equal(f.Packets, good) {
		t.Error("a signature of another key or a forged one is in the packets")
	}
	// The unhashed area is written again with the issuer only.
	if f := w.found(t, in(withUnhashed(t, good)), w.auth); bytes.Contains(f.Packets, []byte("EVIL")) || !bytes.Equal(f.Packets, good) {
		t.Error("an unhashed extra is in the packets")
	}
}

// revocationOnly is the revocation of the authentication subkey.
func revocationOnly(t testing.TB, w foundWorld) []byte {
	t.Helper()
	whole := w.packets(t, w.revoked(t, w.full, w.auth), w.auth)
	return whole[len(w.packets(t, w.full, w.auth)):]
}

// flippedLast is what stands from at on with its last byte changed.
func flippedLast(packets []byte, at int) []byte {
	out := bytes.Clone(packets[at:])
	out[len(out)-1] ^= 1
	return out
}

// withUnhashed puts a notation into the unhashed area of the first signature of a subkey.
func withUnhashed(t testing.TB, packets []byte) []byte {
	t.Helper()
	ps := fkSplit(t, packets)
	b := ps[1].Body
	at := 6 + int(b[4])<<8 + int(b[5]) // the length of the unhashed area
	n := int(b[at])<<8 + int(b[at+1])
	text := "EVIL@example.org"
	note := append([]byte{0, 0, 0, 0, 0, byte(len(text)), 0, 1}, text+"x"...)
	sub := append([]byte{byte(len(note) + 1), 20}, note...)
	out := slices.Concat(b[:at], []byte{byte((n + len(sub)) >> 8), byte(n + len(sub))}, b[at+2:at+2+n], sub, b[at+2+n:])
	ps[1].Body = out
	return fkJoin(ps...)
}

func TestMergeFoundSubkeysRefuses(t *testing.T) {
	w := newFoundWorld(t)
	auth := w.found(t, w.full, w.auth)
	ps := fkSplit(t, auth.Packets)
	with := func(packets []byte) openpgp.FoundSubkey {
		return openpgp.FoundSubkey{Fingerprint: w.auth, Packets: packets}
	}
	refused := func(what string, cert []byte, says string, found ...openpgp.FoundSubkey) {
		t.Helper()
		got, err := openpgp.MergeFoundSubkeys(cert, found...)
		if got != nil || err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v, want %q", what, err, says)
		}
	}
	refused("nothing", w.own, "nothing to merge")
	refused("a key that is there", w.full, "in the certificate already", auth)
	// The same key with the bytes of another copy: a second binding makes another packet, and the key stays the one that is there.
	revoked := w.found(t, w.revoked(t, w.full, w.auth), w.auth)
	refused("a key that is there with other bytes", w.full, "in the certificate already", revoked)
	refused("a key given twice", w.own, "in the certificate already", auth, revoked)
	refused("empty", w.own, "not one subkey packet", with(nil))
	refused("no signature", w.own, "not one subkey packet", with(fkJoin(ps[0])))
	refused("two subkeys", w.own, "not one subkey packet", with(slices.Concat(auth.Packets, w.found(t, w.full, w.enc).Packets)))
	refused("a user ID after it", w.own, "not one subkey packet", with(slices.Concat(auth.Packets, wrap(tagUserID, []byte("EVIL")))))
	refused("another fingerprint", w.own, "not the one", openpgp.FoundSubkey{Fingerprint: w.enc, Packets: auth.Packets})
	refused("a forged binding", w.own, "not one that the reader writes",
		with(slices.Concat(fkJoin(ps[0]), flippedLast(auth.Packets, len(fkJoin(ps[0]))))))
	refused("an unhashed extra", w.own, "not one that the reader writes", with(withUnhashed(t, auth.Packets)))
	refused("a signature of another key", w.own, "not one that the reader writes",
		with(slices.Concat(auth.Packets, w.certs[0].Signature())))
	other := newFoundWorld(t)
	refused("the subkey of another main key", w.own, "not one that the reader writes", other.found(t, other.full, other.auth))
}

func TestTheBlockOfFoundSubkeysJoinsTheCopiesAndHoldsNothingElse(t *testing.T) {
	w := newFoundWorld(t)
	endedCopy := w.without(t, w.revoked(t, w.full, w.auth), w.enc)
	valid, ended := w.served(t, w.full), w.served(t, endedCopy)
	block, err := openpgp.FoundSubkeysBlock([]*openpgp.ServedKey{valid, ended}, []string{w.auth, w.enc})
	if err != nil {
		t.Fatal(err)
	}
	again, err := openpgp.ReadServedKeys(block, []string{w.b.k.Primary.Fingerprint})
	if err != nil || again.Others != 0 {
		t.Fatalf("%+v, %v", again, err)
	}
	k := again.Keys[w.b.k.Primary.Fingerprint]
	if len(k.UserIDs) != 0 || len(k.Subkeys) != 2 || !k.Subkeys[0].Revoked || k.Subkeys[1].Revoked {
		t.Errorf("%+v", k)
	}
	if auth, _ := k.Found(w.auth); !bytes.Equal(auth.Packets, w.packets(t, endedCopy, w.auth)) {
		t.Error("the revocation of the second copy is not in the block")
	}
	if text := string(block); strings.Contains(text, "Comment") {
		t.Error("the block has a header")
	}
	for name, c := range map[string]struct {
		copies []*openpgp.ServedKey
		fps    []string
	}{
		"no copy":               {nil, []string{w.auth}},
		"no subkey":             {[]*openpgp.ServedKey{valid}, nil},
		"a subkey of no copy":   {[]*openpgp.ServedKey{valid}, []string{strings.Repeat("a", 40)}},
		"copies of two persons": {[]*openpgp.ServedKey{valid, func() *openpgp.ServedKey { o := newFoundWorld(t); return o.served(t, o.full) }()}, []string{w.auth}},
	} {
		if got, err := openpgp.FoundSubkeysBlock(c.copies, c.fps); err == nil || got != nil {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

func TestASubkeyIsReadFromACertificate(t *testing.T) {
	p := newFoundWorld(t)
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	own, err := openpgp.NewSubkey(&key.PublicKey, time.Date(2027, 1, 4, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	cert := append(bytes.Clone(p.own), own.Packet()...)
	got, ok := openpgp.SubkeyIn(cert, own.Fingerprint())
	if !ok || got.Fingerprint() != own.Fingerprint() || !got.PublicKey().Equal(&key.PublicKey) || !got.Created().Equal(own.Created()) {
		t.Errorf("found %v, %+v", ok, got)
	}
	for name, c := range map[string]struct {
		cert        []byte
		fingerprint string
	}{
		"not there":      {p.own, own.Fingerprint()},
		"no fingerprint": {cert, ""},
		"no packets":     {[]byte("x"), own.Fingerprint()},
		"nothing":        {nil, own.Fingerprint()},
	} {
		if got, ok := openpgp.SubkeyIn(c.cert, c.fingerprint); ok || got != nil {
			t.Errorf("%s: found", name)
		}
	}
}

func TestTheAddedPacketsAreFoundAgainInACertificate(t *testing.T) {
	w := newFoundWorld(t)
	auth := w.found(t, w.full, w.auth)
	added, err := openpgp.MergeFoundSubkeys(w.own, auth)
	if err != nil {
		t.Fatal(err)
	}
	for name, cert := range map[string][]byte{"as added": added, "ended after it": w.revoked(t, added, w.auth)} {
		if f, ok := openpgp.FoundSubkeyIn(cert, w.auth, auth.SHA256()); !ok || !bytes.Equal(f.Packets, auth.Packets) {
			t.Errorf("%s: %v", name, ok)
		}
	}
	for name, ok := range map[string]func() bool{
		"not there":      func() bool { _, ok := openpgp.FoundSubkeyIn(w.own, w.auth, auth.SHA256()); return ok },
		"another digest": func() bool { _, ok := openpgp.FoundSubkeyIn(added, w.auth, sha256.Sum256(nil)); return ok },
		"another subkey": func() bool { _, ok := openpgp.FoundSubkeyIn(added, w.sign, auth.SHA256()); return ok },
		"no packets":     func() bool { _, ok := openpgp.FoundSubkeyIn([]byte("x"), w.auth, auth.SHA256()); return ok },
	} {
		if ok() {
			t.Errorf("%s: found", name)
		}
	}
	if _, err := openpgp.MergeFoundSubkeys([]byte("x"), auth); err == nil || errors.Is(err, openpgp.ErrServed) {
		t.Errorf("a certificate that is none: %v", err)
	}
}
