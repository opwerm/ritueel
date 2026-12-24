package openpgp_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

// A new subkey under the primary of an adopted key, for each of the three kinds of primary: the binding held byte for
// byte to one that the tests build themselves, the refusals, the merge into the certificate, and what gpgv and sqv say.

// abRequest is a request for the primary of the template: a new subkey made at subAt and its back-signature, with
// the tests' own builder.
func abRequest(t testing.TB, b *fkBase, subAt time.Time, tweak func(*sigSpec)) subkeyMaterial {
	t.Helper()
	k := genKey(t)
	return abRequestOf(t, b, k, subAt, tweak)
}

func abRequestOf(t testing.TB, b *fkBase, k *ecdsa.PrivateKey, subAt time.Time, tweak func(*sigSpec)) subkeyMaterial {
	t.Helper()
	m := subkeyMaterial{Key: k, Created: subAt, Packet: wrap(tagSubkey, keyBody(&k.PublicKey, subAt))}
	m.BackSig = backSig(t, k, subAt, &k.PublicKey, subAt, func(sp *sigSpec) {
		sp.Data[0] = adqPrefix(adqPubBody(t, b)) // the primary of the template, of any algorithm
		if tweak != nil {
			tweak(sp)
		}
	})
	m.BackBody = splitPackets(t, m.BackSig)[0].Body
	return m
}

func (m subkeyMaterial) adopted(capability string, at time.Time) openpgp.AdoptedBindParams {
	return openpgp.AdoptedBindParams{CeremonyTime: at, Subkey: m.Packet, BackSig: m.BackSig, Capability: capability}
}

func (m subkeyMaterial) fpHex() string { return hexLower(fingerprint(&m.Key.PublicKey, m.Created)) }

func abBind(t testing.TB, a *openpgp.AdoptedIssuer, p openpgp.AdoptedBindParams) *openpgp.AdoptedBinding {
	t.Helper()
	out, err := openpgp.BindAdoptedSubkey(rand.Reader, a, p)
	if err != nil {
		t.Fatalf("BindAdoptedSubkey: %v", err)
	}
	return out
}

func abMerge(t testing.TB, cert []byte, bs ...*openpgp.AdoptedBinding) []byte {
	t.Helper()
	out, err := openpgp.MergeBindings(cert, fkDigest(cert), bs...)
	if err != nil {
		t.Fatalf("MergeBindings: %v", err)
	}
	return out
}

// abSubAt is the creation time of the subkeys of the tests, and abEnds the end of a binding made at adTime: 13
// calendar months after 2023-11-16 22:13:20 UTC.
var (
	abSubAt = adTime.Add(-time.Minute)
	abEnds  = time.Date(2024, 12, 16, 22, 13, 20, 0, time.UTC)
)

var abCapabilities = []struct {
	name string
	flag byte
}{{"sign", 0x02}, {"authenticate", 0x20}}

func TestAnAdoptedPrimaryOfEachKindMakesTheBindingOfThePage(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		k, a := fkAdopted(t, b)
		for _, c := range abCapabilities {
			t.Run(c.name, func(t *testing.T) {
				m := abRequest(t, b, abSubAt, nil)
				got := abBind(t, a, m.adopted(c.name, adTime))
				if got.Fingerprint() != m.fpHex() || got.Capability() != c.name || !got.Ends().Equal(abEnds) {
					t.Errorf("the binding is of %s for %q until %v", got.Fingerprint(), got.Capability(), got.Ends())
				}
				ps := splitPackets(t, got.Packets())
				if len(ps) != 2 || !bytes.Equal(ps[0].Raw, m.Packet) || !bytes.Equal(ps[1].Raw, got.Signature()) {
					t.Fatal("the packets are not the subkey of the request and the binding")
				}
				// the same binding by the tests' own writer: the four hashed subpackets in the order of the page, then
				// the issuer key ID and the back-signature
				fp := b.ent.PrimaryKey.Fingerprint
				hashed := encodeSubs([]sub{
					{Type: 2, Data: u32(uint32(adTime.Unix()))},
					{Type: 27, Data: []byte{c.flag}},
					{Type: 9, Critical: true, Data: u32(uint32(abEnds.Unix() - abSubAt.Unix()))},
					{Type: 33, Data: append([]byte{4}, fp...)},
				})
				unhashed := encodeSubs([]sub{{Type: 16, Data: fp[12:]}, {Type: 32, Data: m.BackBody}})
				want := adqSigned(t, b, "sub", 0x18, hashed, unhashed, adqSHA384, m.body())
				body := ps[1].Body
				tbs := adqTBS(t, adqPubBody(t, b), "sub", m.body(), body)
				if got.PlannedDigest() != sha256.Sum256(tbs) {
					t.Error("the digest of the binding is not that of the bytes that it hashes")
				}
				if !adqSHA384Verifies(t, b, tbs, got.Signature()) {
					t.Error("the binding does not verify with the standard library")
				}
				if b.name == "p384" { // an ECDSA value is random: everything before the values is compared
					n := 8 + len(hashed) + len(unhashed) + 2
					want, body = want[:n], body[:n]
				}
				if !bytes.Equal(body, want) {
					t.Errorf("the binding is\n% x, want\n% x", body, want)
				}
				if _, err := fkReadCertificate(slices.Concat(k.Certificate(), got.Packets())); err != nil {
					t.Errorf("the certificate with the two packets after it is not read: %v", err)
				}
			})
		}
	})
}

// Under a P-384 primary the two builders make one binding, and the reader of an answer takes it.
func TestAP384PrimaryBindsTheSameWayThroughBothBuilders(t *testing.T) {
	b := fkNamed(t, "p384")
	_, a := fkAdopted(t, b)
	std := fkStdSigner(t, b)
	m := abRequest(t, b, abSubAt, nil)
	adopted := abBind(t, a, m.adopted("sign", adTime))
	plain, err := openpgp.BindSubkey(rand.Reader, openpgp.BindParams{
		Primary: openpgp.PrimaryParams{Key: std, CreationTime: fkEpoch, CeremonyTime: adTime},
		Subkey:  m.Packet, BackSig: m.BackSig, Capability: "sign", ExpiresAt: abEnds,
	})
	if err != nil {
		t.Fatal(err)
	}
	x, y := parseSig(t, splitPackets(t, adopted.Packets())[1].Body), parseSig(t, splitPackets(t, plain)[1].Body)
	if !bytes.Equal(x.Fields, y.Fields) || !bytes.Equal(x.UnhashedRaw, y.UnhashedRaw) || !bytes.Equal(x.Tag, y.Tag) {
		t.Error("the two builders differ before the values of the signature")
	}
	primary, err := openpgp.NewPrimaryKey(std.Public().(*ecdsa.PublicKey), fkEpoch)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := openpgp.ReadSubkey(m.Packet)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openpgp.VerifyBinding(adopted.Signature(), primary, sk)
	if err != nil || !got.Embeds(m.BackSig) || !got.Ends().Equal(abEnds) {
		t.Errorf("VerifyBinding: %v", err)
	}
}

// The end follows the calendar: the last day of a shorter month when the month has no such day.
func TestTheEndOfAnAdoptedBindingIsThirteenCalendarMonths(t *testing.T) {
	b := fkNamed(t, "ed25519")
	_, a := fkAdopted(t, b)
	for _, c := range []struct{ at, ends time.Time }{
		{time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC), time.Date(2027, 12, 15, 12, 0, 0, 0, time.UTC)},
		{time.Date(2026, 1, 31, 1, 2, 3, 0, time.UTC), time.Date(2027, 2, 28, 1, 2, 3, 0, time.UTC)},
		{time.Date(2027, 1, 30, 1, 2, 3, 0, time.UTC), time.Date(2028, 2, 29, 1, 2, 3, 0, time.UTC)},
	} {
		m := abRequest(t, b, c.at.Add(-24*time.Hour), nil)
		if got := abBind(t, a, m.adopted("sign", c.at)); !got.Ends().Equal(c.ends) {
			t.Errorf("a binding of %v ends %v, want %v", c.at, got.Ends(), c.ends)
		}
	}
}

// Every refusal comes before the signer is asked.
func TestBindAdoptedSubkeyRefusesBeforeItSigns(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		k := fkRead(t, b.plain)
		std, calls := fkStdSigner(t, b), 0
		counted := fkSigner{pub: std.Public, sign: func(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
			calls++
			return std.Sign(r, d, o)
		}}
		a, err := openpgp.NewAdoptedIssuer(k, counted)
		if err != nil {
			t.Fatal(err)
		}
		m := abRequest(t, b, abSubAt, nil)
		good := m.adopted("sign", adTime)
		refused := func(what string, a *openpgp.AdoptedIssuer, p openpgp.AdoptedBindParams, kind error) {
			t.Helper()
			out, err := openpgp.BindAdoptedSubkey(rand.Reader, a, p)
			if !errors.Is(err, kind) || out != nil || calls != 0 {
				t.Errorf("%s: %v (a binding returned: %v, the signer asked %d times), want %v", what, err, out != nil, calls, kind)
			}
		}
		with := func(change func(*openpgp.AdoptedBindParams)) openpgp.AdoptedBindParams {
			p := good
			change(&p)
			return p
		}
		refused("no issuer", nil, good, openpgp.ErrParams)
		refused("an empty issuer", &openpgp.AdoptedIssuer{}, good, openpgp.ErrParams)
		for _, c := range []string{"", "encrypt", "certify", "Sign", "sign,authenticate"} {
			refused("the capability "+c, a, with(func(p *openpgp.AdoptedBindParams) { p.Capability = c }), openpgp.ErrParams)
		}
		for what, at := range map[string]time.Time{
			"a fraction of a second":             adTime.Add(time.Millisecond),
			"no time":                            {},
			"before the key":                     fkEpoch.Add(-time.Second),
			"the time of the newest signature":   fkEpoch,
			"an end after the last time a field": time.Date(2105, 12, 1, 0, 0, 0, 0, time.UTC),
		} {
			refused("the ceremony time: "+what, a, with(func(p *openpgp.AdoptedBindParams) { p.CeremonyTime = at }), openpgp.ErrParams)
		}
		refused("a subkey made after the ceremony", a, abRequest(t, b, adTime.Add(time.Second), nil).adopted("sign", adTime), openpgp.ErrRequest)
		refused("no subkey", a, with(func(p *openpgp.AdoptedBindParams) { p.Subkey = nil }), openpgp.ErrForm)
		refused("a primary key packet as the subkey", a, with(func(p *openpgp.AdoptedBindParams) { p.Subkey = wrap(tagPublicKey, m.body()) }), openpgp.ErrForm)
		refused("an Ed25519 subkey", a, with(func(p *openpgp.AdoptedBindParams) {
			p.Subkey = wrap(tagSubkey, adqPubBody(t, fkNamed(t, "ed25519")))
		}), openpgp.ErrAlgorithm)

		refused("no back-signature", a, with(func(p *openpgp.AdoptedBindParams) { p.BackSig = nil }), openpgp.ErrRequest)
		refused("the back-signature of another subkey", a, with(func(p *openpgp.AdoptedBindParams) { p.BackSig = abRequest(t, b, abSubAt, nil).BackSig }), openpgp.ErrRequest)
		for _, o := range fkBases(t) {
			if o != b {
				refused("a back-signature over the "+o.name+" primary", a, with(func(p *openpgp.AdoptedBindParams) {
					p.BackSig = abRequestOf(t, o, m.Key, abSubAt, nil).BackSig
				}), openpgp.ErrRequest)
			}
		}
		for what, tweak := range map[string]func(*sigSpec){
			"of type 0x18":                   func(sp *sigSpec) { sp.Type = 0x18 },
			"with SHA-256":                   func(sp *sigSpec) { sp.Hash = 8 },
			"made after the ceremony":        func(sp *sigSpec) { sp.Hashed[0].Data = u32(uint32(adTime.Unix()) + 1) },
			"without the issuer key ID":      func(sp *sigSpec) { sp.Unhashed = nil },
			"with one more subpacket":        func(sp *sigSpec) { sp.Hashed = append(sp.Hashed, sub{Type: 30, Data: []byte{1}}) },
			"with an unhashed area too long": func(sp *sigSpec) { sp.LongLengths = true },
			"with a wrong hash tag":          func(sp *sigSpec) { sp.TagXOR = [2]byte{1, 0} },
		} {
			refused("a back-signature "+what, a, abRequest(t, b, abSubAt, tweak).adopted("sign", adTime), openpgp.ErrRequest)
		}
		if pk, ok := std.(*ecdsa.PrivateKey); ok {
			refused("the primary's own key", a, abRequestOf(t, b, pk, abSubAt, nil).adopted("sign", adTime), openpgp.ErrRequest)
		}
		// the control: the same request is bound, with one call of the signer
		if _, err := openpgp.BindAdoptedSubkey(rand.Reader, a, good); err != nil || calls != 1 {
			t.Errorf("the control: %v, the signer asked %d times", err, calls)
		}
	})
}

// A signer that fails, answers another signature or was wiped gives no binding.
func TestBindAdoptedSubkeyReturnsNothingWhenTheSignerIsFaulty(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		k := fkRead(t, b.plain)
		std, broken := fkStdSigner(t, b), errors.New("the card is gone")
		m := abRequest(t, b, abSubAt, nil).adopted("sign", adTime)
		for what, sign := range map[string]func(io.Reader, []byte, crypto.SignerOpts) ([]byte, error){
			"a signer that fails": func(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) { return nil, broken },
			"a signature over another digest": func(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
				d[0] ^= 1
				return std.Sign(r, d, o)
			},
		} {
			a, err := openpgp.NewAdoptedIssuer(k, fkSigner{pub: std.Public, sign: sign})
			if err != nil {
				t.Fatal(err)
			}
			out, err := openpgp.BindAdoptedSubkey(rand.Reader, a, m)
			if !errors.Is(err, openpgp.ErrSignature) || out != nil {
				t.Errorf("%s: %v", what, err)
			}
			if strings.Contains(what, "fails") && !errors.Is(err, broken) {
				t.Errorf("%s: the cause is lost: %v", what, err)
			}
		}
		sec, err := k.OpenSecret(nil)
		if err != nil {
			t.Fatal(err)
		}
		a, err := openpgp.NewAdoptedIssuer(k, sec.Signer())
		if err != nil {
			t.Fatal(err)
		}
		sec.Wipe()
		if out, err := openpgp.BindAdoptedSubkey(rand.Reader, a, m); !errors.Is(err, openpgp.ErrSecretWiped) || out != nil {
			t.Errorf("a wiped secret: %v", err)
		}
	})
}

// The set of a day-to-day card, a signing and an authentication subkey of one ceremony, merged by one call.
func TestMergeBindingsAddsTheSubkeysAtTheEndAndChangesNothingElse(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		k, a := fkAdopted(t, b)
		old := k.Certificate()
		sm, am := abRequest(t, b, abSubAt, nil), abRequest(t, b, abSubAt, nil)
		// a header in another form is read, and the certificate gets the shortest one
		sm.Packet = wrapLong(tagSubkey, sm.body())
		s, au := abBind(t, a, sm.adopted("sign", adTime)), abBind(t, a, am.adopted("authenticate", adTime))
		cert := abMerge(t, old, s, au)
		if want := slices.Concat(old, wrap(tagSubkey, sm.body()), s.Signature(), wrap(tagSubkey, am.body()), au.Signature()); !bytes.Equal(cert, want) {
			t.Fatal("the result is not the old certificate, byte for byte, with the four packets after it")
		}
		if !bytes.Equal(abMerge(t, abMerge(t, old, s), au), cert) {
			t.Error("two merges give another certificate than one")
		}
		if err := openpgp.CertExtends(old, cert); err != nil {
			t.Error(err)
		}
		k2, err := fkReadCertificate(cert)
		if err != nil {
			t.Fatal(err)
		}
		if len(k2.Subkeys) != len(k.Subkeys)+2 || len(k2.UserIDs) != len(k.UserIDs) {
			t.Fatalf("%d subkeys and %d user IDs", len(k2.Subkeys), len(k2.UserIDs))
		}
		for i, w := range []struct {
			fp   string
			flag uint8
		}{{sm.fpHex(), 0x02}, {am.fpHex(), 0x20}} {
			got := k2.Subkeys[len(k.Subkeys)+i]
			if got.Fingerprint != w.fp || got.Flags != w.flag || !got.Expires.Equal(abEnds) || !got.BoundAt.Equal(adTime) || got.Revoked || !got.InCertificate {
				t.Errorf("subkey %d reads as %+v", i, got)
			}
		}
		ents, err := pgp.ReadKeyRing(bytes.NewReader(cert))
		if err != nil || len(ents) != 1 || len(ents[0].Subkeys) != len(k.Subkeys)+2 {
			t.Errorf("go-crypto: %v", err)
		}
	})
}

func TestMergeBindingsRefuses(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		k, a := fkAdopted(t, b)
		cert := k.Certificate()
		m := abRequest(t, b, abSubAt, nil)
		bound := abBind(t, a, m.adopted("sign", adTime))
		refused := func(what string, cert []byte, d openpgp.HeldDigest, kind error, bs ...*openpgp.AdoptedBinding) {
			t.Helper()
			out, err := openpgp.MergeBindings(cert, d, bs...)
			if !errors.Is(err, kind) || out != nil {
				t.Errorf("%s: %v (bytes returned: %v), want %v", what, err, out != nil, kind)
			}
		}
		refused("no binding", cert, fkDigest(cert), openpgp.ErrParams)
		refused("a nil binding", cert, fkDigest(cert), openpgp.ErrParams, bound, nil)
		refused("an empty binding", cert, fkDigest(cert), openpgp.ErrParams, &openpgp.AdoptedBinding{})
		refused("no digest", cert, openpgp.HeldDigest{}, openpgp.ErrParams, bound)
		refused("one binding twice", cert, fkDigest(cert), openpgp.ErrMerge, bound, bound)
		again := abBind(t, a, m.adopted("authenticate", adTime))
		refused("two bindings of one subkey", cert, fkDigest(cert), openpgp.ErrMerge, bound, again)
		// the same key with another creation time is another fingerprint and still the same key
		redated := abBind(t, a, abRequestOf(t, b, m.Key, abSubAt.Add(-time.Hour), nil).adopted("sign", adTime))
		refused("two bindings of one key with two creation times", cert, fkDigest(cert), openpgp.ErrMerge, bound, redated)

		merged := abMerge(t, cert, bound)
		refused("the digest of another certificate", merged, fkDigest(cert), openpgp.ErrAdoptedCertificate, bound)
		refused("the same binding again", merged, fkDigest(merged), openpgp.ErrMerge, bound)
		refused("another binding of a subkey that is there", merged, fkDigest(merged), openpgp.ErrMerge, again)
		refused("the key of a subkey that is there", merged, fkDigest(merged), openpgp.ErrMerge, redated)
		for _, o := range fkBases(t) {
			if o != b {
				other := fkRead(t, o.plain).Certificate()
				refused("the certificate of the "+o.name+" primary", other, fkDigest(other), openpgp.ErrMerge, bound)
			}
		}

		// the builder refuses the subkey that is there too, before it signs, and also when it is revoked
		k2, err := fkReadCertificate(merged)
		if err != nil {
			t.Fatal(err)
		}
		a2, err := openpgp.NewAdoptedIssuer(k2, fkStdSigner(t, b))
		if err != nil {
			t.Fatal(err)
		}
		later := adTime.Add(time.Hour)
		planned, err := openpgp.PlanSubkeyRevocation(k2, later, m.fpHex(), openpgp.Superseded)
		if err != nil {
			t.Fatal(err)
		}
		rev, err := openpgp.RevokeAdoptedSubkey(rand.Reader, a2, planned)
		if err != nil {
			t.Fatal(err)
		}
		revoked, err := openpgp.MergeLoose(merged, fkDigest(merged), rev)
		if err != nil {
			t.Fatal(err)
		}
		k3, err := fkReadCertificate(revoked)
		if err != nil {
			t.Fatal(err)
		}
		a3, err := openpgp.NewAdoptedIssuer(k3, fkStdSigner(t, b))
		if err != nil {
			t.Fatal(err)
		}
		for what, i := range map[string]*openpgp.AdoptedIssuer{"a subkey that is there": a2, "a revoked subkey that is there": a3} {
			for _, at := range []time.Time{abSubAt, abSubAt.Add(-time.Hour)} {
				out, err := openpgp.BindAdoptedSubkey(rand.Reader, i, abRequestOf(t, b, m.Key, at, nil).adopted("sign", later.Add(time.Hour)))
				if !errors.Is(err, openpgp.ErrRequest) || out != nil {
					t.Errorf("%s, created %v: %v", what, at, err)
				}
			}
		}

		// a primary that was revoked after the binding was made
		kr, err := openpgp.PlanKeyRevocation(k, adTime, openpgp.Compromised)
		if err != nil {
			t.Fatal(err)
		}
		krs, err := openpgp.RevokeAdoptedKey(rand.Reader, a, kr)
		if err != nil {
			t.Fatal(err)
		}
		dead := fkWithKeySig(t, cert, krs.Signature())
		refused("a revoked primary", dead, fkDigest(dead), openpgp.ErrParams, bound)
	})
}

// What is bound can be merged: the limits of the reader are counted before the signer is asked, and exactly.
func TestBindAdoptedSubkeyCountsTheRoomOfTheCertificate(t *testing.T) {
	b := fkNamed(t, "ed25519")
	k, a := fkAdopted(t, b)
	cert := k.Certificate()
	m := abRequest(t, b, abSubAt, nil)
	grown, err := fkReadCertificate(abMerge(t, cert, abBind(t, a, m.adopted("sign", adTime))))
	if err != nil {
		t.Fatal(err)
	}
	charge := openpgp.SnapshotHashed(grown) - openpgp.SnapshotHashed(k)
	if real, err := openpgp.ReaderHashCharge(grown.Certificate()); err != nil || real != openpgp.SnapshotHashed(grown) {
		t.Errorf("the reader charges %d, the snapshot holds %d (%v)", real, openpgp.SnapshotHashed(grown), err)
	}
	for over, want := range map[int64]error{0: nil, 1: openpgp.ErrAdoptionLimit} {
		near := fkRead(t, b.plain)
		openpgp.SetSnapshotHashed(near, openpgp.MaxForeignHashedBytes-charge+over)
		i, err := openpgp.NewAdoptedIssuer(near, fkStdSigner(t, b))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := openpgp.BindAdoptedSubkey(rand.Reader, i, m.adopted("sign", adTime)); !errors.Is(err, want) {
			t.Errorf("%d bytes over the budget of hashing: %v, want %v", over, err, want)
		}
	}

	// the number of subkeys
	var full []*openpgp.AdoptedBinding
	for i := len(k.Subkeys); i < openpgp.MaxForeignSubkeys; i++ {
		full = append(full, abBind(t, a, abRequest(t, b, abSubAt, nil).adopted("sign", adTime)))
	}
	one := abBind(t, a, m.adopted("sign", adTime))
	if out, err := openpgp.MergeBindings(cert, fkDigest(cert), append(slices.Clone(full), one)...); !errors.Is(err, openpgp.ErrMerge) || !errors.Is(err, openpgp.ErrForeignLimit) || out != nil {
		t.Errorf("one subkey more than the reader takes, merged: %v", err)
	}
	kf, err := fkReadCertificate(abMerge(t, cert, full...))
	if err != nil {
		t.Fatal(err)
	}
	af, err := openpgp.NewAdoptedIssuer(kf, fkStdSigner(t, b))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := openpgp.BindAdoptedSubkey(rand.Reader, af, m.adopted("sign", adTime.Add(time.Hour))); !errors.Is(err, openpgp.ErrAdoptionLimit) || out != nil {
		t.Errorf("one subkey more than the reader takes, bound: %v", err)
	}
}

// gpgv and sqv read the merged certificate of an adopted key and take a signature by its new signing subkey.
func TestGpgvAndSqvTakeANewSubkeyOfAnAdoptedPrimary(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		now := nowSec()
		adoptedAt, boundAt := now.Add(-3*time.Hour), now.Add(-2*time.Hour)
		ak := adMake(t, b)
		old, _ := adAdopt(t, ak, false, adoptedAt)
		k, err := fkReadCertificate(old)
		if err != nil {
			t.Fatal(err)
		}
		a, err := openpgp.NewAdoptedIssuer(k, fkStdSigner(t, b))
		if err != nil {
			t.Fatal(err)
		}
		sm, am := abRequest(t, b, boundAt.Add(-time.Minute), nil), abRequest(t, b, boundAt.Add(-time.Minute), nil)
		s, au := abBind(t, a, sm.adopted("sign", boundAt)), abBind(t, a, am.adopted("authenticate", boundAt))
		cert := abMerge(t, old, s, au)
		fp := k.Primary.Fingerprint
		sign := func(m subkeyMaterial, at time.Time) []byte { return world{sub: m}.signMessage(t, at, message) }

		good := sign(sm, now.Add(-time.Hour))
		if err := verifier.GPGVVerify(t, cert, good, message, fp); err != nil {
			t.Errorf("gpgv: %v", err)
		}
		if err := verifier.SQVVerify(t, cert, good, message, fp, now); err != nil {
			t.Errorf("sqv: %v", err)
		}
		// the controls: without the binding, for the other capability, and of a changed message
		for what, c := range map[string]struct{ cert, sig, msg []byte }{
			"the certificate before the merge":       {old, good, message},
			"a signature by the authentication key":  {cert, sign(am, now.Add(-time.Hour)), message},
			"a changed message":                      {cert, good, append(bytes.Clone(message), '!')},
			"the subkey with no binding after it":    {slices.Concat(old, sm.Packet), good, message},
			"the subkey with the binding of another": {slices.Concat(fkRead(t, b.plain).Certificate(), sm.Packet, au.Signature()), good, message},
		} {
			if gpgvAccepts(t, c.cert, c.sig, c.msg, fp) {
				t.Errorf("gpgv accepts %s", what)
			}
			if sqvAccepts(t, c.cert, c.sig, c.msg, fp, now) {
				t.Errorf("sqv accepts %s", what)
			}
		}
		// the subkey ends when the binding says, before the primary does
		at := s.Ends().Add(2 * time.Hour)
		if err := verifier.SQVVerify(t, cert, sign(sm, s.Ends().Add(-time.Hour)), message, fp, at); err != nil {
			t.Errorf("sqv refuses a signature an hour before the end: %v", err)
		}
		if sqvAccepts(t, cert, sign(sm, s.Ends().Add(time.Hour)), message, fp, at) {
			t.Error("sqv accepts a signature an hour after the end")
		}
		// the primary signs as before
		own, err := openpgp.DetachedSignatureFor(rand.Reader, a, now.Add(-time.Hour), message)
		if err != nil {
			t.Fatal(err)
		}
		if !gpgvAccepts(t, cert, own, message, fp) || !sqvAccepts(t, cert, own, message, fp, now) {
			t.Error("a signature by the primary is refused with the merged certificate")
		}
	})
}
