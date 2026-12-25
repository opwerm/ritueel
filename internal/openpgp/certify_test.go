package openpgp_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"

	"ritueel.id/ritueel/internal/openpgp"
)

// certWorld is a primary of a person that vouches (the issuer) and a new one (the target).
type certWorld struct {
	iss, tgt madePerson
	at       time.Time
}

func newCertWorld(t testing.TB) certWorld {
	t.Helper()
	return certWorld{iss: makePerson(t, personParams(ceremony)), tgt: makePerson(t, personParams(ceremony)), at: ceremony}
}

func (w certWorld) params() openpgp.CertificationParams {
	return openpgp.CertificationParams{CeremonyTime: w.at, UserIDs: []string{personHome, personWork}}
}

func (w certWorld) certify(t testing.TB) []*openpgp.Certification {
	t.Helper()
	return certify(t, w.iss.k, w.iss.a, w.tgt.k, w.params())
}

func certify(t testing.TB, issuer *openpgp.ForeignKey, a *openpgp.AdoptedIssuer, target *openpgp.ForeignKey, p openpgp.CertificationParams) []*openpgp.Certification {
	t.Helper()
	plan, err := openpgp.PlanCertification(issuer, target, p)
	if err != nil {
		t.Fatalf("PlanCertification: %v", err)
	}
	certs, err := openpgp.Certify(rand.Reader, a, plan)
	if err != nil {
		t.Fatalf("Certify: %v", err)
	}
	return certs
}

// personData is what a signature of a user ID of a primary of P-384 covers first.
func personData(m madePerson, text string) [][]byte {
	return [][]byte{hashPrefix(&m.s.key.PublicKey, m.p.CreationTime), {0xB4, 0, 0, 0, byte(len(text))}, []byte(text)}
}

func TestACertificationHasTheSubpacketsOfThePageAndIsReadBack(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	calls := w.iss.s.calls
	plan, err := openpgp.PlanCertification(w.iss.k, w.tgt.k, w.params())
	if err != nil {
		t.Fatal(err)
	}
	if w.iss.s.calls != calls {
		t.Fatal("the planning asked the signer")
	}
	certs, err := openpgp.Certify(rand.Reader, w.iss.a, plan)
	if err != nil {
		t.Fatal(err)
	}
	planned := plan.Certifications()
	if len(certs) != 2 || len(planned) != 2 || w.iss.s.calls != calls+2 {
		t.Fatalf("%d certifications, %d planned", len(certs), len(planned))
	}
	issFP := fingerprint(&w.iss.s.key.PublicKey, w.iss.p.CreationTime)
	end := w.at.AddDate(0, 13, 0)
	for i, text := range []string{personHome, personWork} {
		c := certs[i]
		ps := splitPackets(t, c.Signature())
		sig := parseSig(t, ps[0].Body)
		if ps[0].Body[1] != 0x10 || ps[0].Body[3] != 9 {
			t.Errorf("type %#x, hash %d", ps[0].Body[1], ps[0].Body[3])
		}
		if got := types(sig.Hashed); !bytes.Equal(got, []byte{2, 3, 33}) {
			t.Errorf("hashed %v", got)
		}
		if got := critical(sig.Hashed); !bytes.Equal(got, []byte{3}) {
			t.Errorf("critical %v", got)
		}
		if got := types(sig.Unhashed); !bytes.Equal(got, []byte{16}) {
			t.Errorf("unhashed %v", got)
		}
		if !bytes.Equal(find(t, sig.Hashed, 2).Data, u32(uint32(w.at.Unix()))) ||
			!bytes.Equal(find(t, sig.Hashed, 3).Data, u32(uint32(end.Unix()-w.at.Unix()))) {
			t.Error("the times")
		}
		if !verifySig(t, &w.iss.s.key.PublicKey, ps[0].Body, personData(w.tgt, text)...) {
			t.Error("does not verify by the formula")
		}
		if d := adDigest(t, c.Signature(), personData(w.tgt, text)...); d != planned[i].TBSSHA256 || d != c.SignedSHA256() {
			t.Error("not over the planned bytes")
		}
		if c.UserID() != text || c.Issuer() != hexLower(issFP) || c.Target() != planned[i].Target || planned[i].Issuer != c.Issuer() ||
			!c.Created().Equal(w.at) || !c.Expires().Equal(end) || !planned[i].Expires.Equal(end) {
			t.Errorf("what is told of it: %+v", planned[i])
		}
		if c.ValidAt(w.at.Add(-time.Second)) || !c.ValidAt(w.at) || !c.ValidAt(end.Add(-time.Second)) || c.ValidAt(end) {
			t.Error("ValidAt")
		}
		got, err := openpgp.ReadCertification(c.Signature(), w.iss.k, w.tgt.k, text)
		if err != nil || got.SignedSHA256() != c.SignedSHA256() || !got.Expires().Equal(end) {
			t.Errorf("ReadCertification: %v", err)
		}
	}
}

func TestAnAdoptedKeyOfEachAlgorithmCertifiesAPerson(t *testing.T) {
	t.Parallel()
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		t.Parallel()
		ak := adMake(t, b)
		tgt := makePerson(t, personParams(ceremony))
		certs := certify(t, ak.k, ak.a, tgt.k, openpgp.CertificationParams{CeremonyTime: ceremony, UserIDs: []string{personHome}})
		file, err := openpgp.CertificationFile(certs...)
		if err != nil {
			t.Fatal(err)
		}
		got, err := openpgp.ReadCertificationFile(file, ak.k, tgt.k)
		if err != nil || len(got) != 1 || !bytes.Equal(got[0].Signature(), certs[0].Signature()) {
			t.Fatalf("ReadCertificationFile: %v", err)
		}
		merged, err := openpgp.MergeCertifications(tgt.cert, certs...)
		if err != nil {
			t.Fatal(err)
		}
		assertGoCryptoCertified(t, merged, ak.k.Certificate(), personHome)
	})
}

// assertGoCryptoCertified has go-crypto read both certificates and verify the certification of the user ID.
func assertGoCryptoCertified(t testing.TB, merged, issuer []byte, text string) {
	t.Helper()
	read := func(b []byte) *pgp.Entity {
		ents, err := pgp.ReadKeyRing(bytes.NewReader(b))
		if err != nil || len(ents) != 1 {
			t.Fatalf("go-crypto: %v", err)
		}
		return ents[0]
	}
	e, by := read(merged), read(issuer)
	id := e.Identities[text]
	if id == nil {
		t.Fatalf("go-crypto has not the user ID %q", text)
	}
	for _, sig := range id.Signatures {
		if byte(sig.SigType) == 0x10 && by.PrimaryKey.VerifyUserIdSignature(text, e.PrimaryKey, sig) == nil {
			return
		}
	}
	t.Errorf("go-crypto finds no certification of %q by the issuer", text)
}

func TestMergingCertificationsKeepsEveryPacketAndPutsEachAfterItsUserID(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	certs := w.certify(t)
	merged, err := openpgp.MergeCertifications(w.tgt.cert, certs...)
	if err != nil {
		t.Fatal(err)
	}
	old := splitPackets(t, w.tgt.cert)
	got := splitPackets(t, merged)
	want := [][]byte{old[0].Body, old[1].Body, old[2].Body, splitPackets(t, certs[0].Signature())[0].Body,
		old[3].Body, old[4].Body, splitPackets(t, certs[1].Signature())[0].Body}
	if len(got) != len(want) {
		t.Fatalf("%d packets", len(got))
	}
	for i := range want {
		if !bytes.Equal(got[i].Body, want[i]) {
			t.Errorf("packet %d is not the one expected", i)
		}
	}
	for _, text := range []string{personHome, personWork} {
		assertGoCryptoCertified(t, merged, w.iss.cert, text)
	}
	// a certification of another issuer goes into the certificate that holds one already
	third := makePerson(t, personParams(ceremony))
	more := certify(t, third.k, third.a, w.tgt.k, w.params())
	twice, err := openpgp.MergeCertifications(merged, more...)
	if err != nil {
		t.Fatal(err)
	}
	if err := openpgp.CertExtends(merged, twice); err != nil {
		t.Error(err)
	}
	assertGoCryptoCertified(t, twice, w.iss.cert, personHome)
	assertGoCryptoCertified(t, twice, third.cert, personHome)
	// the reader of a certificate holds only what the primary signed
	if _, err := fkReadCertificate(merged); !errors.Is(err, openpgp.ErrAdoptedCertificate) {
		t.Errorf("ReadForeignCertificate of the merged certificate: %v", err)
	}
}

func TestAMergeOfCertificationsIsRefused(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	certs := w.certify(t)
	merged, err := openpgp.MergeCertifications(w.tgt.cert, certs...)
	if err != nil {
		t.Fatal(err)
	}
	ps := splitPackets(t, w.tgt.cert)
	one := slices.Concat(wrap(6, ps[0].Body), wrap(13, ps[1].Body), wrap(2, ps[2].Body))
	for name, c := range map[string]struct {
		cert  []byte
		certs []*openpgp.Certification
		kind  error
	}{
		"nothing":             {w.tgt.cert, nil, openpgp.ErrParams},
		"a nil":               {w.tgt.cert, []*openpgp.Certification{nil}, openpgp.ErrParams},
		"a zero one":          {w.tgt.cert, []*openpgp.Certification{{}}, openpgp.ErrParams},
		"no certificate":      {nil, certs, openpgp.ErrCertification},
		"not packets":         {[]byte("no"), certs, openpgp.ErrCertification},
		"too long":            {make([]byte, openpgp.MaxForeignKeyBytes+1), certs, openpgp.ErrCertification},
		"a secret key":        {slices.Concat(w.tgt.cert, wrap(7, []byte{4})), certs, openpgp.ErrCertification},
		"another key":         {w.iss.cert, certs, openpgp.ErrCertification},
		"without the user ID": {one, certs, openpgp.ErrCertification},
	} {
		assertRefused(t, name, func() ([]byte, error) { return openpgp.MergeCertifications(c.cert, c.certs...) }, c.kind)
	}
	// two signatures over the same bytes are one certification, and none is dropped in silence
	other := w.certify(t)
	for name, c := range map[string]struct {
		cert  []byte
		certs []*openpgp.Certification
	}{
		"given twice":                    {w.tgt.cert, []*openpgp.Certification{certs[0], certs[1], certs[0]}},
		"another signature after":        {w.tgt.cert, []*openpgp.Certification{certs[0], certs[1], other[0], other[1]}},
		"in the certificate already":     {merged, certs},
		"another one in the certificate": {merged, other},
	} {
		assertRefused(t, name, func() ([]byte, error) { return openpgp.MergeCertifications(c.cert, c.certs...) }, openpgp.ErrCertification)
	}
}

func TestACertificationFileIsTheKeyThenEachUserIDWithItsSelfCertificationAndCertifications(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	certs := w.certify(t)
	file, err := openpgp.CertificationFile(certs...)
	if err != nil {
		t.Fatal(err)
	}
	ps := splitPackets(t, file)
	cert := splitPackets(t, w.tgt.cert)
	if !bytes.Equal(tags(ps), []byte{6, 13, 2, 2, 13, 2, 2}) || !bytes.Equal(ps[0].Body, cert[0].Body) ||
		!bytes.Equal(ps[2].Body, cert[2].Body) || !bytes.Equal(ps[5].Body, cert[4].Body) {
		t.Fatalf("tags %v, or the key or a self-certification is not the one of the target", tags(ps))
	}
	got, err := openpgp.ReadCertificationFile(file, w.iss.k, w.tgt.k)
	if err != nil || len(got) != 2 {
		t.Fatalf("ReadCertificationFile: %v", err)
	}
	other := newCertWorld(t)
	for name, cs := range map[string][]*openpgp.Certification{
		"nothing":     nil,
		"a nil":       {nil},
		"a zero one":  {{}},
		"two issuers": {certs[0], certify(t, other.iss.k, other.iss.a, w.tgt.k, w.params())[1]},
		"two targets": {certs[0], certify(t, w.iss.k, w.iss.a, other.tgt.k, w.params())[1]},
	} {
		assertRefused(t, name, func() ([]byte, error) { return openpgp.CertificationFile(cs...) }, openpgp.ErrParams)
	}
	key := wrap(6, ps[0].Body)
	uid1, self1, sig1 := wrap(13, ps[1].Body), wrap(2, ps[2].Body), wrap(2, ps[3].Body)
	uid2, self2, sig2 := wrap(13, ps[4].Body), wrap(2, ps[5].Body), wrap(2, ps[6].Body)
	bad := bytes.Clone(self1)
	bad[len(bad)-1] ^= 1
	revocation := w.selfSpec(personHome, w.at)
	revocation.Type = 0x30
	variant := w.certify(t)[0].Signature() // another signature over the same bytes
	later := w.params()
	later.CeremonyTime = later.CeremonyTime.Add(time.Second)
	again := certify(t, w.iss.k, w.iss.a, w.tgt.k, later)[0].Signature()
	// the writer refuses a certification that is given twice, or with a variant of it
	for name, cs := range map[string][]*openpgp.Certification{
		"twice":     {certs[0], certs[1], certs[0]},
		"a variant": append(slices.Clone(certs), w.certify(t)...),
	} {
		assertRefused(t, name, func() ([]byte, error) { return openpgp.CertificationFile(cs...) }, openpgp.ErrParams)
	}
	for name, f := range map[string][]byte{
		"empty":                            nil,
		"too long":                         make([]byte, 128<<10+1),
		"not packets":                      []byte("no"),
		"the key alone":                    key,
		"no key":                           slices.Concat(uid1, self1, sig1),
		"the key of the issuer":            slices.Concat(wrap(6, splitPackets(t, w.iss.cert)[0].Body), uid1, self1, sig1),
		"a long header":                    slices.Concat(key, wrapLong(13, ps[1].Body), self1, sig1),
		"a long header of the self":        slices.Concat(key, uid1, wrapLong(2, ps[2].Body), sig1),
		"a user ID alone":                  slices.Concat(key, uid1),
		"no self-certification":            slices.Concat(key, uid1, sig1),
		"no certification":                 slices.Concat(key, uid1, self1),
		"no certification before the next": slices.Concat(key, uid1, self1, uid2, self2, sig2),
		"the certification first":          slices.Concat(key, uid1, sig1, self1),
		"the self of the other user ID":    slices.Concat(key, uid1, self2, sig1),
		"the self of the issuer":           slices.Concat(key, uid1, wrap(2, splitPackets(t, w.iss.cert)[2].Body), sig1),
		"a self that does not verify":      slices.Concat(key, uid1, bad, sig1),
		"a revocation as the self":         slices.Concat(key, uid1, revocation.build(t), sig1),
		"two self-certifications":          slices.Concat(key, uid1, self1, self1, sig1),
		"a certification twice":            slices.Concat(key, uid1, self1, sig1, sig1),
		"a certification and its variant":  slices.Concat(key, uid1, self1, sig1, variant),
		"a user ID twice":                  slices.Concat(key, uid1, self1, sig1, uid1, self1, again),
		"the certification of the next":    slices.Concat(key, uid1, self1, sig2),
		"a byte after":                     slices.Concat(key, uid1, self1, sig1, []byte{0}),
		"a packet after":                   slices.Concat(key, uid1, self1, sig1, key),
		"the certificate":                  w.tgt.cert,
	} {
		got, err := openpgp.ReadCertificationFile(f, w.iss.k, w.tgt.k)
		if !errors.Is(err, openpgp.ErrCertification) || got != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a self-certification that the certificate of the target does not hold now is taken when it verifies
	renewed := w.selfSpec(personHome, w.at).build(t)
	if _, err := openpgp.ReadCertificationFile(slices.Concat(key, uid1, renewed, sig1, again), w.iss.k, w.tgt.k); err != nil {
		t.Errorf("another self-certification, two certifications: %v", err)
	}
}

// selfSpec is a self-certification of a user ID of the target, built by the tests' own code. It gives the key the
// end that the other self-certifications of the target give it.
func (w certWorld) selfSpec(text string, at time.Time) sigSpec {
	fp := fingerprint(&w.tgt.s.key.PublicKey, w.tgt.p.CreationTime)
	return sigSpec{
		Type: 0x13,
		Hashed: []sub{
			{Type: 2, Data: u32(uint32(at.Unix()))},
			{Type: 9, Data: u32(uint32(w.tgt.p.ExpiresAt.Unix() - w.tgt.p.CreationTime.Unix()))},
			{Type: 33, Data: append([]byte{4}, fp...)},
		},
		Unhashed: []sub{{Type: 16, Data: fp[12:]}},
		Data:     personData(w.tgt, text),
		Key:      w.tgt.s.key,
	}
}

func TestACertificationFileCarriesTheNewestSelfCertificationOnce(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	params := openpgp.CertificationParams{CeremonyTime: w.at, UserIDs: []string{personHome}}
	old := certify(t, w.iss.k, w.iss.a, w.tgt.k, params)
	// the target renews the self-certification of its first user ID
	renewed := w.selfSpec(personHome, w.at.Add(time.Minute)).build(t)
	ps := splitPackets(t, w.tgt.cert)
	k, err := fkReadCertificate(slices.Concat(wrap(6, ps[0].Body), wrap(13, ps[1].Body), wrap(2, ps[2].Body), renewed,
		wrap(13, ps[3].Body), wrap(2, ps[4].Body)))
	if err != nil {
		t.Fatal(err)
	}
	params.CeremonyTime = w.at.Add(time.Second)
	newer := certify(t, w.iss.k, w.iss.a, k, params)
	for name, certs := range map[string][]*openpgp.Certification{
		"the newer one last":  {old[0], newer[0]},
		"the newer one first": {newer[0], old[0]},
	} {
		file, err := openpgp.CertificationFile(certs...)
		if err != nil {
			t.Fatal(err)
		}
		got := splitPackets(t, file)
		if !bytes.Equal(tags(got), []byte{6, 13, 2, 2, 2}) || !bytes.Equal(wrap(2, got[2].Body), renewed) {
			t.Errorf("%s: tags %v, or the self-certification is not the newest", name, tags(got))
		}
		if read, err := openpgp.ReadCertificationFile(file, w.iss.k, w.tgt.k); err != nil || len(read) != 2 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// testPerson is a primary of a person that is a test key.
func testPerson(t testing.TB) madePerson {
	t.Helper()
	p := personParams(ceremony)
	p.Test = true
	p.UserIDs = []openpgp.NewIdentity{{Name: "Example Person (TEST ONLY)", Address: "person@example.org"}}
	return makePerson(t, p)
}

func TestATestKeyAndARealKeyDoNotCertifyEachOther(t *testing.T) {
	t.Parallel()
	const testText = "Example Person (TEST ONLY) <person@example.org>"
	issTest, tgtTest := testPerson(t), testPerson(t)
	real := newCertWorld(t)
	// the control: two test keys
	testCerts := certify(t, issTest.k, issTest.a, tgtTest.k, openpgp.CertificationParams{CeremonyTime: ceremony, UserIDs: []string{testText}})
	file, err := openpgp.CertificationFile(testCerts...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openpgp.ReadCertificationFile(file, issTest.k, tgtTest.k); err != nil {
		t.Fatalf("the control: %v", err)
	}
	for name, c := range map[string]struct {
		w    certWorld
		text string
	}{
		"a test key to a real key": {certWorld{iss: issTest, tgt: real.tgt, at: ceremony}, personHome},
		"a real key to a test key": {certWorld{iss: real.iss, tgt: tgtTest, at: ceremony}, testText},
	} {
		plan, err := openpgp.PlanCertification(c.w.iss.k, c.w.tgt.k, openpgp.CertificationParams{CeremonyTime: ceremony, UserIDs: []string{c.text}})
		if !errors.Is(err, openpgp.ErrParams) || plan != nil {
			t.Errorf("%s: PlanCertification: %v", name, err)
		}
		pkt := c.w.otherSpec(c.text).build(t)
		if got, err := openpgp.ReadCertification(pkt, c.w.iss.k, c.w.tgt.k, c.text); !errors.Is(err, openpgp.ErrCertification) || got != nil {
			t.Errorf("%s: ReadCertification: %v", name, err)
		}
		cert := splitPackets(t, c.w.tgt.cert)
		f := slices.Concat(wrap(6, cert[0].Body), wrap(13, cert[1].Body), wrap(2, cert[2].Body), pkt)
		if got, err := openpgp.ReadCertificationFile(f, c.w.iss.k, c.w.tgt.k); !errors.Is(err, openpgp.ErrCertification) || got != nil {
			t.Errorf("%s: ReadCertificationFile: %v", name, err)
		}
	}
	// a key with a user ID of each kind is neither a test key nor a real one
	ps := splitPackets(t, real.tgt.cert)
	other := "Other Person (TEST ONLY) <other@example.org>"
	k, err := fkReadCertificate(slices.Concat(real.tgt.cert, wrap(13, []byte(other)), real.selfSpec(other, ceremony).build(t)))
	if err != nil || len(k.UserIDs) != (len(ps)-1)/2+1 {
		t.Fatalf("the mixed key: %v", err)
	}
	for name, keys := range map[string][2]*openpgp.ForeignKey{"a mixed issuer": {k, real.iss.k}, "a mixed target": {real.iss.k, k}} {
		p := openpgp.CertificationParams{CeremonyTime: ceremony, UserIDs: []string{personHome}}
		if _, err := openpgp.PlanCertification(keys[0], keys[1], p); !errors.Is(err, openpgp.ErrParams) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// otherSpec is a certification as the page says, built by the tests' own code.
func (w certWorld) otherSpec(text string) sigSpec {
	fp := fingerprint(&w.iss.s.key.PublicKey, w.iss.p.CreationTime)
	return sigSpec{
		Type: 0x10,
		Hashed: []sub{
			{Type: 2, Data: u32(uint32(w.at.Unix()))},
			{Type: 3, Critical: true, Data: u32(uint32(w.at.AddDate(0, 13, 0).Unix() - w.at.Unix()))},
			{Type: 33, Data: append([]byte{4}, fp...)},
		},
		Unhashed: []sub{{Type: 16, Data: fp[12:]}},
		Data:     personData(w.tgt, text),
		Key:      w.iss.s.key,
	}
}

func TestACertificationThatIsNotTheOneOfThePageIsRefused(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	if _, err := openpgp.ReadCertification(w.otherSpec(personHome).build(t), w.iss.k, w.tgt.k, personHome); err != nil {
		t.Fatalf("the control: %v", err)
	}
	at := func(t time.Time) []byte { return u32(uint32(t.Unix())) }
	life := func(from, to time.Time) []byte { return u32(uint32(to.Unix() - from.Unix())) }
	dated := func(sp *sigSpec, when time.Time) {
		sp.Hashed[0].Data, sp.Hashed[1].Data = at(when), life(when, when.AddDate(0, 13, 0))
	}
	stranger := fingerprint(&w.tgt.s.key.PublicKey, w.tgt.p.CreationTime)
	for name, change := range map[string]func(*sigSpec){
		"type 0x13":               func(sp *sigSpec) { sp.Type = 0x13 },
		"SHA-256":                 func(sp *sigSpec) { sp.Hash = 8 },
		"an unknown critical":     func(sp *sigSpec) { sp.Hashed = append(sp.Hashed, sub{Type: 100, Critical: true, Data: []byte{1}}) },
		"a notation":              func(sp *sigSpec) { sp.Hashed = append(sp.Hashed, sub{Type: 20, Data: []byte{1}}) },
		"a trust subpacket":       func(sp *sigSpec) { sp.Hashed = append(sp.Hashed, sub{Type: 5, Data: []byte{1, 60}}) },
		"not exportable":          func(sp *sigSpec) { sp.Hashed = append(sp.Hashed, sub{Type: 4, Data: []byte{0}}) },
		"more in the unhashed":    func(sp *sigSpec) { sp.Unhashed = append(sp.Unhashed, sub{Type: 100, Critical: true, Data: []byte{1}}) },
		"no end":                  func(sp *sigSpec) { sp.Hashed = slices.Delete(sp.Hashed, 1, 2) },
		"the end is not critical": func(sp *sigSpec) { sp.Hashed[1].Critical = false },
		"a critical creation":     func(sp *sigSpec) { sp.Hashed[0].Critical = true },
		"an end of zero":          func(sp *sigSpec) { sp.Hashed[1].Data = u32(0) },
		"12 months":               func(sp *sigSpec) { sp.Hashed[1].Data = life(w.at, w.at.AddDate(1, 0, 0)) },
		"a short creation time":   func(sp *sigSpec) { sp.Hashed[0].Data = []byte{1} },
		"another fingerprint":     func(sp *sigSpec) { sp.Hashed[2].Data = append([]byte{4}, stranger...) },
		"another key ID":          func(sp *sigSpec) { sp.Unhashed[0].Data = stranger[12:] },
		"a critical key ID":       func(sp *sigSpec) { sp.Unhashed[0].Critical = true },
		"before the keys":         func(sp *sigSpec) { dated(sp, w.iss.p.CreationTime.Add(-time.Second)) },
		"after the keys ended":    func(sp *sigSpec) { dated(sp, w.iss.p.ExpiresAt) },
		"another user ID":         func(sp *sigSpec) { sp.Data = personData(w.tgt, personWork) },
		"another key": func(sp *sigSpec) {
			sp.Data[0] = hashPrefix(&w.iss.s.key.PublicKey, w.iss.p.CreationTime)
		},
		"another signer":    func(sp *sigSpec) { sp.Key = w.tgt.s.key },
		"a wrong hash tag":  func(sp *sigSpec) { sp.TagXOR = [2]byte{1} },
		"a byte after":      func(sp *sigSpec) { sp.Trailing = []byte{0} },
		"an old header":     func(sp *sigSpec) { sp.OldHeader = true },
		"too long a packet": func(sp *sigSpec) { sp.Trailing = make([]byte, 1024) },
	} {
		sp := w.otherSpec(personHome)
		change(&sp)
		c, err := openpgp.ReadCertification(sp.build(t), w.iss.k, w.tgt.k, personHome)
		if !errors.Is(err, openpgp.ErrCertification) || c != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the lengths of subpackets in a longer form than the shortest
	longUnhashed := w.otherSpec(personHome).build(t)
	ps := splitPackets(t, longUnhashed)[0].Body
	at16 := bytes.Index(ps, []byte{0, 10, 9, 16}) // the length of the unhashed area, and the one subpacket
	if at16 < 0 {
		t.Fatal("no unhashed area")
	}
	longer := slices.Concat(ps[:at16], []byte{0, 14, 255, 0, 0, 0, 9}, ps[at16+3:])
	longHashed := w.otherSpec(personHome)
	longHashed.LongLengths, longHashed.Unhashed = true, nil
	hashedOnly := splitPackets(t, longHashed.build(t))[0].Body
	n := 6 + int(hashedOnly[4])<<8 + int(hashedOnly[5])
	id := ps[at16 : at16+12]
	for name, body := range map[string][]byte{
		"a long length in the unhashed area": longer,
		"a long length in the hashed area":   slices.Concat(hashedOnly[:n], id, hashedOnly[n+2:]),
	} {
		c, err := openpgp.ReadCertification(wrap(2, body), w.iss.k, w.tgt.k, personHome)
		if !errors.Is(err, openpgp.ErrCertification) || c != nil || !strings.Contains(err.Error(), "shortest form") {
			t.Errorf("%s: %v", name, err)
		}
	}
	good := w.otherSpec(personHome).build(t)
	for name, pkt := range map[string][]byte{"empty": nil, "two packets": slices.Concat(good, good), "a user ID": wrap(13, []byte("x"))} {
		if _, err := openpgp.ReadCertification(pkt, w.iss.k, w.tgt.k, personHome); !errors.Is(err, openpgp.ErrCertification) {
			t.Errorf("%s: %v", name, err)
		}
	}
	absent := "Absent Person <absent@example.org>"
	if _, err := openpgp.ReadCertification(w.otherSpec(absent).build(t), w.iss.k, w.tgt.k, absent); !errors.Is(err, openpgp.ErrCertification) {
		t.Errorf("a user ID that the target does not have: %v", err)
	}
}

// withUserID is the key of the target with one more user ID and its self-certification.
func (w certWorld) withUserID(t testing.TB, text string, change func(*sigSpec)) *openpgp.ForeignKey {
	t.Helper()
	sp := w.selfSpec(text, w.at.Add(-time.Minute))
	change(&sp)
	k, err := fkReadCertificate(slices.Concat(w.tgt.cert, wrap(13, []byte(text)), sp.build(t)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestAPlanRefusesKeysWhoseEndIsNotOneAnswerButAReaderDoesNot(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	certs := w.certify(t)
	file, err := openpgp.CertificationFile(certs...)
	if err != nil {
		t.Fatal(err)
	}
	const more = "Example Person <person@more.example.org>"
	sigEnd := func(at time.Time) func(*sigSpec) {
		return func(sp *sigSpec) {
			life := at.Sub(w.at.Add(-time.Minute)) / time.Second
			sp.Hashed = append(sp.Hashed, sub{Type: 3, Data: u32(uint32(life))})
		}
	}
	// the control: one more user ID that agrees
	if _, err := openpgp.PlanCertification(w.iss.k, w.withUserID(t, more, func(*sigSpec) {}), w.params()); err != nil {
		t.Fatalf("the control: %v", err)
	}
	for name, change := range map[string]func(*sigSpec){
		"another end":                     func(sp *sigSpec) { sp.Hashed[1].Data = u32(100 * 24 * 3600 * 365) },
		"a self-signature that will end":  sigEnd(w.at.AddDate(0, 1, 0)),
		"a self-signature that has ended": sigEnd(w.at.Add(-time.Second)),
	} {
		k := w.withUserID(t, more, change)
		for side, keys := range map[string][2]*openpgp.ForeignKey{"target": {w.iss.k, k}, "issuer": {k, w.iss.k}} {
			p := openpgp.CertificationParams{CeremonyTime: w.at, UserIDs: []string{personHome}}
			if plan, err := openpgp.PlanCertification(keys[0], keys[1], p); !errors.Is(err, openpgp.ErrParams) || plan != nil {
				t.Errorf("%s of the %s: %v", name, side, err)
			}
		}
		// what was made before is still read
		if _, err := openpgp.ReadCertificationFile(file, w.iss.k, k); err != nil {
			t.Errorf("%s: ReadCertificationFile: %v", name, err)
		}
	}
}

func TestAPlanRefusesAUserIDThatIsNotFitToShow(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	for name, text := range map[string]string{
		"an escape":            "Example \x1b[2J Person",
		"a direction override": "Example \u202e Person",
		"not UTF-8":            "Example \xff Person",
	} {
		k := w.withUserID(t, text, func(*sigSpec) {})
		p := openpgp.CertificationParams{CeremonyTime: w.at, UserIDs: []string{text}}
		if plan, err := openpgp.PlanCertification(w.iss.k, k, p); !errors.Is(err, openpgp.ErrParams) || plan != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// revokedKey is the key of a person with a revocation of the whole key after its primary key packet.
func revokedKey(t testing.TB, m madePerson) *openpgp.ForeignKey {
	t.Helper()
	rev, err := openpgp.RevocationSignature(rand.Reader, openpgp.PrimaryParams{Key: m.s, CreationTime: m.p.CreationTime, CeremonyTime: m.p.CeremonyTime}, openpgp.Compromised)
	if err != nil {
		t.Fatal(err)
	}
	k, err := fkReadCertificate(fkWithKeySig(t, m.cert, rev))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestARevokedKeyNeitherCertifiesNorIsCertified(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	certs := w.certify(t)
	file, err := openpgp.CertificationFile(certs...)
	if err != nil {
		t.Fatal(err)
	}
	for name, keys := range map[string][2]*openpgp.ForeignKey{
		"a revoked issuer": {revokedKey(t, w.iss), w.tgt.k},
		"a revoked target": {w.iss.k, revokedKey(t, w.tgt)},
		"itself":           {w.iss.k, w.iss.k},
		"no issuer":        {nil, w.tgt.k},
		"no target":        {w.iss.k, nil},
		"a zero key":       {&openpgp.ForeignKey{}, w.tgt.k},
	} {
		if plan, err := openpgp.PlanCertification(keys[0], keys[1], w.params()); !errors.Is(err, openpgp.ErrParams) || plan != nil {
			t.Errorf("%s: PlanCertification: %v", name, err)
		}
		if _, err := openpgp.ReadCertification(certs[0].Signature(), keys[0], keys[1], personHome); !errors.Is(err, openpgp.ErrCertification) {
			t.Errorf("%s: ReadCertification: %v", name, err)
		}
		if _, err := openpgp.ReadCertificationFile(file, keys[0], keys[1]); !errors.Is(err, openpgp.ErrCertification) {
			t.Errorf("%s: ReadCertificationFile: %v", name, err)
		}
	}
}

func TestAPlanOfCertificationsIsRefused(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	for name, change := range map[string]func(*openpgp.CertificationParams){
		"no time":            func(p *openpgp.CertificationParams) { p.CeremonyTime = time.Time{} },
		"a part of a second": func(p *openpgp.CertificationParams) { p.CeremonyTime = p.CeremonyTime.Add(time.Millisecond) },
		"before the keys":    func(p *openpgp.CertificationParams) { p.CeremonyTime = w.iss.p.CreationTime.Add(-time.Second) },
		"at the end":         func(p *openpgp.CertificationParams) { p.CeremonyTime = w.iss.p.ExpiresAt },
		"no user ID":         func(p *openpgp.CertificationParams) { p.UserIDs = nil },
		"an unknown user ID": func(p *openpgp.CertificationParams) { p.UserIDs = []string{"Absent <a@example.org>"} },
		"a user ID twice":    func(p *openpgp.CertificationParams) { p.UserIDs = []string{personHome, personHome} },
	} {
		p := w.params()
		change(&p)
		plan, err := openpgp.PlanCertification(w.iss.k, w.tgt.k, p)
		if !errors.Is(err, openpgp.ErrParams) || plan != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// each of the two keys ends on its own
	short := personParams(ceremony)
	short.ExpiresAt = ceremony.AddDate(0, 1, 0)
	ended := makePerson(t, short)
	late := openpgp.CertificationParams{CeremonyTime: short.ExpiresAt, UserIDs: []string{personHome}}
	for name, keys := range map[string][2]*openpgp.ForeignKey{"the issuer ended": {ended.k, w.tgt.k}, "the target ended": {w.iss.k, ended.k}} {
		if _, err := openpgp.PlanCertification(keys[0], keys[1], late); !errors.Is(err, openpgp.ErrParams) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAPlanOfCertificationsIsSignedOnlyByItsIssuer(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	plan, err := openpgp.PlanCertification(w.iss.k, w.tgt.k, w.params())
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		a    *openpgp.AdoptedIssuer
		plan *openpgp.CertificationPlan
	}{
		"no issuer":      {nil, plan},
		"no plan":        {w.iss.a, nil},
		"an empty plan":  {w.iss.a, &openpgp.CertificationPlan{}},
		"another issuer": {w.tgt.a, plan},
	} {
		if got, err := openpgp.Certify(rand.Reader, c.a, c.plan); !errors.Is(err, openpgp.ErrParams) || got != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	calls := 0
	w.iss.s.sign = func([]byte) ([]byte, error) {
		calls++
		return nil, errors.New("no touch")
	}
	if got, err := openpgp.Certify(rand.Reader, w.iss.a, plan); !errors.Is(err, openpgp.ErrSignature) || got != nil || calls != 1 {
		t.Errorf("a signer that fails: %v after %d calls", err, calls)
	}
}
