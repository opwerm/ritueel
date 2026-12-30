package openpgp_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"

	"ritueel.id/ritueel/internal/openpgp"
)

const (
	personHome = "Example Person <person@example.org>"
	personWork = "Example Person <person@work.example.org>"
)

func personIDs() []openpgp.NewIdentity {
	return []openpgp.NewIdentity{
		{Name: "Example Person", Address: "person@example.org"},
		{Name: "Example Person", Address: "person@work.example.org"},
	}
}

func personParams(at time.Time) openpgp.PersonPrimaryParams {
	return openpgp.PersonPrimaryParams{
		CreationTime: at.Add(-time.Hour), CeremonyTime: at, ExpiresAt: at.AddDate(3, 0, 0), UserIDs: personIDs(),
	}
}

// madePerson is a primary of a person as the builders made it, read back, with the issuer of it.
type madePerson struct {
	s    *privateSigner
	p    openpgp.PersonPrimaryParams
	cert []byte
	k    *openpgp.ForeignKey
	a    *openpgp.AdoptedIssuer
}

func makePerson(t testing.TB, p openpgp.PersonPrimaryParams) madePerson {
	t.Helper()
	s := newSigner(t)
	plan, err := openpgp.PlanPersonPrimary(s.Public(), p)
	if err != nil {
		t.Fatalf("PlanPersonPrimary: %v", err)
	}
	cert, err := openpgp.NewPersonPrimary(rand.Reader, s, plan)
	if err != nil {
		t.Fatalf("NewPersonPrimary: %v", err)
	}
	return readPerson(t, madePerson{s: s, p: p, cert: cert})
}

func readPerson(t testing.TB, m madePerson) madePerson {
	t.Helper()
	k, err := fkReadCertificate(m.cert)
	if err != nil {
		t.Fatalf("ReadForeignCertificate: %v", err)
	}
	a, err := openpgp.NewAdoptedIssuer(k, m.s)
	if err != nil {
		t.Fatalf("NewAdoptedIssuer: %v", err)
	}
	m.k, m.a = k, a
	return m
}

func TestAPersonsPrimaryHasACertificationOfEachUserIDAsItWasPlanned(t *testing.T) {
	s := newSigner(t)
	p := personParams(ceremony)
	plan, err := openpgp.PlanPersonPrimary(s.Public(), p)
	if err != nil {
		t.Fatal(err)
	}
	if s.calls != 0 {
		t.Fatal("the planning asked the signer")
	}
	planned := plan.Signatures()
	cert, err := openpgp.NewPersonPrimary(rand.Reader, s, plan)
	if err != nil {
		t.Fatal(err)
	}
	ps := splitPackets(t, cert)
	if got := tags(ps); !bytes.Equal(got, []byte{6, 13, 2, 13, 2}) {
		t.Fatalf("tags %v", got)
	}
	if !bytes.Equal(ps[0].Body, keyBody(&s.key.PublicKey, p.CreationTime)) || s.calls != 2 || len(planned) != 2 {
		t.Fatalf("the key, the calls (%d) or the plan (%d)", s.calls, len(planned))
	}
	fp := fingerprint(&s.key.PublicKey, p.CreationTime)
	if plan.Fingerprint() != hexLower(fp) {
		t.Errorf("fingerprint %s", plan.Fingerprint())
	}
	for i, text := range []string{personHome, personWork} {
		if string(ps[1+2*i].Body) != text || planned[i].Subject != text || planned[i].Primary != (i == 0) || planned[i].Type != 0x13 {
			t.Errorf("user ID %d: %q, planned %+v", i, ps[1+2*i].Body, planned[i])
		}
		sig := parseSig(t, ps[2+2*i].Body)
		want := []byte{2, 27, 25, 9, 11, 21, 22, 23, 30, 33}
		if i != 0 {
			want = []byte{2, 27, 9, 11, 21, 22, 23, 30, 33}
		}
		if got := types(sig.Hashed); !bytes.Equal(got, want) {
			t.Errorf("hashed %v", got)
		}
		if got := critical(sig.Hashed); !bytes.Equal(got, []byte{9}) {
			t.Errorf("critical %v", got)
		}
		if got := types(sig.Unhashed); !bytes.Equal(got, []byte{16}) || !bytes.Equal(find(t, sig.Unhashed, 16).Data, fp[12:]) {
			t.Errorf("unhashed %v", got)
		}
		life := uint32(p.ExpiresAt.Sub(p.CreationTime) / time.Second)
		for typ, data := range map[byte][]byte{
			2: u32(uint32(p.CeremonyTime.Unix())), 27: {0x01}, 9: u32(life), 11: {9, 8, 7}, 21: {9, 10, 8},
			22: {2, 3, 1}, 23: {0x80}, 30: {0x01}, 33: append([]byte{4}, fp...),
		} {
			if got := find(t, sig.Hashed, typ).Data; !bytes.Equal(got, data) {
				t.Errorf("subpacket %d = %x, want %x", typ, got, data)
			}
		}
		data := [][]byte{hashPrefix(&s.key.PublicKey, p.CreationTime), {0xB4, 0, 0, 0, byte(len(text))}, []byte(text)}
		if !verifySig(t, &s.key.PublicKey, ps[2+2*i].Body, data...) {
			t.Errorf("signature %d does not verify by the formula", i)
		}
		if adDigest(t, wrap(2, ps[2+2*i].Body), data...) != planned[i].TBSSHA256 {
			t.Errorf("signature %d is not over the planned bytes", i)
		}
		tbs := slices.Concat(data[0], data[1], data[2], sig.Fields, []byte{4, 0xFF}, u32(uint32(len(sig.Fields))))
		if digest := sha512.Sum384(tbs); !bytes.Equal(s.digests[i], digest[:]) || s.hashes[i].HashFunc() != crypto.SHA384 {
			t.Errorf("signature %d: the signer was not given the SHA-384 of the bytes", i)
		}
	}
	ents, err := pgp.ReadKeyRing(bytes.NewReader(cert))
	if err != nil || len(ents) != 1 || len(ents[0].Identities) != 2 || !bytes.Equal(ents[0].PrimaryKey.Fingerprint, fp) {
		t.Fatalf("go-crypto: %v", err)
	}
	if _, id := ents[0].PrimarySelfSignature(); id != nil {
		t.Logf("primary identity %q", id.Name)
	}
	first := ents[0].Identities[personHome].SelfSignature
	if first.IsPrimaryId == nil || !*first.IsPrimaryId || !first.FlagCertify || first.FlagSign {
		t.Error("go-crypto does not read the first user ID as primary and certify only")
	}
	// the certificate is read by the strict reader, and its key signs as an issuer
	readPerson(t, madePerson{s: s, cert: cert})
}

func TestAPlanOfAPersonsPrimaryIsTheSameEachTimeAndItsSignaturesAreCopies(t *testing.T) {
	s := newSigner(t)
	one, err := openpgp.PlanPersonPrimary(s.Public(), personParams(ceremony))
	if err != nil {
		t.Fatal(err)
	}
	two, err := openpgp.PlanPersonPrimary(s.Public(), personParams(ceremony))
	if err != nil {
		t.Fatal(err)
	}
	got := one.Signatures()
	if got[0].TBSSHA256 != two.Signatures()[0].TBSSHA256 {
		t.Error("two plans of the same parameters differ")
	}
	got[0].TBSSHA256 = [32]byte{}
	got[0].Prefs[0].Data[0] = 0xFF
	if again := one.Signatures()[0]; again.TBSSHA256 != two.Signatures()[0].TBSSHA256 || again.Prefs[0].Data[0] != 9 {
		t.Error("a caller changes the plan through what it was given")
	}
}

func TestAPersonsPrimaryIsPlannedWithOneUserIDAndWithTheMost(t *testing.T) {
	var many []openpgp.NewIdentity
	for i := range openpgp.MaxPersonUserIDs {
		many = append(many, openpgp.NewIdentity{Name: "Example Person", Address: strings.Repeat("a", i+1) + "@example.org"})
	}
	for _, ids := range [][]openpgp.NewIdentity{many[:1], many} {
		p := personParams(ceremony)
		p.UserIDs = ids
		m := makePerson(t, p)
		if got := len(splitPackets(t, m.cert)); got != 1+2*len(ids) {
			t.Errorf("%d user IDs: %d packets", len(ids), got)
		}
	}
	p := personParams(ceremony)
	p.UserIDs = append(slices.Clone(many), openpgp.NewIdentity{Name: "Example Person", Address: "z@example.org"})
	if _, err := openpgp.PlanPersonPrimary(newSigner(t).Public(), p); !errors.Is(err, openpgp.ErrParams) {
		t.Errorf("one user ID too many: %v", err)
	}
}

func TestAPersonsPrimaryIsRefused(t *testing.T) {
	key := newSigner(t).Public()
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	test := []openpgp.NewIdentity{{Name: "Example Person (TEST ONLY)", Address: "person@example.org"}}
	ok := personParams(ceremony)
	ok.Test, ok.UserIDs = true, test
	if _, err := openpgp.PlanPersonPrimary(key, ok); err != nil {
		t.Fatalf("the control: a test key with the mark: %v", err)
	}
	ok = personParams(ceremony)
	ok.ExpiresAt = ceremony.AddDate(3, 0, 0)
	if _, err := openpgp.PlanPersonPrimary(key, ok); err != nil {
		t.Fatalf("the control: 36 months: %v", err)
	}
	ok = personParams(ceremony)
	ok.UserIDs[1].Name = "Zoë"
	if _, err := openpgp.PlanPersonPrimary(key, ok); err != nil {
		t.Fatalf("the control: a name with an accent: %v", err)
	}
	for name, change := range map[string]func(*openpgp.PersonPrimaryParams){
		"no creation time":    func(p *openpgp.PersonPrimaryParams) { p.CreationTime = time.Time{} },
		"a part of a second":  func(p *openpgp.PersonPrimaryParams) { p.CeremonyTime = p.CeremonyTime.Add(time.Millisecond) },
		"ceremony before key": func(p *openpgp.PersonPrimaryParams) { p.CeremonyTime = p.CreationTime.Add(-time.Second) },
		"end at the ceremony": func(p *openpgp.PersonPrimaryParams) { p.ExpiresAt = p.CeremonyTime },
		"36 months and a day": func(p *openpgp.PersonPrimaryParams) { p.ExpiresAt = p.CeremonyTime.AddDate(3, 0, 1) },
		"no user ID":          func(p *openpgp.PersonPrimaryParams) { p.UserIDs = nil },
		"a user ID twice":     func(p *openpgp.PersonPrimaryParams) { p.UserIDs = []openpgp.NewIdentity{p.UserIDs[0], p.UserIDs[0]} },
		"twice but for the case": func(p *openpgp.PersonPrimaryParams) {
			p.UserIDs[1] = p.UserIDs[0]
			p.UserIDs[1].Name = strings.ToUpper(p.UserIDs[1].Name)
		},
		"no address":        func(p *openpgp.PersonPrimaryParams) { p.UserIDs[1].Address = "" },
		"two scripts":       func(p *openpgp.PersonPrimaryParams) { p.UserIDs[1].Name = "Zo\u0435" },
		"test without mark": func(p *openpgp.PersonPrimaryParams) { p.Test = true },
		"test, one unmarked": func(p *openpgp.PersonPrimaryParams) {
			p.Test, p.UserIDs = true, append(slices.Clone(test), p.UserIDs[1])
		},
		"real with the mark":   func(p *openpgp.PersonPrimaryParams) { p.UserIDs = test },
		"real, says test only": func(p *openpgp.PersonPrimaryParams) { p.UserIDs[1].Name = "Test Only Person" },
	} {
		p := personParams(ceremony)
		change(&p)
		plan, err := openpgp.PlanPersonPrimary(key, p)
		if !errors.Is(err, openpgp.ErrParams) || plan != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, pub := range map[string]crypto.PublicKey{"nil": nil, "P-256": &p256.PublicKey} {
		if plan, err := openpgp.PlanPersonPrimary(pub, personParams(ceremony)); !errors.Is(err, openpgp.ErrParams) || plan != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAPlanIsSignedOnlyByTheKeyOfThePlan(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	plan, err := openpgp.PlanPersonPrimary(s.Public(), personParams(ceremony))
	if err != nil {
		t.Fatal(err)
	}
	refused := func(what string, signer crypto.Signer, pl *openpgp.PersonPrimaryPlan, kind error) {
		t.Helper()
		assertRefused(t, what, func() ([]byte, error) { return openpgp.NewPersonPrimary(rand.Reader, signer, pl) }, kind)
	}
	refused("no plan", s, nil, openpgp.ErrParams)
	refused("an empty plan", s, &openpgp.PersonPrimaryPlan{}, openpgp.ErrParams)
	refused("no signer", nil, plan, openpgp.ErrParams)
	refused("another key", other, plan, openpgp.ErrParams)
	if other.calls != 0 {
		t.Error("another key was asked to sign")
	}
	s.sign = func(d []byte) ([]byte, error) { return ecdsa.SignASN1(rand.Reader, other.key, d) }
	refused("a signature of another key", s, plan, openpgp.ErrSignature)
	s.calls = 0
	s.sign = func(d []byte) ([]byte, error) {
		if s.calls == 2 {
			return nil, errors.New("no touch")
		}
		return ecdsa.SignASN1(rand.Reader, s.key, d)
	}
	refused("the second signature fails", s, plan, openpgp.ErrSignature)
}

func TestTheRevocationsOfAPersonsPrimaryAreReadAndRevokeIt(t *testing.T) {
	m := makePerson(t, personParams(ceremony))
	primary, err := openpgp.NewPrimaryKey(&m.s.key.PublicKey, m.p.CreationTime)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []openpgp.Reason{openpgp.Compromised, openpgp.Superseded} {
		rev, err := openpgp.RevocationSignature(rand.Reader, openpgp.PrimaryParams{Key: m.s, CreationTime: m.p.CreationTime, CeremonyTime: m.p.CeremonyTime}, r)
		if err != nil {
			t.Fatalf("%s: %v", r.Text, err)
		}
		got, err := openpgp.ReadRevocation(rev, primary)
		if err != nil || got.Reason != r {
			t.Fatalf("%s: ReadRevocation: %v", r.Text, err)
		}
		revoked := fkWithKeySig(t, m.cert, rev)
		ents, err := pgp.ReadKeyRing(bytes.NewReader(revoked))
		if err != nil || len(ents) != 1 || len(ents[0].Revocations) != 1 {
			t.Fatalf("%s: go-crypto: %v", r.Text, err)
		}
		k, err := fkReadCertificate(revoked)
		if err != nil {
			t.Fatalf("%s: the revoked certificate: %v", r.Text, err)
		}
		if _, err := openpgp.NewAdoptedIssuer(k, m.s); !errors.Is(err, openpgp.ErrParams) {
			t.Errorf("%s: a revoked primary is an issuer: %v", r.Text, err)
		}
	}
}
