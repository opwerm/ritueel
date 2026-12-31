package handoff_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/handoff/evidence/kms"
	"ritueel.id/ritueel/internal/handoff/evidence/openpgpcard"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The writer of a subkey request, judged by the checker of the certifier: what it makes is accepted, from the
// files as they are read from a folder, and what is changed afterwards is refused.

// digestCard signs as a card does: r and s, 48 bytes each.
type digestCard struct {
	key   *ecdsa.PrivateKey
	calls int
	fail  error
	// then runs at the start of each signature, as a caller's code could.
	then func()
}

func (c *digestCard) Sign(digest []byte) ([]byte, error) {
	c.calls++
	if c.then != nil {
		c.then()
	}
	if c.fail != nil {
		return nil, c.fail
	}
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 96)
	r.FillBytes(out[:48])
	s.FillBytes(out[48:])
	return out, nil
}

// madeRequest is a card with a key and the parameters of a good request for the primaries of a fixture.
type madeRequest struct {
	card   *digestCard
	params handoff.SubkeyRequest
}

func newMadeRequest(t testing.TB, m *attesttest.Maker, store handoff.Store, primaries ...*openpgp.PrimaryKey) *madeRequest {
	t.Helper()
	card := &digestCard{key: newP384(t)}
	sub, err := openpgp.NewSubkey(&card.key.PublicKey, pgpSubCreated)
	if err != nil {
		t.Fatal(err)
	}
	r := &madeRequest{card: card, params: handoff.SubkeyRequest{
		Stem: testStem, Subkey: sub, Capability: "sign", Primaries: primaries, SignedAt: pgpSubCreated.Add(time.Minute), Store: store,
	}}
	if store == handoff.StoreOpenPGPCard {
		r.params.Attestation = cardAttestationOf(t, m, &card.key.PublicKey, "")
	}
	return r
}

// cardAttestationOf is the attestation of a card for its key, with the fields that hold it to the subkey made at
// pgpSubCreated. The subject is that of the signature key when it is empty.
func cardAttestationOf(t testing.TB, m *attesttest.Maker, key *ecdsa.PublicKey, subject string) *handoff.CardAttestation {
	t.Helper()
	fields := attesttest.CardFieldsOf(t, attesttest.SubkeyFile(t, key, pgpSubCreated))
	leaf, token := m.OpenPGPChain(t, key, attesttest.Slot{Card: &fields, Subject: subject})
	return &handoff.CardAttestation{Key: leaf, Card: token}
}

func (r *madeRequest) mustMake(t testing.TB) *handoff.Request {
	t.Helper()
	req, err := handoff.MakeSubkeyRequest(r.card, r.params)
	if err != nil {
		t.Fatalf("MakeSubkeyRequest: %v", err)
	}
	return req
}

// primaryKeys are the primaries of the fixture as package openpgp takes them.
func (f *pgpFixture) primaryKeys() []*openpgp.PrimaryKey {
	f.t.Helper()
	var out []*openpgp.PrimaryKey
	for _, p := range f.primaries {
		k, err := openpgp.NewPrimaryKey(p.pub(), p.created)
		if err != nil {
			f.t.Fatal(err)
		}
		out = append(out, k)
	}
	return out
}

func TestAMadeRequestIsAcceptedByTheCertifier(t *testing.T) {
	m := cardMaker(t, false)
	for _, store := range []handoff.Store{handoff.StoreOpenPGPCard, handoff.StoreSoftware} {
		for _, capability := range []string{"sign", "authenticate"} {
			for _, n := range []int{1, 2, handoff.MaxPrimaries} {
				f := newPGPFixture(t, n, store)
				chk := cardPGPChecker(t, f, m.Bundle(t), func(c *handoff.Config) { c.Delegation.Capability = capability })
				r := newMadeRequest(t, m, store, f.primaryKeys()...)
				r.params.Capability = capability
				if capability == "authenticate" && store == handoff.StoreOpenPGPCard {
					r.params.Attestation = cardAttestationOf(t, m, &r.card.key.PublicKey, "YubiKey OPGP Attestation AUT")
				}
				req := r.mustMake(t)
				if r.card.calls != n {
					t.Errorf("%s %s: the card signed %d times for %d primaries", store, capability, r.card.calls, n)
				}
				v, err := chk.Check(t.Context(), req)
				wantAccepted(t, v, err)
				if v.Subkey == nil || v.Subkey.Fingerprint != r.params.Subkey.Fingerprint() || v.Subkey.Capability != capability || !v.Subkey.Created.Equal(pgpSubCreated) {
					t.Errorf("%s %s: the subkey of the verdict is %+v", store, capability, v.Subkey)
				}
			}
		}
	}
}

// The request of a personal bundle, under an adopted primary of each kind, is accepted when its files are read
// from requests/<stem>/.
func TestAMadeRequestUnderAnAdoptedPrimaryIsReadFromItsFolderAndAccepted(t *testing.T) {
	m := cardMaker(t, false)
	for name, algorithm := range map[string]exporttest.Algorithm{"p384": exporttest.P384, "rsa4096": exporttest.RSA4096, "ed25519": exporttest.Ed25519} {
		t.Run(name, func(t *testing.T) {
			p, _ := adoptedPrimary(t, algorithm, 0)
			req := newMadeRequest(t, m, handoff.StoreOpenPGPCard, p).mustMake(t)
			files := map[string][]byte{}
			for suffix, data := range req.Files {
				files["requests/"+req.Stem+"/"+req.Stem+"."+suffix] = data
			}
			root, _ := diskRoot(t, files)
			loaded, err := handoff.LoadRequest(root, "requests/"+req.Stem, req.Stem)
			if err != nil {
				t.Fatal(err)
			}
			ov, err := openpgpcard.New(m.Bundle(t))
			if err != nil {
				t.Fatal(err)
			}
			cfg := adoptedConfig(t, p)
			cfg.Evidence = map[handoff.Store]handoff.EvidenceVerifier{handoff.StoreOpenPGPCard: ov}
			v, err := mustNew(t, cfg).Check(t.Context(), loaded)
			wantAccepted(t, v, err)
		})
	}
}

// The proof file has the members and the layout of the test vectors, and nothing of the other types.
func TestTheProofOfAMadeRequestIsTheProofOfThePage(t *testing.T) {
	m := cardMaker(t, false)
	f := newPGPFixture(t, 2, handoff.StoreOpenPGPCard)
	for _, store := range []handoff.Store{handoff.StoreOpenPGPCard, handoff.StoreSoftware} {
		r := newMadeRequest(t, m, store, f.primaryKeys()...)
		req := r.mustMake(t)
		if len(req.Files) != 2 || req.Stem != testStem {
			t.Fatalf("%s: %d files, stem %q", store, len(req.Files), req.Stem)
		}
		want := map[string]any{
			"handoff": 1, "type": "openpgp-subkey", "store": string(store), "capabilities": []string{"sign"},
			"primaries": f.fingerprints(), "request_sha256": digestHex(req.Files[handoff.FileSubkey]),
		}
		if a := r.params.Attestation; a != nil {
			want["evidence"] = json.RawMessage(attesttest.EvidenceJSON(t, a.Key, a.Card))
		}
		var got any
		if err := json.Unmarshal(req.Files[handoff.FileProof], &got); err != nil {
			t.Fatal(err)
		}
		if g, w := mustJSON(t, got), mustJSON(t, want); !bytes.Equal(g, w) {
			t.Errorf("%s: the proof is\n%s, want\n%s", store, g, w)
		}
		if text := string(req.Files[handoff.FileProof]); !strings.HasPrefix(text, "{\n  \"handoff\": 1,\n  \"type\"") || !strings.HasSuffix(text, "}\n") {
			t.Errorf("%s: the layout is not that of the vectors:\n%s", store, text)
		}
	}
}

// The request of a key in the cloud key service names the key, and the certifier reads the key itself: a key of another ARN is refused by what the service
// says and not by what the request says.
func TestAMadeRequestOfACloudKeyIsAcceptedByTheCertifier(t *testing.T) {
	f := newPGPFixture(t, 2, handoff.StoreKMS)
	r := newMadeRequest(t, nil, handoff.StoreKMS, f.primaryKeys()...)
	r.params.KeyARN = kmsKeyARN
	req := r.mustMake(t)
	check := func(key *ecdsa.PublicKey) handoff.Verdict {
		x := newKMSFixture(t)
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		x.fake.pubDER = der
		kv, err := kms.New(kms.Config{Connector: x.fake})
		if err != nil {
			t.Fatal(err)
		}
		v, err := f.checker(func(c *handoff.Config) {
			c.Evidence = map[handoff.Store]handoff.EvidenceVerifier{handoff.StoreKMS: kv}
		}).Check(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := check(&r.card.key.PublicKey)
	wantAccepted(t, v, nil)
	if v.Evidence.Details[kms.DetailKeyARN] != kmsKeyARN {
		t.Errorf("the evidence is %+v", v.Evidence)
	}
	if v := check(&newP384(t).PublicKey); v.Code != handoff.CodeKeyMismatch {
		t.Errorf("another key in the service: %+v", v)
	}
}

func TestMakeSubkeyRequestRefusesBeforeTheCardSigns(t *testing.T) {
	m := cardMaker(t, false)
	f := newPGPFixture(t, 2, handoff.StoreOpenPGPCard)
	otherLeaf, _ := m.OpenPGPChain(t, newP384(t).Public(), attesttest.Slot{})
	attest := func(change func(a *handoff.CardAttestation)) func(r *handoff.SubkeyRequest) {
		return func(r *handoff.SubkeyRequest) {
			a := handoff.CardAttestation{Key: slices.Clone(r.Attestation.Key), Card: slices.Clone(r.Attestation.Card)}
			change(&a)
			r.Attestation = &a
		}
	}
	for name, c := range map[string]struct {
		change func(r *handoff.SubkeyRequest)
		words  string
	}{
		"no stem":                         {func(r *handoff.SubkeyRequest) { r.Stem = "" }, "the stem"},
		"a stem that is a path":           {func(r *handoff.SubkeyRequest) { r.Stem = "../daily" }, "the stem"},
		"no capability":                   {func(r *handoff.SubkeyRequest) { r.Capability = "" }, "the capability"},
		"the capability encrypt":          {func(r *handoff.SubkeyRequest) { r.Capability = "encrypt" }, "the capability"},
		"no subkey":                       {func(r *handoff.SubkeyRequest) { r.Subkey = nil }, "no subkey"},
		"no primaries":                    {func(r *handoff.SubkeyRequest) { r.Primaries = nil }, "no primary"},
		"a primary twice":                 {func(r *handoff.SubkeyRequest) { r.Primaries = append(r.Primaries, r.Primaries[0]) }, "twice"},
		"too many primaries":              {func(r *handoff.SubkeyRequest) { r.Primaries = make([]*openpgp.PrimaryKey, handoff.MaxPrimaries+1) }, "more than 26"},
		"a time before the subkey":        {func(r *handoff.SubkeyRequest) { r.SignedAt = pgpSubCreated.Add(-time.Second) }, "before the creation of the subkey"},
		"no time":                         {func(r *handoff.SubkeyRequest) { r.SignedAt = time.Time{} }, "outside the years"},
		"no store":                        {func(r *handoff.SubkeyRequest) { r.Store = "" }, "the store"},
		"the store piv":                   {func(r *handoff.SubkeyRequest) { r.Store = handoff.StorePIV }, "the store"},
		"a cloud key with an attestation": {func(r *handoff.SubkeyRequest) { r.Store, r.KeyARN = handoff.StoreKMS, kmsKeyARN }, "no attestation"},
		"a cloud key with no ARN":         {func(r *handoff.SubkeyRequest) { r.Store, r.Attestation = handoff.StoreKMS, nil }, "the ARN"},
		"a card with an ARN":              {func(r *handoff.SubkeyRequest) { r.KeyARN = kmsKeyARN }, "the ARN"},
		"a card with no attestation":      {func(r *handoff.SubkeyRequest) { r.Attestation = nil }, "needs the attestation"},
		"software with an attestation":    {func(r *handoff.SubkeyRequest) { r.Store = handoff.StoreSoftware }, "has no attestation"},
		"an empty attestation":            {func(r *handoff.SubkeyRequest) { r.Attestation = &handoff.CardAttestation{} }, "certificate of the key"},
		"no certificate of the card":      {attest(func(a *handoff.CardAttestation) { a.Card = nil }), "certificate of the card"},
		"the certificates swapped":        {attest(func(a *handoff.CardAttestation) { a.Key, a.Card = a.Card, a.Key }), "another key"},
		"the certificate of another key":  {attest(func(a *handoff.CardAttestation) { a.Key = otherLeaf }), "another key"},
		"a certificate cut short":         {attest(func(a *handoff.CardAttestation) { a.Key = a.Key[:len(a.Key)-1] }), "certificate of the key"},
		"a certificate over 16 KiB":       {attest(func(a *handoff.CardAttestation) { a.Card = make([]byte, 16<<10+1) }), "larger than 16 KiB"},
		"bytes after a certificate":       {attest(func(a *handoff.CardAttestation) { a.Card = append(a.Card, 0) }), "certificate of the card"},
		"two certificates in the place 1": {attest(func(a *handoff.CardAttestation) { a.Key = append(a.Key, a.Card...) }), "certificate of the key"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newMadeRequest(t, m, handoff.StoreOpenPGPCard, f.primaryKeys()...)
			c.change(&r.params)
			req, err := handoff.MakeSubkeyRequest(r.card, r.params)
			if !errors.Is(err, handoff.ErrNotMade) || req != nil {
				t.Fatalf("request %v, error %v, want an ErrNotMade alone", req, err)
			}
			if !strings.Contains(err.Error(), c.words) {
				t.Errorf("the error %q lacks %q", err, c.words)
			}
			if r.card.calls != 0 {
				t.Errorf("the card signed %d times", r.card.calls)
			}
		})
	}
}

func TestMakeSubkeyRequestReturnsNothingWhenTheCardFails(t *testing.T) {
	m := cardMaker(t, false)
	f := newPGPFixture(t, 1, handoff.StoreOpenPGPCard)
	errTouch := errors.New("no touch")
	r := newMadeRequest(t, m, handoff.StoreOpenPGPCard, f.primaryKeys()...)
	r.card.fail = errTouch
	req, err := handoff.MakeSubkeyRequest(r.card, r.params)
	if !errors.Is(err, handoff.ErrNotMade) || !errors.Is(err, openpgp.ErrSignature) || !errors.Is(err, errTouch) || req != nil {
		t.Errorf("request %v, error %v", req, err)
	}
	// Another card answers: its key is not the subkey.
	r = newMadeRequest(t, m, handoff.StoreOpenPGPCard, f.primaryKeys()...)
	r.card.key = newP384(t)
	if req, err := handoff.MakeSubkeyRequest(r.card, r.params); !errors.Is(err, openpgp.ErrSignature) || req != nil {
		t.Errorf("another card: request %v, error %v", req, err)
	}
	if req, err := handoff.MakeSubkeyRequest(nil, r.params); !errors.Is(err, openpgp.ErrParams) || !errors.Is(err, handoff.ErrNotMade) || req != nil {
		t.Errorf("no card: request %v, error %v", req, err)
	}
}

// A primary that is changed while the card signs does not get into the proof: the names are of the keys that were signed.
func TestTheProofNamesThePrimariesThatWereSigned(t *testing.T) {
	m := cardMaker(t, false)
	f := newPGPFixture(t, 1, handoff.StoreOpenPGPCard)
	other := newPGPFixture(t, 1, handoff.StoreOpenPGPCard).primaryKeys()[0]
	r := newMadeRequest(t, m, handoff.StoreOpenPGPCard, f.primaryKeys()...)
	want := r.params.Primaries[0].Fingerprint()
	r.card.then = func() { *r.params.Primaries[0] = *other }
	proof, err := handoff.ReadProof(r.mustMake(t).Files[handoff.FileProof])
	if err != nil {
		t.Fatal(err)
	}
	if want == other.Fingerprint() || !slices.Equal(proof.Primaries, []string{want}) {
		t.Errorf("the proof names %v, want %s", proof.Primaries, want)
	}
}

// Whatever is changed in the files after they were made, the certifier does not accept them. The digest of the
// proof is written again for a changed subkey file, so that the check of the packets themselves is what refuses.
func TestAMadeRequestThatIsChangedIsRefused(t *testing.T) {
	m := cardMaker(t, false)
	f := newPGPFixture(t, 1, handoff.StoreOpenPGPCard)
	chk := cardPGPChecker(t, f, m.Bundle(t), nil)
	good := newMadeRequest(t, m, handoff.StoreOpenPGPCard, f.primaryKeys()...).mustMake(t)
	v, err := chk.Check(t.Context(), good)
	wantAccepted(t, v, err)
	file, proof := good.Files[handoff.FileSubkey], good.Files[handoff.FileProof]
	refused := func(what string, file, proof []byte) handoff.Code {
		v, err := chk.Check(t.Context(), &handoff.Request{Stem: testStem, Files: map[string][]byte{handoff.FileSubkey: file, handoff.FileProof: proof}})
		if err != nil || v.Accepted() || !v.Refused() {
			t.Errorf("%s: accepted %v, refused %v, %v", what, v.Accepted(), v.Refused(), err)
		}
		return v.Code
	}
	for i := range file {
		changed := slices.Clone(file)
		changed[i] ^= 1
		if code := refused("a changed file", changed, proof); code != handoff.CodeRequestMismatch && code != handoff.CodeMalformed {
			t.Errorf("byte %d with the digest of the good file: %s", i, code)
		}
		refused("a changed file with its digest", changed, bytes.Replace(proof, []byte(digestHex(file)), []byte(digestHex(changed)), 1))
	}
	// The proof of another good request, and the evidence of another card's key or of a maker that is not pinned.
	other := newMadeRequest(t, m, handoff.StoreOpenPGPCard, f.primaryKeys()...).mustMake(t)
	if code := refused("the proof of another request", file, other.Files[handoff.FileProof]); code != handoff.CodeRequestMismatch {
		t.Errorf("the proof of another request: %s", code)
	}
	digests := func(p []byte, from, to []byte) []byte {
		return bytes.Replace(p, []byte(digestHex(from)), []byte(digestHex(to)), 1)
	}
	if code := refused("the evidence of another key", file, digests(other.Files[handoff.FileProof], other.Files[handoff.FileSubkey], file)); code != handoff.CodeKeyMismatch {
		t.Errorf("the evidence of another key: %s", code)
	}
	foreign := newMadeRequest(t, cardMaker(t, false), handoff.StoreOpenPGPCard, f.primaryKeys()...).mustMake(t)
	if code := refused("a maker that is not pinned", foreign.Files[handoff.FileSubkey], foreign.Files[handoff.FileProof]); code != handoff.CodeProofInvalid {
		t.Errorf("a maker that is not pinned: %s", code)
	}
}
