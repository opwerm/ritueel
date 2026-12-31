//go:build linux || darwin

package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keyend"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
	"ritueel.id/ritueel/internal/verifier"
)

// reKit is the input of a ceremony that ends the key A of the set A, B and C, in which C replaces A. The set has the
// files that the ceremony which adds a key writes: the two vouches for C and the CRL of the key that vouched. Its tests
// can take the output of that ceremony instead, when both are in one tree: reAdd is the only place that makes them.
type reKit struct {
	keys map[CompanyKey]crypto.Signer
	in   CompanyRetireIn
	done []CompanySignature
}

func must[T any](t *testing.T) func(v T, err error) T {
	t.Helper()
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func reSet(made *CompanyMade) map[string][]byte {
	out := map[string][]byte{}
	for _, f := range made.Files {
		if name, ok := strings.CutPrefix(f.Path, made.SetDir+"/"); ok {
			out[name] = f.Data
		}
	}
	return out
}

func reHeld(t *testing.T, cert []byte) *openpgp.ForeignKey {
	t.Helper()
	digest := must[openpgp.HeldDigest](t)(openpgp.ParseHeldDigest(digestHex(cert)))
	return must[*openpgp.ForeignKey](t)(openpgp.ReadForeignCertificate(cert, digest))
}

// reAdd makes the trust set 2 of the keys A, B and C at the time at, with what the key by vouches for C.
func reAdd(t *testing.T, first *CompanyMade, keys map[CompanyKey]crypto.Signer, by string, at time.Time) (map[string][]byte, string) {
	t.Helper()
	// C is born as at a birth, beside a key D that nobody uses.
	c := cmNew(t, true, false)
	c.in.Time, c.in.Labels = at, [2]string{"C", "D"}
	for i, old := range cmLabels {
		l := c.in.Labels[i]
		c.in.Serials[l] = new(big.Int).Lsh(big.NewInt(int64(i)+50), 100)
		delete(c.in.Serials, old)
		for _, p := range []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary} {
			c.keys[CompanyKey{l, p}], c.in.Attested[CompanyKey{l, p}] = c.keys[CompanyKey{old, p}], c.in.Attested[CompanyKey{old, p}]
			delete(c.keys, CompanyKey{old, p})
			delete(c.in.Attested, CompanyKey{old, p})
			keys[CompanyKey{l, p}] = c.keys[CompanyKey{l, p}]
		}
	}
	born := reSet(c.make(t))
	was := reSet(first)
	in := trustset.Input{Sequence: 2, SignedAt: at, LastRecordSHA256: digestHex([]byte("the record of the birth")), Previous: was[trustset.RootListFile],
		Certificates: map[string][]byte{}, OpenPGPCertificates: map[string][]byte{},
		Earlier: []history.RootList{crHistory(t, first.SetDir[len("trust/"):], was[trustset.RootListFile])}}
	for _, set := range []map[string][]byte{was, born} {
		list := must[*rootlist.List](t)(rootlist.ParseList(set[trustset.RootListFile]))
		packets, _ := keyringPackets(set[trustset.KeyringFile])
		for i, r := range list.Roots {
			if r.Label == "D" {
				continue
			}
			in.Roots = append(in.Roots, trustset.Root{Label: r.Label, X509SPKISHA256: r.X509SPKISHA256, OpenPGPFingerprint: r.OpenPGPFingerprint})
			in.Certificates[r.Label] = crBlocks(t, set[trustset.CABundleFile])[i]
			in.OpenPGPCertificates[r.Label] = bytes.Join(packets[3*i:3*i+3], nil)
		}
	}
	draft := must[*trustset.Draft](t)(trustset.NewDraft(in))
	var signers []trustset.Signer
	for _, l := range []string{"A", "B", "C"} {
		cert := must[*x509.Certificate](t)(x509.ParseCertificate(in.Certificates[l]))
		signers = append(signers, must[trustset.Signer](t)(trustset.NewKeySigner(l, cert, keys[CompanyKey{l, port.PurposeX509Root}])))
	}
	set := must[*trustset.Set](t)(draft.Sign(signers, nil))
	out := map[string][]byte{}
	for _, f := range set.Files() {
		out[f.Name] = f.Data
	}

	x509Key := keys[CompanyKey{by, port.PurposeX509Root}]
	cross := pki.CrossParams{Signer: in.Certificates[by], Root: in.Certificates["C"], CeremonyTime: at, Serial: new(big.Int).Lsh(big.NewInt(78), 100)}
	tbs := must[[]byte](t)(pki.CrossTBS(cross))
	sig := must[[]byte](t)(pki.SignCross(rand.Reader, x509Key, cross, tbs))
	out["vouches/x509-C-by-"+by+".pem"] = pki.EncodeCross(must[[]byte](t)(pki.AssembleCross(tbs, sig, cross.Signer, cross.Root)))
	out["crl-"+by+".pem"] = reCRL(t, in.Certificates[by], x509Key, nil, 2, at)

	issuer, target := reHeld(t, in.OpenPGPCertificates[by]), reHeld(t, in.OpenPGPCertificates["C"])
	uid := must[string](t)(openpgp.UserID("Example Co", "C", "release@example.com", true))
	plan := must[*openpgp.CertificationPlan](t)(openpgp.PlanCertification(issuer, target, openpgp.CertificationParams{CeremonyTime: at, UserIDs: []string{uid}}))
	adopted := must[*openpgp.AdoptedIssuer](t)(openpgp.NewAdoptedIssuer(issuer, keys[CompanyKey{by, port.PurposeOpenPGPPrimary}]))
	certs := must[[]*openpgp.Certification](t)(openpgp.Certify(rand.Reader, adopted, plan))
	out["vouches/openpgp-C-by-"+by+".pgp"] = must[[]byte](t)(openpgp.CertificationFile(certs...))
	return out, set.Name()
}

// reCRL is a CRL of the root with the serials as entries.
func reCRL(t *testing.T, root []byte, key crypto.Signer, serials []*big.Int, sequence int64, at time.Time) []byte {
	t.Helper()
	p := pki.CRLParams{Root: root, Sequence: sequence, CeremonyTime: at}
	for _, n := range serials {
		p.Entries = append(p.Entries, pki.CRLEntry{Serial: n, RevokedAt: at, Reason: pki.CRLSuperseded, NotAfter: at.AddDate(0, 1, 0)})
	}
	tbs := must[[]byte](t)(pki.CRLTBS(p))
	sig := must[[]byte](t)(pki.SignCRL(rand.Reader, key, p, tbs))
	return pki.EncodeCRL(must[[]byte](t)(pki.AssembleCRL(tbs, sig, root)))
}

// reNew is the ceremony that ends A, six months after C was added and vouched for by the key by.
func reNew(t *testing.T, by string) *reKit {
	t.Helper()
	birth := cmNew(t, true, false)
	first := birth.make(t)
	k := &reKit{keys: maps.Clone(birth.keys)}
	added := birth.in.Time.AddDate(0, 7, 0)
	set, name := reAdd(t, first, k.keys, by, added)
	k.in = CompanyRetireIn{
		Name: "Example Co", Address: "release@example.com", Test: true, Time: added.AddDate(0, 6, 0), Sequence: 3,
		LastRecordSHA256: digestHex([]byte("the record of the added key")), Previous: set,
		Earlier: []history.RootList{crHistory(t, first.SetDir[len("trust/"):], cmFile(t, first.Files, "root-list.json")), crHistory(t, name, set["root-list.json"])},
		Label:   "A", ReplacedBy: "C", OverlapUntil: added.AddDate(0, 5, 0).Truncate(24 * time.Hour), NeedsRead: true,
		After: func(s CompanySignature, sha string) error {
			if len(sha) != 64 {
				return errors.New("no digest")
			}
			k.done = append(k.done, s)
			return nil
		},
	}
	k.in.Signer = func(_ context.Context, key CompanyKey) (crypto.Signer, error) { return k.keys[key], nil }
	return k
}

func (k *reKit) make(t *testing.T) *CompanyMade {
	t.Helper()
	made, err := RetireCompanyKey(context.Background(), k.in)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

// refused requires that no key was asked, and that the refusal has the code, the kind and the object.
func (k *reKit) refused(t *testing.T, name, code, kind, object string) {
	t.Helper()
	k.done = nil
	asked := 0
	in := k.in
	in.Signer = func(_ context.Context, key CompanyKey) (crypto.Signer, error) { asked++; return k.keys[key], nil }
	made, err := RetireCompanyKey(context.Background(), in)
	var no *CompanyRetireRefused
	if made != nil || !errors.As(err, &no) || asked != 0 || len(k.done) != 0 {
		t.Errorf("%s: made %v, asked %d, error %v", name, made != nil, asked, err)
		return
	}
	i := slices.IndexFunc(no.Answer.Obstacles, func(o keyend.Obstacle) bool { return o.Code == code && o.Kind == kind && o.Object == object })
	if i < 0 || !strings.Contains(err.Error(), code) || !strings.Contains(err.Error(), no.Answer.Obstacles[max(i, 0)].Do) {
		t.Errorf("%s: no %s %s %s: %v", name, code, kind, object, err)
	}
}

// reSerial is a serial of 64 bits or more.
func reSerial(n int64) *big.Int { return new(big.Int).Lsh(big.NewInt(n), 100) }

// answer is a certificate over the key, which the root key of the label signed for the delegation.
func (k *reKit) answer(t *testing.T, delegation, by string, key *ecdsa.PrivateKey, serial int64, ends time.Time) CompanyAnswer {
	t.Helper()
	roots := crBlocks(t, k.in.Previous["ca-bundle.pem"])
	root := must[*x509.Certificate](t)(x509.ParseCertificate(roots[strings.Index("ABC", by)]))
	der := must[[]byte](t)(x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: reSerial(serial), Subject: pkix.Name{CommonName: delegation},
		NotBefore: k.in.Time.AddDate(0, -3, 0), NotAfter: ends, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign},
		root, &key.PublicKey, k.keys[CompanyKey{by, port.PurposeX509Root}]))
	return CompanyAnswer{Delegation: delegation, Path: fmt.Sprintf("requests/%s-%d/%s-%d.cert.pem", delegation, serial, delegation, serial),
		Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func TestCompanyRetirePlanUsesEachCardInOneStretch(t *testing.T) {
	var got []string
	for _, s := range PlanCompanyRetireSignatures([]string{"C", "A", "B"}, []string{"B", "A"}, "A", 3) {
		got = append(got, fmt.Sprintf("%d %s %s %s %s", s.N, s.Label, s.Purpose, s.Kind, s.File))
	}
	want := []string{
		"1 A x509-root root-list trust/3-*/root-list.jws",
		"2 B x509-root crl trust/3-*/crl-B.pem",
		"3 B x509-root root-list trust/3-*/root-list.jws",
		"4 C x509-root root-list trust/3-*/root-list.jws",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("plan:\n%s", strings.Join(got, "\n"))
	}
}

// The old key leaves the list, the bundle and the keyring, and every key that stays is as it was, byte for byte.
func TestCompanyRetireEndsOneKeyAndKeepsTheOthersAsTheyWere(t *testing.T) {
	for _, by := range []string{"A", "B"} {
		k := reNew(t, by)
		made := k.make(t)
		if !slices.Equal(k.done, PlanCompanyRetireSignatures([]string{"A", "B", "C"}, []string{by}, "A", 3)) {
			t.Fatal("not the signatures of the plan", k.done)
		}
		set := reSet(made)
		want := []string{"ca-bundle.pem", "keyring.gpg", "root-list.json", "root-list.jws"}
		if by == "B" {
			want = append([]string{"ca-bundle.pem", "crl-B.pem"}, append(want[1:], "vouches/openpgp-C-by-B.pgp", "vouches/x509-C-by-B.pem")...)
		}
		// What A signed is gone: its vouches for C and its CRL. What B signed for C counts until it ends.
		if got := slices.Sorted(maps.Keys(set)); !slices.Equal(got, want) || len(made.Outside) != 0 || !strings.HasPrefix(made.SetDir, "trust/3-") {
			t.Fatal(by, made.SetDir, got)
		}
		was, now := crBlocks(t, k.in.Previous["ca-bundle.pem"]), crBlocks(t, set["ca-bundle.pem"])
		if len(now) != 2 || !bytes.Equal(now[0], was[1]) || !bytes.Equal(now[1], was[2]) {
			t.Fatal("the certificates")
		}
		if !bytes.HasSuffix(k.in.Previous["keyring.gpg"], set["keyring.gpg"]) || bytes.Contains(set["keyring.gpg"], []byte("Release Root A")) {
			t.Fatal("the keyring")
		}
		for _, der := range now {
			if err := verifier.OpenSSLVerify(t, der, der, k.in.Time.AddDate(0, 1, 0)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func reHost(t *testing.T, k *reKit, listJSON, listJWS []byte) rootlist.Verdict {
	t.Helper()
	held := must[*rootlist.Held](t)(rootlist.ParseHeld(k.in.Previous["root-list.json"]))
	return rootlist.Verify(rootlist.Signed{JSON: listJSON, JWS: listJWS}, rootlist.HeldTrust(held), k.in.Time.Add(time.Hour))
}

// A retired key is not a thief's key: the list names no removal, and it signs the list itself. A host takes the list
// only with the signature of every key.
func TestCompanyRetireIsNoRemovalAndNeedsEveryKey(t *testing.T) {
	k := reNew(t, "B")
	made := k.make(t)
	set := reSet(made)
	if bytes.Contains(set["root-list.json"], []byte("removal")) || bytes.Contains(set["root-list.json"], []byte("authorisation")) {
		t.Fatalf("the list names a removal: %s", set["root-list.json"])
	}
	v := reHost(t, k, set["root-list.json"], set["root-list.jws"])
	if !v.Accepted || v.Wayback || v.Again || len(v.List.Roots) != 2 || len(v.List.Removals) != 0 {
		t.Fatal(v)
	}
	for i, l := range []string{"A", "B", "C"} {
		var g struct {
			Signatures []json.RawMessage `json:"signatures"`
		}
		if err := json.Unmarshal(set["root-list.jws"], &g); err != nil {
			t.Fatal(err)
		}
		g.Signatures = slices.Delete(g.Signatures, i, i+1)
		part := must[[]byte](t)(json.Marshal(g))
		if v := reHost(t, k, set["root-list.json"], part); v.Accepted {
			t.Error("a host takes the list without the signature of", l)
		}
		if err := judgeCompanyRetire(k.in, reWith(made, "root-list.jws", part)); err == nil {
			t.Error("the judge takes the list without the signature of", l)
		}
	}
}

// reWith is made with the file of the name changed, or without it when data is nil.
func reWith(made *CompanyMade, name string, data []byte) *CompanyMade {
	out := &CompanyMade{SetDir: made.SetDir, Outside: made.Outside}
	path := made.SetDir + "/" + name
	for _, f := range made.Files {
		if f.Path != path {
			out.Files = append(out.Files, f)
		}
	}
	if data != nil {
		out.Files = append(out.Files, CompanyFile{Path: path, Data: data})
	}
	return out
}

func TestCompanyRetireNeverEndsTheLastKey(t *testing.T) {
	// With two keys, one may end when the holder wants a smaller set, and then the other may not.
	r := crNew(t, "A", true)
	k := reNew(t, "B")
	k.keys = r.birth.keys
	k.in.Previous, k.in.Earlier = reSet(r.first), r.in.Earlier
	k.in.Time, k.in.Sequence = r.in.Time, 2
	k.in.ReplacedBy, k.in.OverlapUntil = "", time.Time{}
	k.refused(t, "a smaller set with no word", keyend.TargetRequired, "", "")
	k.in.RetireOn, k.in.Reason = r.in.Time.AddDate(0, 0, -2).Truncate(24*time.Hour), "one card is enough"
	made := k.make(t)
	k.in.Previous = reSet(made)
	k.in.Earlier = append(k.in.Earlier, crHistory(t, made.SetDir[len("trust/"):], k.in.Previous["root-list.json"]))
	k.in.Sequence, k.in.Label = 3, "B"
	k.refused(t, "the last key", keyend.LastRoot, "", "")
	// The judge refuses it too, from the files alone.
	if err := judgeCompanyRetire(k.in, made); err == nil || !strings.Contains(err.Error(), "last root key") {
		t.Error(err)
	}
}

// Each thing that depends on the old key holds it.
func TestCompanyRetireRefusesWhatStillDepends(t *testing.T) {
	const x509Kind = keyend.NeedIntermediate
	k := reNew(t, "B")
	service, other := cmKey(t), cmKey(t)
	year := k.in.Time.AddDate(0, 9, 0)
	byA := k.answer(t, "services", "A", service, 901, year)
	byB := k.answer(t, "services", "B", service, 902, year)
	declared := []CompanyDeclared{{Name: "services", Type: x509Kind}}

	for _, c := range []struct {
		name, kind, object string
		change             func()
	}{
		{"a delegation that was never signed", x509Kind, "delegations/services", func() { k.in.Declared = declared }},
		{"only the old key signed", x509Kind, "delegations/services", func() { k.in.Declared, k.in.Answers = declared, []CompanyAnswer{byA} }},
		{"another key signed for another public key", x509Kind, "delegations/services", func() {
			k.in.Declared, k.in.Answers = declared, []CompanyAnswer{byA, k.answer(t, "services", "B", other, 903, year)}
		}},
		{"the other certificate ends in 29 days", x509Kind, "delegations/services", func() {
			k.in.Declared, k.in.Answers = declared, []CompanyAnswer{byA, k.answer(t, "services", "C", service, 904, k.in.Time.AddDate(0, 0, 29))}
		}},
		{"no wanted file asks for it any more", x509Kind, "delegations/services", func() { k.in.Answers = []CompanyAnswer{byA} }},
		{"a file that is no certificate", x509Kind, byA.Path, func() {
			k.in.Answers = []CompanyAnswer{{Delegation: "services", Path: byA.Path, Certificate: []byte("x")}}
		}},
		{"a certificate that the old key did not sign", x509Kind, byA.Path, func() {
			bad := byA
			block, _ := pem.Decode(byA.Certificate)
			block.Bytes[len(block.Bytes)-1] ^= 1
			bad.Certificate = pem.EncodeToMemory(block)
			k.in.Declared, k.in.Answers = declared, []CompanyAnswer{bad, byB}
		}},
		{"a subkey of a program", keyend.NeedSubkey, "delegations/release", func() { k.in.Declared = []CompanyDeclared{{Name: "release", Type: keyend.NeedSubkey}} }},
		{"an SSH CA", keyend.NeedSSH, "delegations/hosts", func() { k.in.Declared = []CompanyDeclared{{Name: "hosts", Type: keyend.NeedSSH}} }},
		{"a type that is not known", "new-type", "delegations/x", func() { k.in.Declared = []CompanyDeclared{{Name: "x", Type: "new-type"}} }},
		{"a list that was not read", "", "", func() { k.in.NeedsRead = false }},
		{"a file of the trust set that is not known", keyend.NeedTrustFile, "ssh-ca-keys.json", func() { k.in.Previous["ssh-ca-keys.json"] = []byte("{}") }},
		{"a CRL that cannot be read", keyend.NeedTrustFile, "crl-C.pem", func() { k.in.Previous["crl-C.pem"] = []byte("x") }},
		{"a vouch by a key that is not there", keyend.NeedTrustFile, "vouches/x509-C-by-D.pem", func() { k.in.Previous["vouches/x509-C-by-D.pem"] = []byte("x") }},
	} {
		in := k.in
		k.in.Previous = maps.Clone(in.Previous)
		c.change()
		k.refused(t, c.name, keyend.StillNeeded, c.kind, c.object)
		k.in = in
	}

	// With the same public key under a key that stays, nothing holds it.
	k.in.Declared, k.in.Answers = declared, []CompanyAnswer{byA, byB}
	k.make(t)
	// A certificate of the old key that ended, and one that it revoked, hold nothing.
	k.in.Declared = nil
	k.in.Answers = []CompanyAnswer{k.answer(t, "old", "A", other, 905, k.in.Time.Add(-time.Hour))}
	k.make(t)
	k.in.Answers = []CompanyAnswer{byA}
	roots := crBlocks(t, k.in.Previous["ca-bundle.pem"])
	revoke := func(serial int64) {
		k.in.Previous["crl-A.pem"] = reCRL(t, roots[0], k.keys[CompanyKey{"A", port.PurposeX509Root}], []*big.Int{reSerial(serial)}, 2, k.in.Time.AddDate(0, -1, 0))
	}
	revoke(901)
	k.make(t)
	revoke(902)
	k.refused(t, "another certificate is revoked", keyend.StillNeeded, x509Kind, "delegations/services")
}

// The day alone does nothing, and nothing happens before it.
func TestCompanyRetireWaitsForTheDay(t *testing.T) {
	k := reNew(t, "B")
	today := k.in.Time.Truncate(24 * time.Hour)
	k.in.OverlapUntil = today
	k.refused(t, "on the day itself", keyend.OverlapOpen, "", "")
	k.in.OverlapUntil = time.Time{}
	k.refused(t, "no day", keyend.OverlapOpen, "", "")
	k.in.OverlapUntil, k.in.RetireOn = today.AddDate(0, 6, 0), today.AddDate(0, 0, -1)
	k.refused(t, "an earlier day with no reason", keyend.OverlapOpen, "", "")
	k.in.Reason = "the old card is worn"
	k.make(t)
	k.in.ReplacedBy = "D"
	k.refused(t, "a replacement that is not there", keyend.TargetRequired, "", "")
}

func TestCompanyRetireRefusesAKeyThatCannotSign(t *testing.T) {
	k := reNew(t, "B")
	k.in.Time = k.in.Time.AddDate(2, 0, 0)
	k.refused(t, "a list that ended", keyend.RootAbsent, "", "")
	k.in.Label = "Z"
	if _, err := JudgeCompanyRetire(k.in); err == nil {
		t.Error("a label that is not there")
	}
}

// The next CRL of a key that stays holds what the history says that it must revoke, also when it is its first one.
func TestCompanyRetireRevokesWhatTheHistoryAsksFor(t *testing.T) {
	for _, by := range []string{"A", "B"} {
		k := reNew(t, by)
		roots := crBlocks(t, k.in.Previous["ca-bundle.pem"])
		n := reSerial(3)
		k.in.Entries = map[string][]pki.CRLEntry{"B": {{Serial: n, RevokedAt: k.in.Time.AddDate(0, -1, 0), Reason: pki.CRLSuperseded, NotAfter: k.in.Time.AddDate(0, 5, 0)}}}
		crl := must[*pki.CRL](t)(pki.ReadCRL(reSet(k.make(t))["crl-B.pem"], roots[1]))
		if len(crl.Entries) != 1 || crl.Entries[0].Serial.Cmp(n) != 0 || crl.Number != 3 {
			t.Fatal(by, crl)
		}
	}
}

// A vouch between two keys that stay is copied as it is, until it ends.
func TestCompanyRetireKeepsAVouchThatStillCounts(t *testing.T) {
	k := reNew(t, "A")
	k.in.Label, k.in.ReplacedBy, k.in.OverlapUntil = "B", "", time.Time{}
	k.in.RetireOn, k.in.Reason = k.in.Time.AddDate(0, 0, -2).Truncate(24*time.Hour), "a smaller set"
	set := reSet(k.make(t))
	for _, name := range []string{"vouches/x509-C-by-A.pem", "vouches/openpgp-C-by-A.pgp"} {
		if len(set[name]) == 0 || !bytes.Equal(set[name], k.in.Previous[name]) {
			t.Error(name)
		}
	}
	if len(set) != 7 {
		t.Error(slices.Sorted(maps.Keys(set)))
	}
}

func TestCompanyRetireRefusesAnInputThatIsNotWhole(t *testing.T) {
	for _, c := range []struct {
		name, want string
		change     func(k *reKit)
	}{
		{"no signer", "not whole", func(k *reKit) { k.in.Signer = nil }},
		{"a part of a second", "whole seconds", func(k *reKit) { k.in.Time = k.in.Time.Add(1) }},
		{"another name", "subject", func(k *reKit) { k.in.Name = "Other Co" }},
		{"no digest of the last record", "last record", func(k *reKit) { k.in.LastRecordSHA256 = "" }},
		{"a number that is not above", "not above", func(k *reKit) { k.in.Sequence = 2 }},
		{"a time before the list", "before the previous", func(k *reKit) { k.in.Time = k.in.Time.AddDate(-1, 0, 0) }},
		{"a lost history", "from this history", func(k *reKit) { k.in.Earlier = nil }},
		{"a set with no signatures", "root-list.jws", func(k *reKit) { delete(k.in.Previous, "root-list.jws") }},
		{"the card of another key", "holds another key", func(k *reKit) {
			k.keys[CompanyKey{"A", port.PurposeX509Root}] = k.keys[CompanyKey{"B", port.PurposeX509Root}]
		}},
	} {
		k := reNew(t, "B")
		c.change(k)
		made, err := RetireCompanyKey(context.Background(), k.in)
		if err == nil || made != nil || !strings.Contains(err.Error(), c.want) || len(k.done) != 0 {
			t.Errorf("%s: made %v, %d signatures, error %v, want %q", c.name, made != nil, len(k.done), err, c.want)
		}
	}
}

// A fault or a stop at any signature gives nothing out.
func TestCompanyRetireAFaultAtEachSignatureGivesNothingOut(t *testing.T) {
	k := reNew(t, "B")
	real := maps.Clone(k.keys)
	for _, how := range []string{"fails", "signs something else", "stops"} {
		for at := 1; at <= 4; at++ {
			count := 0
			k.done, k.in.Before = nil, nil
			for key, s := range real {
				k.keys[key] = s
				if how != "stops" {
					k.keys[key] = cmFault{Signer: s, count: &count, at: at, fail: how == "fails"}
				}
			}
			if how == "stops" {
				k.in.Before = func(s CompanySignature) error {
					if s.N == at {
						return errors.New("stop here")
					}
					return nil
				}
			}
			made, err := RetireCompanyKey(context.Background(), k.in)
			if err == nil || made != nil || len(k.done) != at-1 || (how != "stops" && count != at) || how == "stops" && !strings.Contains(err.Error(), "stop here") {
				t.Errorf("%s at %d: made %v, error %v, %d asked, %d counted", how, at, made != nil, err, count, len(k.done))
			}
		}
	}
}

// The judge alone refuses what the maker never writes.
func TestCompanyRetireJudge(t *testing.T) {
	k := reNew(t, "B")
	made := k.make(t)
	set := reSet(made)
	flip := func(name string) []byte {
		data := bytes.Clone(set[name])
		data[len(data)/2] ^= 1
		return data
	}
	crl := crBlocks(t, k.in.Previous["ca-bundle.pem"])[1]
	keyB := k.keys[CompanyKey{"B", port.PurposeX509Root}]
	apart := reWith(made, "crl-B.pem", set["crl-B.pem"])
	apart.Outside = []CompanyFile{{Path: "x.removal.jws", Data: []byte("x")}}
	for name, bad := range map[string]*CompanyMade{
		"the previous list":              reWith(made, "root-list.json", k.in.Previous["root-list.json"]),
		"a byte of the list":             reWith(made, "root-list.json", flip("root-list.json")),
		"a byte of the bundle":           reWith(made, "ca-bundle.pem", flip("ca-bundle.pem")),
		"the previous bundle":            reWith(made, "ca-bundle.pem", k.in.Previous["ca-bundle.pem"]),
		"a byte of the keyring":          reWith(made, "keyring.gpg", flip("keyring.gpg")),
		"the previous keyring":           reWith(made, "keyring.gpg", k.in.Previous["keyring.gpg"]),
		"no CRL":                         reWith(made, "crl-B.pem", nil),
		"the previous CRL":               reWith(made, "crl-B.pem", k.in.Previous["crl-B.pem"]),
		"a CRL with one entry more":      reWith(made, "crl-B.pem", reCRL(t, crl, keyB, []*big.Int{reSerial(7)}, 3, k.in.Time)),
		"a CRL of another time":          reWith(made, "crl-B.pem", reCRL(t, crl, keyB, nil, 3, k.in.Time.Add(-time.Second))),
		"a vouch less":                   reWith(made, "vouches/x509-C-by-B.pem", nil),
		"a byte of a vouch":              reWith(made, "vouches/openpgp-C-by-B.pgp", flip("vouches/openpgp-C-by-B.pgp")),
		"a vouch by the key that ends":   reWith(made, "vouches/x509-C-by-A.pem", set["vouches/x509-C-by-B.pem"]),
		"the CRL of the key that ends":   reWith(made, "crl-A.pem", []byte("x")),
		"a file for the folder apart":    apart,
		"a file that is not in the set":  {SetDir: made.SetDir, Files: append(slices.Clone(made.Files), CompanyFile{Path: "roots/A/root.json"})},
		"a file twice":                   {SetDir: made.SetDir, Files: append(slices.Clone(made.Files), made.Files[0])},
		"a set with the name of another": {SetDir: "trust/3-00000000", Files: made.Files},
	} {
		if err := judgeCompanyRetire(k.in, bad); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	if err := judgeCompanyRetire(k.in, made); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*CompanyRetireIn){
		"another key":  func(in *CompanyRetireIn) { in.Label = "B" },
		"another time": func(in *CompanyRetireIn) { in.Time = in.Time.Add(time.Hour) },
	} {
		in := k.in
		change(&in)
		if err := judgeCompanyRetire(in, made); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}
