package ceremony_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/verifier"
)

// The tests of the next trust set after revocations of subkeys. The names have MainSet.

// adoptedSigner opens the key file of the adopted key of the world.
func (w *msW) adoptedSigner() {
	t := w.t.(*testing.T)
	t.Helper()
	a := w.state().Adopted()
	w.labels["A"] = a.Fingerprint
	store, err := software.Open(software.Config{KeyDir: w.keyDir(), BundleDir: w.dir(), Mode: software.ModePassphrase, Passphrases: &mgSource{}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := store.OpenAdopted(context.Background(), a.Label, software.Expect{Fingerprint: a.Fingerprint, Created: a.Created, Cert: a.Certificate})
	if err != nil {
		t.Fatal(err)
	}
	w.signers["A"] = key
}

// keyOf is the key with the label as the certificate of the set in reads.
func (w *msW) keyOf(label string, in ceremony.MainSetIn) *openpgp.ForeignKey {
	w.t.Helper()
	own, _, err := openpgp.SplitCertifications(in.Files[w.labels[label]+".pgp"])
	if err != nil {
		w.t.Fatal(err)
	}
	held, err := openpgp.ParseHeldDigest(files.Digest(own))
	if err != nil {
		w.t.Fatal(err)
	}
	key, err := openpgp.ReadForeignCertificate(own, held)
	if err != nil {
		w.t.Fatal(err)
	}
	return key
}

// revoke is a revocation of the subkey with the fingerprint by the key with the label, made from the set in.
func (w *msW) revoke(label string, in ceremony.MainSetIn, fp string) *openpgp.SubkeyRevocation {
	w.t.Helper()
	key := w.keyOf(label, in)
	issuer, err := openpgp.NewAdoptedIssuer(key, w.signers[label])
	if err != nil {
		w.t.Fatal(err)
	}
	// A revocation is later than every signature of the key.
	w.made++
	plan, err := openpgp.PlanSubkeyRevocation(key, w.at.Add(time.Duration(w.made)*time.Minute), fp, openpgp.Superseded)
	if err != nil {
		w.t.Fatal(err)
	}
	out, err := openpgp.RevokeAdoptedSubkey(rand.Reader, issuer, plan)
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

// revoked makes the set after the revocations of the key with the label and holds it: only the two files of that key
// differ, and its certificate is the old one with each revocation right after the binding of its subkey.
func (w *msW) revoked(in ceremony.MainSetIn, label string, revocations ...*openpgp.SubkeyRevocation) *ceremony.MainSet {
	w.t.Helper()
	fp := w.labels[label]
	in.Change = ceremony.MainKeyChange{Key: fp, Revocations: revocations}
	out := w.next(in)
	var names []string
	for _, f := range out.Files {
		name := strings.TrimPrefix(f.Path, out.Dir+"/")
		names = append(names, name)
		if changed := name == fp+".pgp" || name == fp+".asc"; changed == bytes.Equal(f.Data, in.Files[name]) || f.SHA256 != files.Digest(f.Data) {
			w.t.Errorf("%s: changed %v", name, !changed)
		}
		if name != fp+".pgp" {
			continue
		}
		var want [][]byte
		var subkey []byte
		old := msPackets(w.t.(*testing.T), in.Files[name])
		made := msPackets(w.t.(*testing.T), f.Data)
		for i, p := range old {
			want = append(want, p)
			if p[0] == 0xCE {
				subkey = p
			}
			last := i+1 == len(old) || old[i+1][0] != 0xC2
			for _, r := range revocations {
				if subkey != nil && last && slices.ContainsFunc(made, func(m []byte) bool { return bytes.Equal(m, r.Signature()) }) &&
					msSubkeyOf(made, r.Signature()) == string(subkey) {
					want = append(want, r.Signature())
				}
			}
		}
		if !slices.EqualFunc(made, want, bytes.Equal) {
			w.t.Error("the certificate is not the old one with each revocation after its subkey")
		}
	}
	if !slices.Equal(names, slices.Sorted(maps.Keys(in.Files))) {
		w.t.Errorf("the files are %v", names)
	}
	published := out.CertificateSHA256
	if label == "A" && published != in.Listed[in.Published+".pgp"] {
		w.t.Error("the digest is not that of the certificate of B")
	}
	if want := "trust/" + personalset.SetName(in.Next, published); out.Dir != want {
		w.t.Errorf("the folder %s, not %s", out.Dir, want)
	}
	return out
}

// msSubkeyOf is the subkey packet that stands last before the packet sig.
func msSubkeyOf(packets [][]byte, sig []byte) string {
	subkey := ""
	for _, p := range packets {
		switch {
		case p[0] == 0xCE:
			subkey = string(p)
		case bytes.Equal(p, sig):
			return subkey
		}
	}
	return ""
}

// held holds the state of the bundle: the named subkeys of the key are revoked, they stay bound, and the roles and
// the old cards are as before.
func (w *msW) held(before *personalstate.State, label string, revoked ...string) *personalstate.State {
	w.t.Helper()
	st := w.state()
	a, b := st.Adopted(), st.Published()
	if a.Active || !b.Active || st.Fingerprint != b.Fingerprint || !slices.Equal(st.OldCards, before.OldCards) || a.Revoked || b.Revoked {
		w.t.Errorf("after the revocation: A %+v, B %+v, old cards %v", a.Active, b.Active, st.OldCards)
	}
	key := b
	if label == "A" {
		key = a
	}
	bound, err := st.BoundSubkeys(w.fs())
	if err != nil {
		w.t.Fatal(err)
	}
	for _, fp := range revoked {
		if !slices.ContainsFunc(key.Subkeys, func(s personalstate.Subkey) bool { return s.Fingerprint == fp && s.Revoked }) {
			w.t.Errorf("%s of %s is not revoked in the state", fp, label)
		}
		if !slices.ContainsFunc(bound, func(s personalstate.BoundSubkey) bool { return s.Fingerprint == fp && s.Label == label }) {
			w.t.Errorf("%s of %s is no longer bound", fp, label)
		}
	}
	return st
}

// msWord is the change of a record of a revocation. No ceremony writes it yet: the command that revokes comes later.
func msWord() map[string]any {
	return map[string]any{"change": files.ChangeRevokeSubkey, "object": "openpgp/B"}
}

func TestTheMainSetRevokesSubkeys(t *testing.T) {
	w := msNew(t, 1)
	w.adoptedSigner()
	in := w.in
	sign, auth, enc := w.binding("B", "sign"), w.binding("B", "authenticate"), w.binding("B", "encrypt")
	in.Change = msChange(sign, auth, enc)
	bound := w.next(in)
	folder := w.record(w.birth, "one", bound, in.Next, w.at.Add(time.Hour))
	before := w.state()
	in = msAfter(in, bound)
	now := w.at.Add(2 * time.Hour)
	if d := before.DueUnderPublished(now); d == nil || len(d.Capabilities) != 0 || d.Encryption {
		t.Fatalf("before: due %+v", d)
	}

	// Each step is a set, a record, a clean history and a state.
	step := func(n int, label string, out *ceremony.MainSet, revoked ...string) *personalstate.State {
		t.Helper()
		folder = w.recordApplied(folder, msWord(), out, in.Next, w.at.Add(time.Duration(n)*time.Hour))
		w.clean("after a revocation")
		in = msAfter(in, out)
		return w.held(before, label, revoked...)
	}
	old := in.Files[w.labels["B"]+".pgp"]
	one := w.revoked(in, "B", w.revoke("B", in, sign.Fingerprint()))
	st := step(2, "B", one, sign.Fingerprint())
	if d := st.DueUnderPublished(now); !slices.Equal(d.Capabilities, []string{"sign"}) || d.Encryption {
		t.Errorf("due %+v", d)
	}
	two := w.revoked(in, "B", w.revoke("B", in, auth.Fingerprint()), w.revoke("B", in, enc.Fingerprint()))
	st = step(3, "B", two, sign.Fingerprint(), auth.Fingerprint(), enc.Fingerprint())
	if d := st.DueUnderPublished(now); !slices.Equal(d.Capabilities, []string{"sign", "authenticate", "encrypt"}) || !d.Encryption {
		t.Errorf("due %+v", d)
	}
	if r, err := st.RetirementAt(now); err != nil || r == nil || len(r.Missing) != 3 {
		t.Errorf("retirement %+v %v", r, err)
	}

	// A binding after a revocation.
	again := w.binding("B", "sign")
	in.Change = msChange(again)
	three := w.next(in)
	folder = w.record(folder, "two", three, in.Next, w.at.Add(4*time.Hour))
	w.clean("a binding after a revocation")
	in = msAfter(in, three)
	if d := w.state().DueUnderPublished(now); !slices.Equal(d.Capabilities, []string{"authenticate", "encrypt"}) {
		t.Errorf("due %+v", d)
	}

	// Revocations of the adopted key: one, then all the others, then a binding under B once more.
	var subs []string
	for _, s := range w.keyOf("A", in).Subkeys {
		if !s.Revoked {
			subs = append(subs, s.Fingerprint)
		}
	}
	if len(subs) < 2 {
		t.Fatalf("A has %d subkeys that can be revoked", len(subs))
	}
	certB := in.Files[w.labels["B"]+".pgp"]
	four := w.revoked(in, "A", w.revoke("A", in, subs[0]))
	step(5, "A", four, subs[0])
	var rest []*openpgp.SubkeyRevocation
	for _, fp := range subs[1:] {
		rest = append(rest, w.revoke("A", in, fp))
	}
	oldA := w.in.Files[w.labels["A"]+".pgp"]
	five := w.revoked(in, "A", rest...)
	st = step(6, "A", five, subs...)
	if st.Adopted().Role != personalstate.RoleAdopted || !bytes.Equal(in.Files[w.labels["B"]+".pgp"], certB) || st.CertificateSHA256 != three.CertificateSHA256 {
		t.Error("a revocation by A changed B")
	}
	last := w.binding("B", "authenticate")
	in.Change = msChange(last)
	six := w.next(in)
	w.record(folder, "three", six, in.Next, w.at.Add(7*time.Hour))
	w.clean("a binding after a revocation by A")

	// GnuPG takes each new certificate over the old one and shows the subkey as revoked.
	h := verifier.NewGPGHome(t)
	for _, data := range [][]byte{oldA, old, in.Files[w.labels["A"]+".pgp"], in.Files[w.labels["B"]+".pgp"]} {
		if _, status, err := h.Run(data, "--import"); err != nil {
			t.Fatalf("import: %v: %s", err, status)
		}
	}
	for label, fps := range map[string][]string{"A": subs, "B": {sign.Fingerprint(), auth.Fingerprint(), enc.Fingerprint()}} {
		listed, status, err := h.Run(nil, "--with-colons", "--with-subkey-fingerprint", "--list-keys", w.labels[label])
		if err != nil {
			t.Fatalf("list: %v: %s", err, status)
		}
		revoked := map[string]bool{}
		marked := false
		for _, line := range strings.Split(string(listed), "\n") {
			switch f := strings.Split(line, ":"); {
			case f[0] == "sub":
				marked = f[1] == "r"
			case f[0] == "fpr" && marked:
				revoked[strings.ToLower(f[9])], marked = true, false
			}
		}
		for _, fp := range fps {
			if !revoked[fp] {
				t.Errorf("GnuPG does not show the subkey %s of %s as revoked:\n%s", fp, label, listed)
			}
		}
	}
}

func TestTheMainSetRefusesARevocation(t *testing.T) {
	w := msNew(t, 1)
	w.adoptedSigner()
	sign := w.binding("B", "sign")
	in := w.in
	in.Change = msChange(sign)
	in = msAfter(in, w.next(in))
	a, b, c := w.labels["A"], w.labels["B"], w.labels["C"]
	ofB := w.revoke("B", in, sign.Fingerprint())
	ofA := w.revoke("A", in, w.keyOf("A", in).Subkeys[0].Fingerprint)
	ofBLater := w.revoke("B", in, sign.Fingerprint()) // another revocation of the same subkey
	rev := func(key string, r ...*openpgp.SubkeyRevocation) ceremony.MainKeyChange {
		return ceremony.MainKeyChange{Key: key, Revocations: r}
	}
	after := func(change ceremony.MainKeyChange) ceremony.MainSetIn {
		first := in
		first.Change = change
		return msAfter(first, w.next(first))
	}
	once := after(rev("", ofB)) // nothing said is the published key
	cases := map[string]struct {
		in     ceremony.MainSetIn
		change ceremony.MainKeyChange
		says   string
	}{
		"a subkey of A under B":   {in, rev(b, ofA), "not in the certificate"},
		"a subkey of B under A":   {in, rev(a, ofB), "not in the certificate"},
		"revoked already":         {once, rev(b, ofB), "revoked already"},
		"twice":                   {in, rev(b, ofB, ofB), "of revocation 1 is given twice"},
		"two of one subkey":       {in, rev(b, ofB, ofBLater), "of revocation 1 is given twice"},
		"nil":                     {in, rev(b, ofB, nil), "revocation 1 is empty"},
		"zero":                    {in, rev(b, &openpgp.SubkeyRevocation{}), "revocation 0 is empty"},
		"the standby key":         {in, rev(c, ofB), "neither the published key nor the adopted one"},
		"a key that is not there": {in, rev(strings.Repeat("d", 40), ofB), "neither the published key nor the adopted one"},
		"nothing for A":           {in, rev(a), "nothing to add"},
		"both kinds":              {in, ceremony.MainKeyChange{Bindings: []*openpgp.AdoptedBinding{w.binding("B", "sign")}, Revocations: []*openpgp.SubkeyRevocation{ofB}}, "not both"},
		"a binding for A":         {in, ceremony.MainKeyChange{Key: a, Bindings: []*openpgp.AdoptedBinding{w.binding("B", "sign")}}, "only the published key binds"},
		"a set that is not whole": {in, rev(b, ofB), "present set"},
	}
	for name, k := range cases {
		t.Run(name, func(t *testing.T) {
			got := k.in
			got.Change = k.change
			if name == "a set that is not whole" {
				got.Files = maps.Clone(got.Files)
				delete(got.Files, c+".asc")
			}
			out, err := ceremony.NextMainSet(got)
			if out != nil || !errors.Is(err, ceremony.ErrMainSet) || !strings.Contains(err.Error(), k.says) {
				t.Errorf("want %q: %v", k.says, err)
			}
		})
	}
}
