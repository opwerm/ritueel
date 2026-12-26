package ceremony_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/verifier"
)

// The tests of the next trust set of several main keys, on the set of a simulated birth. The names have MainSet.

// msW is a bundle after its birth, with the present set and the signers of the two born keys.
type msW struct {
	*mrW
	in      ceremony.MainSetIn
	at      time.Time // the time of the new signatures
	birth   string    // the folder of the birth ceremony
	labels  map[string]string
	issuers map[string]*openpgp.AdoptedIssuer // by label, B and C
	keys    map[string]*openpgp.ForeignKey
	signers map[string]crypto.Signer
	made    int // the revocations that were made
}

func msNew(t *testing.T, userIDs int) *msW {
	t.Helper()
	m := mrNew(t, userIDs)
	p, done, err := m.birth()
	if err != nil {
		t.Fatalf("the birth: %v\n%s", err, m.console)
	}
	rec := m.record(p.Name)
	w := &msW{mrW: m, at: p.Time.Add(time.Minute), birth: p.Name, labels: map[string]string{},
		issuers: map[string]*openpgp.AdoptedIssuer{}, keys: map[string]*openpgp.ForeignKey{}, signers: map[string]crypto.Signer{},
		in: ceremony.MainSetIn{Dir: done.TrustSet, Sequence: rec.TrustSequence, Next: rec.TrustSequence + 1,
			Files: map[string][]byte{}, Listed: map[string]string{}}}
	for _, a := range rec.Artifacts {
		if name, ok := strings.CutPrefix(a.Path, done.TrustSet+"/"); ok {
			w.in.Files[name], w.in.Listed[name] = m.read(a.Path), a.SHA256
		}
	}
	roots, err := filepath.Glob(filepath.Join(m.dir(), "roots", "*", "root.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range roots {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		r, err := files.ReadRootJSON(data)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Adopted && !r.Born() {
			continue
		}
		k := personalset.MainKey{Label: r.Label, Fingerprint: r.OpenPGPFingerprint, Adopted: r.Adopted, VouchedBy: r.VouchedBy}
		if r.Vouches != nil {
			k.VouchSHA256 = r.Vouches.OpenPGPSHA256
		}
		w.in.Keys = append(w.in.Keys, k)
		w.labels[r.Label] = r.OpenPGPFingerprint
		if r.Born() {
			w.issuer(r, map[string]int{"B": 0, "C": 1}[r.Label])
		}
	}
	w.in.Published = w.labels["B"]
	return w
}

// issuer opens the root card of a born key for signing.
func (w *msW) issuer(r *files.RootJSON, card int) {
	t := w.t.(*testing.T)
	t.Helper()
	block, _ := pem.Decode(w.read(files.BornAttestationPaths(r)[0]))
	att, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	c, err := rootcard.Open(context.Background(), w.cards[card].Options(rootcard.JobSign))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Unlock(context.Background(), bytes.Clone(mmkPINs[card])); err != nil {
		t.Fatal(err)
	}
	var signer crypto.Signer
	if signer, err = c.Signer(context.Background(), att.RawSubjectPublicKeyInfo, func() {}); err != nil {
		t.Fatal(err)
	}
	own, _, err := openpgp.SplitCertifications(w.in.Files[r.OpenPGPFingerprint+".pgp"])
	if err != nil {
		t.Fatal(err)
	}
	held, err := openpgp.ParseHeldDigest(files.Digest(own))
	if err != nil {
		t.Fatal(err)
	}
	key, err := openpgp.ReadForeignCertificate(own, held)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := openpgp.NewAdoptedIssuer(key, signer)
	if err != nil {
		t.Fatal(err)
	}
	w.keys[r.Label], w.issuers[r.Label], w.signers[r.Label] = key, issuer, signer
}

type msDigestSigner struct{ key *ecdsa.PrivateKey }

func (d msDigestSigner) Sign(digest []byte) ([]byte, error) {
	r, s, err := ecdsa.Sign(rand.Reader, d.key, digest)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 96)
	r.FillBytes(out[:48])
	s.FillBytes(out[48:])
	return out, nil
}

// binding is a new subkey of capability what, bound by the key with the label.
func (w *msW) binding(label, what string) *openpgp.AdoptedBinding {
	w.t.Helper()
	check := func(err error) {
		if err != nil {
			w.t.Fatal(err)
		}
	}
	if what == "encrypt" {
		scalar, err := openpgp.GenerateEncryptionScalar(rand.Reader)
		check(err)
		sub, err := openpgp.NewEncryptionSubkey(scalar, w.at)
		check(err)
		b, err := openpgp.BindAdoptedEncryptionSubkey(rand.Reader, w.issuers[label], sub, w.at)
		check(err)
		return b
	}
	s, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	check(err)
	sub, err := openpgp.NewSubkey(&s.PublicKey, w.at)
	check(err)
	primary, err := openpgp.AdoptedPrimaryKey(w.keys[label])
	check(err)
	back, err := openpgp.BackSign(msDigestSigner{s}, sub, []*openpgp.PrimaryKey{primary}, w.at)
	check(err)
	b, err := openpgp.BindAdoptedSubkey(rand.Reader, w.issuers[label], openpgp.AdoptedBindParams{CeremonyTime: w.at, Subkey: sub.Packet(), BackSig: back[0], Capability: what})
	check(err)
	return b
}

// revocation is the packet of the revocation "superseded" that the birth made for the key.
func (w *msW) revocation(fingerprint string) []byte {
	w.t.Helper()
	file, err := os.ReadFile(filepath.Join(w.revDir, fingerprint+".superseded.asc"))
	if err != nil {
		w.t.Fatal(err)
	}
	packet, err := openpgp.ReadSignatureFile(file)
	if err != nil {
		w.t.Fatal(err)
	}
	return packet
}

func msChange(bindings ...*openpgp.AdoptedBinding) ceremony.MainKeyChange {
	return ceremony.MainKeyChange{Bindings: bindings}
}

func (w *msW) next(in ceremony.MainSetIn) *ceremony.MainSet {
	w.t.Helper()
	out, err := ceremony.NextMainSet(in)
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

// same holds that only the two files of B differ between the present set and the new one.
func (w *msW) same(in ceremony.MainSetIn, out *ceremony.MainSet, certificate []byte) {
	w.t.Helper()
	var names []string
	for _, f := range out.Files {
		name := strings.TrimPrefix(f.Path, out.Dir+"/")
		names = append(names, name)
		changed := name == in.Published+".pgp" || name == in.Published+".asc"
		if changed == bytes.Equal(f.Data, in.Files[name]) || f.SHA256 != files.Digest(f.Data) {
			w.t.Errorf("%s: changed %v", name, !changed)
		}
		if name == in.Published+".pgp" {
			if !bytes.Equal(f.Data, certificate) || f.SHA256 != out.CertificateSHA256 {
				w.t.Error("the certificate of B is not the old one with the new packets at its end")
			}
		}
	}
	if !slices.Equal(names, slices.Sorted(maps.Keys(in.Files))) {
		w.t.Errorf("the files are %v", names)
	}
	if want := "trust/" + personalset.SetName(in.Next, out.CertificateSHA256); out.Dir != want {
		w.t.Errorf("the folder %s, not %s", out.Dir, want)
	}
}

// present is the input of the change after out.
func msAfter(in ceremony.MainSetIn, out *ceremony.MainSet) ceremony.MainSetIn {
	in.Dir, in.Sequence, in.Next = out.Dir, in.Next, in.Next+1
	in.Files, in.Listed = map[string][]byte{}, map[string]string{}
	for _, f := range out.Files {
		name := strings.TrimPrefix(f.Path, out.Dir+"/")
		in.Files[name], in.Listed[name] = f.Data, f.SHA256
	}
	return in
}

// record writes the ceremony that lists the new set, after the record of the ceremony prev.
func (w *msW) record(prev, name string, out *ceremony.MainSet, sequence int64, at time.Time) string {
	w.t.Helper()
	return w.recordApplied(prev, map[string]any{"change": files.ChangeBindSubkey, "object": "delegations/" + name}, out, sequence, at)
}

func (w *msW) recordApplied(prev string, applied map[string]any, out *ceremony.MainSet, sequence int64, at time.Time) string {
	w.t.Helper()
	before := w.cgW.record(prev)
	folder := at.UTC().Format("20060102T150405Z") + "-apply"
	transcript := []byte("ceremony " + folder + "\n")
	rec := *before
	rec.Ceremony, rec.PrevRecordSHA256 = folder, files.Digest(w.read("history/"+prev+"/record.json"))
	rec.TrustSequence, rec.TranscriptSHA256 = sequence, files.Digest(transcript)
	rec.Revocations, rec.OverlapUntil, rec.Signatures = nil, "", nil
	rec.Root = &files.PlanRoot{Label: "B", Store: files.StorePIV, OpenPGP: w.in.Published}
	rec.Applied = []any{applied}
	rec.Artifacts = nil
	for _, f := range out.Files {
		rec.Artifacts = append(rec.Artifacts, files.FileRef{Path: f.Path, SHA256: f.SHA256})
		w.write(f.Path, string(f.Data))
	}
	plan := files.Plan{Version: 1, Command: files.CommandApply, Ceremony: folder, LastRecordSHA256: rec.PrevRecordSHA256,
		TrustSequence: &sequence, Wanted: rec.Wanted}
	planBytes, err := plan.Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	rec.PlanSHA256 = files.Digest(planBytes)
	attempt := files.Attempt{Version: 1, Ceremony: folder, PlanSHA256: rec.PlanSHA256}
	attemptBytes, err := attempt.Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	rec.AttemptSHA256, rec.BirthsSHA256, rec.SignaturesSHA256 = files.Digest(attemptBytes), "", ""
	recordBytes, err := rec.Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	base := "history/" + folder + "/"
	for _, ref := range rec.Wanted {
		w.write(base+files.WantedDir+"/"+ref.Path, string(w.read("history/"+prev+"/"+files.WantedDir+"/"+ref.Path)))
	}
	w.write(base+files.PlanFile, string(planBytes))
	w.write(base+files.AttemptFile, string(attemptBytes))
	w.write(base+files.TranscriptFile, string(transcript))
	w.write(base+files.RecordFile, string(recordBytes))
	return folder
}

func TestTheMainSetChangesOnlyTheCertificateOfThePublishedKey(t *testing.T) {
	w := msNew(t, 2)
	in := w.in
	first := []*openpgp.AdoptedBinding{w.binding("B", "sign"), w.binding("B", "authenticate")}
	in.Change = msChange(first...)
	out := w.next(in)
	cert := slices.Concat(in.Files[in.Published+".pgp"], first[0].Packets(), first[1].Packets())
	w.same(in, out, cert)
	if !bytes.Equal(w.in.Files[w.in.Published+".pgp"], w.in.Files[in.Published+".pgp"]) || out.Dir == in.Dir {
		t.Error("the input changed, or the folder did not")
	}
	folder := w.record(w.birth, "one", out, in.Next, w.at.Add(time.Hour))
	w.clean("after the first change")

	in2 := msAfter(in, out)
	second := w.binding("B", "encrypt")
	in2.Change = msChange(second)
	out2 := w.next(in2)
	cert2 := slices.Concat(cert, second.Packets())
	w.same(in2, out2, cert2)
	w.record(folder, "two", out2, in2.Next, w.at.Add(2*time.Hour))
	w.clean("after the second change")
	if st := w.state(); st.CertificateSHA256 != out2.CertificateSHA256 {
		t.Errorf("the state is of another certificate")
	}

	// GnuPG takes the new certificate over the old one.
	h := verifier.NewGPGHome(t)
	for _, data := range [][]byte{w.in.Files[w.labels["A"]+".pgp"], w.in.Files[in.Published+".pgp"], cert2} {
		if _, status, err := h.Run(data, "--import"); err != nil {
			t.Fatalf("import: %v: %s", err, status)
		}
	}
	listed, status, err := h.Run(nil, "--with-colons", "--with-subkey-fingerprint", "--check-sigs", in.Published)
	if err != nil {
		t.Fatalf("list: %v: %s", err, status)
	}
	text := string(listed)
	for _, b := range append(first, second) {
		if !strings.Contains(text, ":"+strings.ToUpper(b.Fingerprint())+":") {
			t.Errorf("GnuPG does not list the subkey %s:\n%s", b.Fingerprint(), text)
		}
	}
	if !slices.ContainsFunc(strings.Split(text, "\n"), func(line string) bool {
		f := strings.Split(line, ":")
		return len(f) > 10 && f[0] == "sig" && f[1] == "!" && f[4] == strings.ToUpper(w.labels["A"][24:]) && strings.HasPrefix(f[10], "10")
	}) {
		t.Errorf("GnuPG does not show the certification of A:\n%s", text)
	}
}

// msPackets are the packets of a certificate with headers of the new format, each whole.
func msPackets(t *testing.T, data []byte) (out [][]byte) {
	t.Helper()
	for len(data) > 0 {
		head, n := 2, int(data[1])
		switch {
		case n >= 224:
			t.Fatal("a length that is not read")
		case n >= 192:
			head, n = 3, (n-192)<<8+int(data[2])+192
		}
		out, data = append(out, data[:head+n]), data[head+n:]
	}
	return out
}

// msWithoutBackSig is a binding element whose signature lost the embedded back-signature of its unhashed area.
func msWithoutBackSig(t *testing.T, element []byte) []byte {
	t.Helper()
	p := msPackets(t, element)
	body := p[1][2:]
	if p[1][1] >= 192 {
		body = p[1][3:]
	}
	at := 6 + int(binary.BigEndian.Uint16(body[4:]))
	end := at + 2 + int(binary.BigEndian.Uint16(body[at:]))
	var area []byte
	for rest := body[at+2 : end]; len(rest) > 0; {
		size := 1 + int(rest[0])
		if rest[0] >= 192 {
			size = 2 + (int(rest[0])-192)<<8 + int(rest[1]) + 192
		}
		typeAt := 1
		if rest[0] >= 192 {
			typeAt = 2
		}
		if rest[typeAt] != 32 {
			area = append(area, rest[:size]...)
		}
		rest = rest[size:]
	}
	made := slices.Concat(body[:at], []byte{byte(len(area) >> 8), byte(len(area))}, area, body[end:])
	if len(made) >= 192 {
		t.Fatal("the signature is longer than the helper writes")
	}
	return slices.Concat(p[0], []byte{0xC2, byte(len(made))}, made)
}

func TestTheMainSetRefuses(t *testing.T) {
	w := msNew(t, 1)
	made := w.binding("B", "sign")
	good := made.Packets()
	// the key of good once more, under the algorithm octet of an agreement key and with its parameters
	agreement := append(slices.Clone(msPackets(t, good)[0][2:]), 3, 1, 9, 9)
	agreement[5] = 18
	agreement = append([]byte{0xCE, byte(len(agreement))}, agreement...)
	b, c, a := w.labels["B"], w.labels["C"], w.labels["A"]
	sigOf := func(element []byte) []byte { return msPackets(t, element)[1] }
	aSubkey := msPackets(t, w.in.Files[a+".pgp"])
	aSubkey = aSubkey[slices.IndexFunc(aSubkey, func(p []byte) bool { return p[0] == 0xCE }):]
	cPrimary := slices.Clone(msPackets(t, w.in.Files[c+".pgp"])[0])
	cPrimary[0] = 0xCE
	flipped := slices.Clone(good)
	flipped[len(flipped)-1] ^= 1
	vouch := "vouches/" + personalset.VouchName("C", "B")

	// the packets that no signer of ritueel need have made
	raw := map[string]struct {
		packets [][]byte
		says    string
	}{
		"bytes after the binding":       {[][]byte{slices.Concat(good, good)}, "not a subkey and a signature"},
		"does not verify":               {[][]byte{flipped}, "do not verify"},
		"the signature of another":      {[][]byte{slices.Concat(msPackets(t, w.binding("B", "sign").Packets())[0], sigOf(good))}, "do not verify"},
		"no back-signature":             {[][]byte{msWithoutBackSig(t, good)}, "do not verify"},
		"a revocation by B":             {[][]byte{slices.Concat(msPackets(t, good)[0], w.revocation(b))}, "not a subkey binding"},
		"a subkey of A":                 {[][]byte{slices.Concat(aSubkey[0], sigOf(good))}, "a key of the set already"},
		"the primary of C":              {[][]byte{slices.Concat(cPrimary, sigOf(good))}, "a key of the set already"},
		"a signing key again, to agree": {[][]byte{good, slices.Concat(agreement, sigOf(good))}, "given twice"},
	}
	for name, c := range raw {
		t.Run(name, func(t *testing.T) {
			out, err := ceremony.MainSetOfPacketsForTest(w.in, c.packets)
			if out != nil || !errors.Is(err, ceremony.ErrMainSet) || !strings.Contains(err.Error(), c.says) {
				t.Errorf("want %q: %v", c.says, err)
			}
		})
	}

	// A set that a closing record lists took the next number, so the number after it is the one to take.
	closed := w.in
	closed.Change, closed.Closed, closed.Next = msChange(made), w.in.Sequence+1, w.in.Sequence+2
	w.next(closed)

	// revoke puts its revocation into the certificate of the key
	revoke := func(in *ceremony.MainSetIn, key string) {
		p := msPackets(t, in.Files[key+".pgp"])
		cert := slices.Concat(p[0], w.revocation(key), bytes.Join(p[1:], nil))
		armoured, err := openpgp.ArmourPublicKey(cert)
		if err != nil {
			t.Fatal(err)
		}
		in.Files[key+".pgp"], in.Files[key+".asc"] = cert, armoured
		in.Listed[key+".pgp"], in.Listed[key+".asc"] = files.Digest(cert), files.Digest(armoured)
	}

	cases := map[string]struct {
		change func(in *ceremony.MainSetIn)
		says   string
	}{
		"a file of C is missing":  {func(in *ceremony.MainSetIn) { delete(in.Files, c+".asc") }, "present set"},
		"a vouch file is missing": {func(in *ceremony.MainSetIn) { delete(in.Files, vouch) }, "present set"},
		"a file is not listed":    {func(in *ceremony.MainSetIn) { delete(in.Listed, a+".pgp") }, "present set"},
		"a main key is not in it": {func(in *ceremony.MainSetIn) {
			in.Keys = append(in.Keys, personalset.MainKey{Label: "D", Fingerprint: strings.Repeat("d", 40), VouchedBy: "B"})
		}, "every main key"},
		"B has another digest":       {func(in *ceremony.MainSetIn) { in.Listed[b+".pgp"] = in.Listed[c+".pgp"] }, "does not have the digest"},
		"C changes":                  {func(in *ceremony.MainSetIn) { in.Published = c }, "not the published key"},
		"the same trust number":      {func(in *ceremony.MainSetIn) { in.Next = in.Sequence }, "the next one is"},
		"a trust number skipped":     {func(in *ceremony.MainSetIn) { in.Next = in.Sequence + 2 }, "the next one is"},
		"the number of a closed set": {func(in *ceremony.MainSetIn) { in.Closed = in.Next }, "the next one is"},
		"nothing to add":             {func(in *ceremony.MainSetIn) { in.Change = msChange() }, "nothing to add"},
		"a nil binding":              {func(in *ceremony.MainSetIn) { in.Change = msChange(made, nil) }, "binding 1 is empty"},
		"an empty binding":           {func(in *ceremony.MainSetIn) { in.Change = msChange(&openpgp.AdoptedBinding{}) }, "binding 0 is empty"},
		"too many subkeys": {func(in *ceremony.MainSetIn) {
			in.Change = msChange(slices.Repeat([]*openpgp.AdoptedBinding{made}, openpgp.MaxForeignSubkeys+1)...)
		}, "more new subkeys"},
		"signed by C":          {func(in *ceremony.MainSetIn) { in.Change = msChange(w.binding("C", "sign")) }, "not signed by the published key"},
		"a subkey given twice": {func(in *ceremony.MainSetIn) { in.Change = msChange(made, made) }, "given twice"},
		"a subkey of B already": {func(in *ceremony.MainSetIn) {
			first := *in
			first.Change = msChange(made)
			*in = msAfter(first, w.next(first))
			in.Change = msChange(made)
		}, "a key of the set already"},
		// C takes over from a revoked B, so the set is named after C
		"B is revoked": {func(in *ceremony.MainSetIn) {
			revoke(in, b)
			in.Dir = "trust/" + personalset.SetName(in.Sequence, in.Listed[c+".pgp"])
		}, "not the published key"},
		"B and C are revoked": {func(in *ceremony.MainSetIn) {
			revoke(in, b)
			revoke(in, c)
			in.Dir = "trust/" + personalset.SetName(in.Sequence, in.Listed[b+".pgp"])
		}, "is revoked"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			in := w.in
			in.Files, in.Listed, in.Keys = maps.Clone(in.Files), maps.Clone(in.Listed), slices.Clone(in.Keys)
			in.Change = msChange(made)
			c.change(&in)
			out, err := ceremony.NextMainSet(in)
			if out != nil || !errors.Is(err, ceremony.ErrMainSet) || !strings.Contains(err.Error(), c.says) {
				t.Errorf("want %q: %v", c.says, err)
			}
		})
	}
}

func TestTheMainSetLosesAndReordersNothing(t *testing.T) {
	w := msNew(t, 1)
	b, a := w.in.Published, w.labels["A"]
	p := msPackets(t, w.in.Files[b+".pgp"])
	last := len(p) - 1
	vouch := "vouches/" + personalset.VouchName("C", "B")
	cases := map[string]func(next map[string][]byte){
		"a vouch file is gone":    func(n map[string][]byte) { delete(n, vouch) },
		"a vouch file is another": func(n map[string][]byte) { n[vouch] = append(slices.Clone(n[vouch]), 0) },
		"a file of A is another":  func(n map[string][]byte) { n[a+".asc"] = append(slices.Clone(n[a+".asc"]), 0) },
		"a file has another name": func(n map[string][]byte) { n["x"] = n[vouch]; delete(n, vouch) },
		"B loses a packet":        func(n map[string][]byte) { n[b+".pgp"] = bytes.Join(p[:last], nil) },
		"B has two packets reordered": func(n map[string][]byte) {
			n[b+".pgp"] = slices.Concat(bytes.Join(p[:last-1], nil), p[last], p[last-1])
		},
	}
	if err := ceremony.MainSetKeepsForTest(b, w.in.Files, maps.Clone(w.in.Files)); err != nil {
		t.Fatal(err)
	}
	for name, change := range cases {
		next := maps.Clone(w.in.Files)
		change(next)
		if err := ceremony.MainSetKeepsForTest(b, w.in.Files, next); !errors.Is(err, ceremony.ErrMainSet) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
