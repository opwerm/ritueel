package ceremony_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/trustset"
)

// The artifacts of an adoption: the root.json of the key and the personal trust set, and the twins of the checks of
// the first apply that judge them.

func aaFingerprint(a *aaMadeOnce) string { return a.plan.Adoption.Fingerprint }

func TestTheArtifactsOfAnAdoptionAreBuiltFromWhatWasMadeAndPassTheirChecks(t *testing.T) {
	a := aaMade(t)
	arts, err := ceremony.BuildAdoptedArtifacts(a.plan, a.made)
	if err != nil {
		t.Fatalf("BuildAdoptedArtifacts: %v", err)
	}
	fp := aaFingerprint(a)
	name, err := trustset.SetName(1, a.made.CertificateSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if arts.RootJSONPath != "roots/A/root.json" || arts.SetDir != "trust/"+name {
		t.Errorf("paths: %s, %s", arts.RootJSONPath, arts.SetDir)
	}
	want := []string{"roots/A/root.json", "trust/" + name + "/" + fp + ".asc", "trust/" + name + "/" + fp + ".pgp"}
	if got := arts.Paths(); !slices.Equal(got, want) || !slices.IsSorted(got) {
		t.Errorf("Paths = %v, want %v", got, want)
	}
	if len(arts.SetFiles) != 2 || arts.SetFiles[0].Name != fp+".pgp" || arts.SetFiles[1].Name != fp+".asc" {
		t.Fatalf("the files of the set: %+v", arts.SetFiles)
	}
	for _, f := range arts.SetFiles {
		if f.Perm != trustset.FileMode {
			t.Errorf("%s has the mode %v", f.Name, f.Perm)
		}
	}
	if !bytes.Equal(arts.SetFiles[0].Data, a.made.Certificate) || !bytes.Equal(arts.SetFiles[1].Data, a.made.Armoured) {
		t.Error("the set does not hold the certificate and its armoured form")
	}
	// the root.json is the adopted shape, the ceremony time and the key's own creation time
	r, err := files.ReadRootJSON(arts.RootJSON)
	if err != nil {
		t.Fatalf("ReadRootJSON: %v", err)
	}
	if !r.Adopted || r.Store != "software" || r.Test || r.X509SPKISHA256 != "" || r.RemovalSHA256 != "" ||
		r.CreatedAt != "2026-11-26T12:00:00Z" || r.OpenPGPFingerprint != fp || r.OpenPGPCreated != a.plan.Adoption.Created {
		t.Errorf("root.json: %+v", r)
	}
	if len(r.Revocations) != 2 || r.Revocations["compromised"] == "" || r.Revocations["superseded"] == "" {
		t.Errorf("revocations: %v", r.Revocations)
	}
	for _, e := range arts.Revocations {
		if e.Label != "A" || r.Revocations[e.Reason] != e.SHA256 {
			t.Errorf("the entry %+v of the record is not what root.json holds", e)
		}
	}
	if err := ceremony.CheckAdoptedRootJSON(arts.RootJSON, a.plan, a.made); err != nil {
		t.Errorf("CheckAdoptedRootJSON: %v", err)
	}
	// the builder gives copies: a change of what it returned does not reach what was made
	arts.SetFiles[0].Data[0] ^= 1
	if sum := sha256.Sum256(a.made.Certificate); hex.EncodeToString(sum[:]) != a.made.CertificateSHA256 {
		t.Error("the certificate that was made changed with the set")
	}
}

func TestThePersonalTrustSetIsWrittenWholeAndPassesItsCheck(t *testing.T) {
	r := aaStart(t)
	r.journals()
	r.artifacts()
	a := r.a
	if err := ceremony.CheckAdoptedSet(r.b.raw, r.arts.SetDir, aaFingerprint(a), a.made.CertificateSHA256); err != nil {
		t.Fatalf("CheckAdoptedSet: %v", err)
	}
	ents, err := os.ReadDir(r.setDir())
	if err != nil || len(ents) != 2 {
		t.Fatalf("the set holds %v: %v", ents, err)
	}
	// no root list, no CA bundle and no keyring
	for _, f := range append(trustset.FileNames(), trustset.KeyringFile) {
		if _, err := os.Stat(filepath.Join(r.setDir(), f)); err == nil {
			t.Errorf("the personal set holds %s", f)
		}
	}
	// a set is written once: the second write is refused and the set that stands is not changed (the writer leaves
	// its temporary folder, which it stops over, and deletes nothing)
	before := tree(t, r.setDir())
	if err := r.arts.WriteSet(r.b.w); err == nil {
		t.Error("the set was written over a set")
	}
	sameTree(t, "the second write of the set", before, tree(t, r.setDir()))
	if err := ceremony.CheckAdoptedSet(r.b.raw, r.arts.SetDir, aaFingerprint(a), a.made.CertificateSHA256); err != nil {
		t.Errorf("CheckAdoptedSet after the second write: %v", err)
	}
	if err := r.arts.WriteSet(nil); err == nil {
		t.Error("the set was written with no writer")
	}
}

func TestTheBuilderRefusesWhatWasMadeOfAnotherPlanOrAnotherKey(t *testing.T) {
	a := aaMade(t)
	other := func(edit func(m *ceremony.AdoptionMade)) *ceremony.AdoptionMade {
		m := *a.made
		m.Signatures = slices.Clone(m.Signatures)
		m.Revocations = slices.Clone(m.Revocations)
		m.Certificate = slices.Clone(m.Certificate)
		edit(&m)
		return &m
	}
	for name, m := range map[string]*ceremony.AdoptionMade{
		"another label":         other(func(m *ceremony.AdoptionMade) { m.Label = "B" }),
		"another fingerprint":   other(func(m *ceremony.AdoptionMade) { m.Fingerprint = strings.Repeat("a", 40) }),
		"a changed certificate": other(func(m *ceremony.AdoptionMade) { m.Certificate[len(m.Certificate)-1] ^= 1 }),
		"no armoured form":      other(func(m *ceremony.AdoptionMade) { m.Armoured = nil }),
		"a revocation lost":     other(func(m *ceremony.AdoptionMade) { m.Revocations = m.Revocations[:1] }),
		"another digest":        other(func(m *ceremony.AdoptionMade) { m.Revocations[0].SHA256 = strings.Repeat("e", 64) }),
		"swapped reasons": other(func(m *ceremony.AdoptionMade) {
			m.Revocations[0], m.Revocations[1] = m.Revocations[1], m.Revocations[0]
		}),
		"a signature lost": other(func(m *ceremony.AdoptionMade) { m.Signatures = m.Signatures[1:] }),
	} {
		_, err := ceremony.BuildAdoptedArtifacts(a.plan, m)
		aaPlain(t, name, err)
		var ae *ceremony.ArtifactError
		if !errors.As(err, &ae) {
			t.Errorf("%s: err = %v, want an artifact error", name, err)
		}
	}
	if _, err := ceremony.BuildAdoptedArtifacts(nil, a.made); err == nil {
		t.Error("artifacts were built for no plan")
	}
	if _, err := ceremony.BuildAdoptedArtifacts(a.plan, nil); err == nil {
		t.Error("artifacts were built for nothing made")
	}
	if _, err := ceremony.BuildAdoptedArtifacts(&ceremony.PlanOut{}, a.made); err == nil {
		t.Error("artifacts were built for an empty plan")
	}
}

func TestTheCheckOfRootJSONRefusesEveryMemberThatIsNotTheOneThatWasMade(t *testing.T) {
	a := aaMade(t)
	arts, err := ceremony.BuildAdoptedArtifacts(a.plan, a.made)
	if err != nil {
		t.Fatal(err)
	}
	good, err := files.ReadRootJSON(arts.RootJSON)
	if err != nil {
		t.Fatal(err)
	}
	variant := func(edit func(r *files.RootJSON)) []byte {
		r := *good
		r.Revocations = map[string]string{}
		for k, v := range good.Revocations {
			r.Revocations[k] = v
		}
		edit(&r)
		b, err := r.Canonical()
		if err != nil {
			t.Fatalf("a variant that the reader refuses cannot be written: %v", err)
		}
		return b
	}
	cases := map[string][]byte{
		"another label":         variant(func(r *files.RootJSON) { r.Label = "B" }),
		"another ceremony time": variant(func(r *files.RootJSON) { r.CreatedAt = "2026-11-26T12:00:01Z" }),
		"another fingerprint":   variant(func(r *files.RootJSON) { r.OpenPGPFingerprint = strings.Repeat("b", 40) }),
		"another creation":      variant(func(r *files.RootJSON) { r.OpenPGPCreated = "2020-01-01T00:00:00Z" }),
		"another digest":        variant(func(r *files.RootJSON) { r.Revocations["superseded"] = strings.Repeat("d", 64) }),
		"an extra reason":       variant(func(r *files.RootJSON) { r.Revocations["retired"] = strings.Repeat("d", 64) }),
		"not adopted":           variant(func(r *files.RootJSON) { r.Adopted = false }),

		"a test mark that the plan has not": variant(func(r *files.RootJSON) { r.Test = true }),
		"a test root": variant(func(r *files.RootJSON) {
			r.Store, r.Adopted = "software", false
			r.Test = true
			r.X509SPKISHA256 = strings.Repeat("a", 64)
			r.RemovalSHA256 = strings.Repeat("c", 64)
			r.OpenPGPFingerprint = ""
			r.OpenPGPCreated = ""
			r.Revocations = nil
		}),
		"another store": variant(func(r *files.RootJSON) { r.Store, r.Adopted = "piv", false }),
		"a line feed":   append(slices.Clone(arts.RootJSON), '\n'),
		"nothing":       nil,
	}
	for name, b := range cases {
		err := ceremony.CheckAdoptedRootJSON(b, a.plan, a.made)
		aaPlain(t, name, err)
		var ae *ceremony.ArtifactError
		if !errors.As(err, &ae) {
			t.Errorf("%s: err = %v, want an artifact error", name, err)
		}
	}
	if err := ceremony.CheckAdoptedRootJSON(arts.RootJSON, nil, a.made); err == nil {
		t.Error("a root.json was checked against no plan")
	}
}

func TestTheCheckOfThePersonalSetRefusesAnySetThatIsNotExactlyTheTwoFiles(t *testing.T) {
	cert := func(r *aaRun) string { return filepath.Join(r.setDir(), aaFingerprint(r.a)+".pgp") }
	asc := func(r *aaRun) string { return filepath.Join(r.setDir(), aaFingerprint(r.a)+".asc") }
	cases := map[string]func(r *aaRun){
		"an extra file":     func(r *aaRun) { aaWrite(t, filepath.Join(r.setDir(), "notes.txt"), []byte("x")) },
		"a root list":       func(r *aaRun) { aaWrite(t, filepath.Join(r.setDir(), trustset.RootListFile), []byte("{}")) },
		"a leftover folder": func(r *aaRun) { _ = os.Mkdir(filepath.Join(r.setDir(), "more"), 0o755) },
		"no certificate":    func(r *aaRun) { _ = os.Remove(cert(r)) },
		"no armoured form":  func(r *aaRun) { _ = os.Remove(asc(r)) },
		"a changed certificate": func(r *aaRun) {
			b, _ := os.ReadFile(cert(r))
			b[len(b)-1] ^= 1
			aaWrite(t, cert(r), b)
		},
		"a changed armoured form": func(r *aaRun) {
			b, _ := os.ReadFile(asc(r))
			i := bytes.Index(b, []byte("\n\n")) + 3
			b[i] = 'A' + (b[i]-'A'+1)%26
			aaWrite(t, asc(r), b)
		},
		"an armoured form of nothing": func(r *aaRun) { aaWrite(t, asc(r), []byte("not armour\n")) },
		"the right block and the block of another key after it": func(r *aaRun) {
			b, _ := os.ReadFile(asc(r))
			aaWrite(t, asc(r), append(b, aaOtherBlock(t)...))
		},
		"the block of another key and the right block after it": func(r *aaRun) {
			b, _ := os.ReadFile(asc(r))
			aaWrite(t, asc(r), append(aaOtherBlock(t), b...))
		},
		"text before the block": func(r *aaRun) {
			b, _ := os.ReadFile(asc(r))
			aaWrite(t, asc(r), append([]byte("a note\n"), b...))
		},
		"text after the block": func(r *aaRun) {
			b, _ := os.ReadFile(asc(r))
			aaWrite(t, asc(r), append(b, "a note\n"...))
		},
		"a header line": func(r *aaRun) {
			b, _ := os.ReadFile(asc(r))
			aaWrite(t, asc(r), bytes.Replace(b, []byte("\n\n"), []byte("\nComment: a note\n\n"), 1))
		},
		"no end line": func(r *aaRun) {
			b, _ := os.ReadFile(asc(r))
			aaWrite(t, asc(r), b[:bytes.LastIndex(b, []byte("-----END"))])
		},
		"another checksum": func(r *aaRun) {
			b, _ := os.ReadFile(asc(r))
			i := bytes.LastIndex(b, []byte("\n=")) + 2
			b[i] = 'A' + (b[i]-'A'+1)%26
			aaWrite(t, asc(r), b)
		},
		"crlf line ends": func(r *aaRun) {
			b, _ := os.ReadFile(asc(r))
			aaWrite(t, asc(r), bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n")))
		},
		"the files of another key": func(r *aaRun) {
			other := strings.Repeat("c", 40)
			_ = os.Rename(cert(r), filepath.Join(r.setDir(), other+".pgp"))
			_ = os.Rename(asc(r), filepath.Join(r.setDir(), other+".asc"))
		},
		"a link for the certificate": func(r *aaRun) {
			_ = os.Remove(cert(r))
			_ = os.Symlink(asc(r), cert(r))
		},
	}
	for name, mutate := range cases {
		r := aaStart(t)
		r.journals()
		r.artifacts()
		mutate(r)
		err := ceremony.CheckAdoptedSet(r.b.raw, r.arts.SetDir, aaFingerprint(r.a), r.a.made.CertificateSHA256)
		aaPlain(t, name, err)
		var ae *ceremony.ArtifactError
		if !errors.As(err, &ae) {
			t.Errorf("%s: err = %v, want an artifact error", name, err)
		}
	}
	// the other ways to hold the set to what the caller holds
	r := aaStart(t)
	r.journals()
	r.artifacts()
	for name, c := range map[string]struct{ dir, fp, sha string }{
		"another digest":             {r.arts.SetDir, aaFingerprint(r.a), strings.Repeat("1", 64)},
		"another fingerprint":        {r.arts.SetDir, strings.Repeat("c", 40), r.a.made.CertificateSHA256},
		"another folder":             {"trust/2-" + r.a.made.CertificateSHA256[:8], aaFingerprint(r.a), r.a.made.CertificateSHA256},
		"a folder that is not there": {"trust/1-00000000", aaFingerprint(r.a), "0" + r.a.made.CertificateSHA256[1:]},
		"an upper-case digest":       {r.arts.SetDir, aaFingerprint(r.a), strings.ToUpper(r.a.made.CertificateSHA256)},
		"no digest":                  {r.arts.SetDir, aaFingerprint(r.a), ""},
	} {
		if err := ceremony.CheckAdoptedSet(r.b.raw, c.dir, c.fp, c.sha); err == nil {
			t.Errorf("%s: the set was accepted", name)
		}
	}
	// names of another key that the caller expects, over the certificate of this one
	other := strings.Repeat("c", 40)
	for _, ext := range []string{".pgp", ".asc"} {
		if err := os.Rename(filepath.Join(r.setDir(), aaFingerprint(r.a)+ext), filepath.Join(r.setDir(), other+ext)); err != nil {
			t.Fatal(err)
		}
	}
	err := ceremony.CheckAdoptedSet(r.b.raw, r.arts.SetDir, other, r.a.made.CertificateSHA256)
	if err == nil || !strings.Contains(err.Error(), "another key than the one in the names") {
		t.Errorf("the names of another key: %v", err)
	}
	if err := ceremony.CheckAdoptedSet(nil, r.arts.SetDir, aaFingerprint(r.a), r.a.made.CertificateSHA256); err == nil {
		t.Error("a set was checked on no file system")
	}
}

// aaPlain fails when the text of an error holds the prefix of a package or a name of the code.
func aaPlain(t testing.TB, name string, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, w := range []string{"openpgp:", "fsx:", "trustset:", "strictjson:", "software:", "Err", "MaxForeign"} {
		if strings.Contains(err.Error(), w) {
			t.Errorf("%s: the text holds %q: %v", name, w, err)
		}
	}
}

// aaOtherBlock is the armoured certificate of another key.
func aaOtherBlock(t testing.TB) []byte {
	t.Helper()
	sp := aoSpec()
	sp.Variant = 1
	k := exporttest.Make(t, sp)
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	b, err := openpgp.ArmourPublicKey(fk.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTheCausesOfARefusalOfTheSetStayReachableAndItsWordsArePlain(t *testing.T) {
	r := aaStart(t)
	r.journals()
	r.artifacts()
	a := r.a
	b, _ := os.ReadFile(filepath.Join(r.setDir(), aaFingerprint(a)+".pgp"))
	b[len(b)-1] ^= 1
	aaWrite(t, filepath.Join(r.setDir(), aaFingerprint(a)+".pgp"), b)
	err := ceremony.CheckAdoptedSet(r.b.raw, r.arts.SetDir, aaFingerprint(a), a.made.CertificateSHA256)
	aaPlain(t, "a changed certificate", err)
	if !errors.Is(err, openpgp.ErrAdoptedCertificate) {
		t.Errorf("the cause is lost: %v", err)
	}
	// a folder that is not there
	err = ceremony.CheckAdoptedSet(r.b.raw, "trust/1-"+a.made.CertificateSHA256[:8]+"x", aaFingerprint(a), a.made.CertificateSHA256)
	aaPlain(t, "a folder that is not there", err)
	if err2 := os.RemoveAll(r.setDir()); err2 != nil {
		t.Fatal(err2)
	}
	err = ceremony.CheckAdoptedSet(r.b.raw, r.arts.SetDir, aaFingerprint(a), a.made.CertificateSHA256)
	aaPlain(t, "a set that is gone", err)
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "is not there") {
		t.Errorf("the set that is gone: %v", err)
	}
}
