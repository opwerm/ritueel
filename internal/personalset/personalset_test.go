package personalset_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/trustset"
)

// A personal set on a disk: the certificate of a made key and its armoured form, in the folder that names them.

type fixture struct {
	t      *testing.T
	root   string
	fs     fsx.FS
	cert   []byte
	digest string
	fp     string
	dir    string // trust/1-xxxxxxxx
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	k := exporttest.Make(t, exporttest.Spec{Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}, Subkeys: exporttest.EncryptionAndSigning})
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	f := &fixture{t: t, root: t.TempDir(), cert: fk.Certificate(), fp: fk.Primary.Fingerprint}
	sum := sha256.Sum256(f.cert)
	f.digest = hex.EncodeToString(sum[:])
	f.dir = "trust/" + personalset.SetName(1, f.digest)
	if err := os.MkdirAll(filepath.Join(f.root, filepath.FromSlash(f.dir)), 0o755); err != nil {
		t.Fatal(err)
	}
	f.write(f.fp+".pgp", f.cert)
	f.write(f.fp+".asc", f.armour(f.cert))
	fsys, err := fsx.OpenFS(f.root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	f.fs = fsys
	return f
}

func (f *fixture) armour(cert []byte) []byte {
	f.t.Helper()
	b, err := openpgp.ArmourPublicKey(cert)
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

func (f *fixture) path(name string) string {
	return filepath.Join(f.root, filepath.FromSlash(f.dir), name)
}

func (f *fixture) write(name string, b []byte) {
	f.t.Helper()
	if err := os.WriteFile(f.path(name), b, 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) check() (string, error) { return personalset.Check(f.fs, f.dir, 1, f.digest) }

func TestAPersonalSetThatIsWholeIsAcceptedAndGivesItsFingerprint(t *testing.T) {
	f := newFixture(t)
	fp, err := f.check()
	if err != nil || fp != f.fp {
		t.Fatalf("Check = %q, %v", fp, err)
	}
}

func TestEveryDamageToAPersonalSetIsRefusedWithAMemberAndPlainWords(t *testing.T) {
	other := exporttest.Make(t, exporttest.Spec{Variant: 1, Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}})
	ofk, err := openpgp.ReadForeignKey(other.File)
	if err != nil {
		t.Fatal(err)
	}
	defer ofk.Wipe()
	otherCert := ofk.Certificate()
	cases := map[string]struct {
		damage func(f *fixture)
		member string
	}{
		"a second block after the right one": {func(f *fixture) {
			f.write(f.fp+".asc", append(f.armour(f.cert), f.armour(otherCert)...))
		}, ".asc"},
		"a header": {func(f *fixture) {
			f.write(f.fp+".asc", []byte(strings.Replace(string(f.armour(f.cert)), "\n\n", "\nComment: x\n\n", 1)))
		}, ".asc"},
		"text before the block": {func(f *fixture) { f.write(f.fp+".asc", append([]byte("x\n"), f.armour(f.cert)...)) }, ".asc"},
		"another certificate in the .pgp": {func(f *fixture) {
			f.write(f.fp+".pgp", otherCert)
			f.write(f.fp+".asc", f.armour(otherCert))
		}, ".pgp"},
		"a changed .pgp": {func(f *fixture) {
			b := append([]byte(nil), f.cert...)
			b[len(b)-1] ^= 1
			f.write(f.fp+".pgp", b)
		}, ".pgp"},
		"a third file":   {func(f *fixture) { f.write("notes.txt", []byte("x")) }, ""},
		"a folder in it": {func(f *fixture) { _ = os.Mkdir(f.path("more"), 0o755) }, ""},
		"no .asc":        {func(f *fixture) { _ = os.Remove(f.path(f.fp + ".asc")) }, ""},
		"a link": {func(f *fixture) {
			_ = os.Remove(f.path(f.fp + ".asc"))
			_ = os.Symlink(f.path(f.fp+".pgp"), f.path(f.fp+".asc"))
		}, ".asc"},
		"the files of another fingerprint": {func(f *fixture) {
			o := strings.Repeat("c", 40)
			_ = os.Rename(f.path(f.fp+".pgp"), f.path(o+".pgp"))
			_ = os.Rename(f.path(f.fp+".asc"), f.path(o+".asc"))
		}, ".pgp"},
		"a certificate that is too long": {func(f *fixture) {
			fh, err := os.OpenFile(f.path(f.fp+".pgp"), os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = fh.Close() }()
			if err := fh.Truncate(openpgp.MaxForeignKeyBytes + 1); err != nil {
				t.Fatal(err)
			}
		}, ".pgp"},
	}
	for name, c := range cases {
		f := newFixture(t)
		c.damage(f)
		_, err := f.check()
		var pe *personalset.Error
		if !errors.As(err, &pe) {
			t.Errorf("%s: err = %v, want a refusal", name, err)
			continue
		}
		if c.member != "" && !strings.HasSuffix(pe.Member, c.member) {
			t.Errorf("%s: the member is %q, want a file that ends %q", name, pe.Member, c.member)
		}
		for _, w := range []string{"openpgp:", "fsx:", "Err", "MaxForeign"} {
			if strings.Contains(err.Error(), w) {
				t.Errorf("%s: the text holds %q: %v", name, w, err)
			}
		}
	}
}

func TestTheDigestAndTheNameOfTheFolderAreHeldToTheCaller(t *testing.T) {
	f := newFixture(t)
	for name, c := range map[string]struct {
		dir, digest string
		seq         int64
	}{
		"another digest":             {f.dir, strings.Repeat("1", 64), 1},
		"an upper-case digest":       {f.dir, strings.ToUpper(f.digest), 1},
		"no digest":                  {f.dir, "", 1},
		"another trust number":       {f.dir, f.digest, 2},
		"a trust number below one":   {f.dir, f.digest, 0},
		"another folder":             {"trust/1-00000000", f.digest, 1},
		"a folder that is not there": {"trust/1-" + f.digest[:8] + "x", f.digest, 1},
	} {
		_, err := personalset.Check(f.fs, c.dir, c.seq, c.digest)
		var pe *personalset.Error
		if !errors.As(err, &pe) {
			t.Errorf("%s: err = %v, want a refusal", name, err)
		}
	}
	_, err := personalset.Check(f.fs, "trust/1-"+f.digest[:8]+"x", 1, f.digest)
	if err == nil {
		t.Fatal("a set that is not there")
	}
	// a folder that is not there is a refusal of the name before it is listed, and one that is not a folder is listed
	if err := os.RemoveAll(filepath.Join(f.root, "trust")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.check(); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a set that is gone: %v", err)
	}
}

func TestNothingIsReadOfAFileThatIsTooLong(t *testing.T) {
	f := newFixture(t)
	fh, err := os.OpenFile(f.path(f.fp+".asc"), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := fh.Truncate(64 << 20); err != nil {
		t.Fatal(err)
	}
	_ = fh.Close()
	ents, err := fsx.ReadDir(f.fs, f.dir)
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	_, err = personalset.Judge(f.dir, ents, func(string) ([]byte, error) { reads++; return nil, nil }, 1, f.digest)
	var pe *personalset.Error
	if !errors.As(err, &pe) || reads != 0 {
		t.Errorf("err = %v after %d reads", err, reads)
	}
}

func TestShapeIsTheTwoFilesByName(t *testing.T) {
	f := newFixture(t)
	ents, err := fsx.ReadDir(f.fs, f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if fp, ok := personalset.Shape(ents); !ok || fp != f.fp {
		t.Errorf("Shape = %q, %v", fp, ok)
	}
	if _, ok := personalset.Shape(ents[:1]); ok {
		t.Error("one file is the shape")
	}
	// A third file, named as a certificate of another fingerprint, which is never the name of a file of the first.
	f.write(otherFingerprint(f.fp)+".pgp", []byte("x"))
	ents, _ = fsx.ReadDir(f.fs, f.dir)
	if _, ok := personalset.Shape(ents); ok {
		t.Error("three files are the shape")
	}
}

// otherFingerprint is fp with its last digit changed and nothing else: 0 becomes 1 and any other digit becomes 0. So the result is
// always 40 lower-case hexadecimal digits when fp is, it always differs from fp, and a file that it names is never a file of fp.
func otherFingerprint(fp string) string {
	last := "0"
	if fp[len(fp)-1] == '0' {
		last = "1"
	}
	return fp[:len(fp)-1] + last
}

// Fingerprints that are made up, one for each last digit: nothing is random here.
func TestOtherFingerprintChangesTheLastDigitAndNothingElse(t *testing.T) {
	for _, d := range "0123456789abcdef" {
		fp := strings.Repeat("a1", 19) + "b" + string(d)
		got := otherFingerprint(fp)
		if len(got) != 40 {
			t.Errorf("%s: %q has %d characters, want 40", fp, got, len(got))
		}
		if _, err := hex.DecodeString(got); err != nil || got != strings.ToLower(got) {
			t.Errorf("%s: %q is not lower-case hexadecimal (%v)", fp, got, err)
		}
		if got[:39] != fp[:39] {
			t.Errorf("%s: %q differs in the first 39 characters", fp, got)
		}
		if got[39] == fp[39] {
			t.Errorf("%s: %q has the same last digit", fp, got)
		}
	}
}

// Two files of a fingerprint that ends in any digit, 0 and f among them, are the shape; a file of another fingerprint added to them is not.
func TestShapeRefusesTheThirdFileOfAnotherFingerprintWhateverTheLastDigit(t *testing.T) {
	for _, d := range "0123456789abcdef" {
		fp := strings.Repeat("a1", 19) + "b" + string(d)
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "set"), 0o755); err != nil {
			t.Fatal(err)
		}
		fsys, err := fsx.OpenFS(root)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = fsys.Close() })
		for _, name := range []string{fp + ".asc", fp + ".pgp"} {
			if err := os.WriteFile(filepath.Join(root, "set", name), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		ents, err := fsx.ReadDir(fsys, "set")
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := personalset.Shape(ents); !ok || got != fp {
			t.Errorf("%s: Shape of the two files = %q, %v", fp, got, ok)
		}
		if err := os.WriteFile(filepath.Join(root, "set", otherFingerprint(fp)+".pgp"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		ents, err = fsx.ReadDir(fsys, "set")
		if err != nil {
			t.Fatal(err)
		}
		if len(ents) != 3 {
			t.Errorf("%s: the folder holds %d entries, want 3", fp, len(ents))
		}
		if got, ok := personalset.Shape(ents); ok {
			t.Errorf("%s: Shape of three files = %q, true", fp, got)
		}
	}
}

// The name of the folder is spelled as internal/trustset spells it.
func TestSetNameIsTheNameOfTheTrustSetPackage(t *testing.T) {
	for _, seq := range []int64{1, 2, 17, 4095, strictjson.MaxSafeInt - 1, strictjson.MaxSafeInt} {
		d := strings.Repeat("0123456789abcdef", 4)
		want, err := trustset.SetName(seq, d)
		if err != nil || personalset.SetName(seq, d) != want {
			t.Errorf("sequence %d: %q, want %q (%v)", seq, personalset.SetName(seq, d), want, err)
		}
	}
	for _, bad := range []struct {
		seq int64
		d   string
	}{{0, strings.Repeat("a", 64)}, {-1, strings.Repeat("a", 64)}, {1, "abc"}, {1, strings.Repeat("A", 64)},
		{strictjson.MaxSafeInt + 1, strings.Repeat("a", 64)}, {math.MaxInt64, strings.Repeat("a", 64)}} {
		_, theirs := trustset.SetName(bad.seq, bad.d)
		if personalset.SetName(bad.seq, bad.d) != "" || theirs == nil {
			t.Errorf("a name for %v, or the trust set takes it (%v)", bad, theirs)
		}
	}
}
