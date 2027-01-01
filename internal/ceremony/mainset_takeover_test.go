package ceremony_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// The tests of the next trust set after the revocation of a main key. The names have MainSet.

// mstIn is the newest set of the bundle as the input of the next one, with the change that revokes the key with the label.
func mstIn(t *testing.T, b *severaltest.Bundle, label string, reason openpgp.Reason) ceremony.MainSetIn {
	t.Helper()
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	st, err := personalstate.Read(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	in := ceremony.MainSetIn{
		Dir: st.SetDir, Files: map[string][]byte{}, Listed: map[string]string{}, Published: st.Fingerprint, // the active key
		Sequence: st.Facts.TrustSequence, Closed: st.Facts.ClosedSequence, Next: st.Facts.NextSequence(),
	}
	root := filepath.Join(b.Dir, filepath.FromSlash(st.SetDir))
	err = filepath.WalkDir(root, func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		name := filepath.ToSlash(strings.TrimPrefix(p, root+string(filepath.Separator)))
		in.Files[name], in.Listed[name] = data, files.Digest(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []struct{ label, by string }{{"A", ""}, {"B", "A"}, {"C", "B"}} {
		if len(st.MainKeys) == 1 && k.label != "A" {
			continue
		}
		in.Keys = append(in.Keys, personalset.MainKey{Label: k.label, Fingerprint: b.Fingerprint(k.label), Adopted: k.label == "A", VouchedBy: k.by})
	}
	r := b.RevocationFile(label, reason)
	in.Change = ceremony.MainKeyChange{Key: b.Fingerprint(label), Revocation: r, Reason: reason, RevocationSHA256: r.SHA256()}
	return in
}

func mstBorn(t *testing.T) *severaltest.Bundle {
	t.Helper()
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	return b
}

// The set that the function makes is, file for file, the one that the history reads after a revoke, for a takeover and
// for the second loss after it.
func TestMainSetOfTheRevocationOfAKey(t *testing.T) {
	b := mstBorn(t)
	for _, c := range []struct{ revoked, published string }{{"B", "C"}, {"C", "B"}} {
		in := mstIn(t, b, c.revoked, openpgp.Compromised)
		out, err := ceremony.NextMainSet(in)
		if err != nil {
			t.Fatalf("%s: %v", c.revoked, err)
		}
		if out.Published != b.Fingerprint(c.published) {
			t.Fatalf("%s revoked: the published key is not %s", c.revoked, c.published)
		}
		changed := 0
		for _, f := range out.Files {
			old := in.Files[strings.TrimPrefix(f.Path, out.Dir+"/")]
			if !bytes.Equal(old, f.Data) {
				changed++
			}
		}
		if len(out.Files) != len(in.Files) || changed != 2 {
			t.Errorf("%s: %d files of %d, %d changed", c.revoked, len(out.Files), len(in.Files), changed)
		}
		b.RevokeKey(c.revoked, openpgp.Compromised)
		for _, f := range out.Files {
			data, err := os.ReadFile(filepath.Join(b.Dir, filepath.FromSlash(f.Path)))
			if err != nil || !bytes.Equal(data, f.Data) {
				t.Errorf("%s: %s is not the file of the set that was read: %v", c.revoked, f.Path, err)
			}
		}
		mstIn(t, b, c.revoked, openpgp.Compromised) // the bundle reads
	}
}

// The key that the person brought along gets its revocation too: beside born keys, where the published key stays, after both of them
// ended, and as the only key.
func TestMainSetOfTheRevocationOfTheAdoptedKey(t *testing.T) {
	for name, c := range map[string]struct {
		before    func(*severaltest.Bundle)
		published string
	}{
		"beside born keys": {func(b *severaltest.Bundle) { b.Birth() }, "B"},
		"after both born keys ended": {func(b *severaltest.Bundle) {
			b.Birth()
			b.RevokeKey("B", openpgp.Compromised)
			b.RevokeKey("C", openpgp.Compromised)
		}, "B"},
		"the only key": {func(*severaltest.Bundle) {}, "A"},
	} {
		t.Run(name, func(t *testing.T) {
			b := severaltest.New(t)
			b.Adopt()
			c.before(b)
			in := mstIn(t, b, "A", openpgp.Superseded)
			out, err := ceremony.NextMainSet(in)
			if err != nil {
				t.Fatal(err)
			}
			if out.Published != b.Fingerprint(c.published) || len(out.Files) != len(in.Files) {
				t.Errorf("published %s, %d files of %d", out.Published, len(out.Files), len(in.Files))
			}
			b.RevokeKey("A", openpgp.Superseded)
			for _, f := range out.Files {
				data, err := os.ReadFile(filepath.Join(b.Dir, filepath.FromSlash(f.Path)))
				if err != nil || !bytes.Equal(data, f.Data) {
					t.Errorf("%s is not the file of the set that was read: %v", f.Path, err)
				}
			}
			mstIn(t, b, "A", openpgp.Superseded) // the bundle reads
		})
	}
}

func TestMainSetOfTheOnlyKeyRefuses(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	good := mstIn(t, b, "A", openpgp.Compromised)
	for name, c := range map[string]struct {
		change func(*ceremony.MainSetIn)
		says   string
	}{
		"another digest":          {func(in *ceremony.MainSetIn) { in.Change.RevocationSHA256 = files.Digest([]byte("x")) }, "its digest differs"},
		"another number":          {func(in *ceremony.MainSetIn) { in.Next++ }, "the next one is 2"},
		"another key":             {func(in *ceremony.MainSetIn) { in.Change.Key = b.Fingerprint("B") }, "not a main key of the set"},
		"no change":               {func(in *ceremony.MainSetIn) { in.Change = ceremony.MainKeyChange{} }, "gets a revocation of the key and no other change"},
		"a file that was changed": {func(in *ceremony.MainSetIn) { in.Listed = map[string]string{} }, "does not pass the rules"},
	} {
		in := good
		c.change(&in)
		out, err := ceremony.NextMainSet(in)
		if out != nil || err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMainSetRefusesAWrongRevocationOfAKey(t *testing.T) {
	b := mstBorn(t)
	good := mstIn(t, b, "B", openpgp.Compromised)
	for name, c := range map[string]struct {
		change func(*ceremony.MainSetIn)
		says   string
	}{
		"a digest that is not the one of the birth": {func(in *ceremony.MainSetIn) { in.Change.RevocationSHA256 = files.Digest([]byte("x")) }, "its digest differs"},
		"another reason":                   {func(in *ceremony.MainSetIn) { in.Change.Reason = openpgp.Superseded }, "compromised and superseded is asked for"},
		"a reason that a card key has not": {func(in *ceremony.MainSetIn) { in.Change.Reason = openpgp.Retired }, "compromised or superseded"},
		"the revocation of another key": {func(in *ceremony.MainSetIn) {
			r := b.RevocationFile("C", openpgp.Compromised)
			in.Change.Revocation, in.Change.RevocationSHA256 = r, r.SHA256()
		}, "another key"},
		"the adopted key":   {func(in *ceremony.MainSetIn) { in.Change.Key = b.Fingerprint("A") }, "another key"},
		"no key":            {func(in *ceremony.MainSetIn) { in.Change.Key = "" }, "not a main key of the set"},
		"with a revocation": {func(in *ceremony.MainSetIn) { in.Change.Revocations = []*openpgp.SubkeyRevocation{nil} }, "a change of its own"},
	} {
		in := good
		c.change(&in)
		out, err := ceremony.NextMainSet(in)
		if out != nil || err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if out, err := ceremony.MainSetOfPacketsForTest(good, [][]byte{{1}}); out != nil || err == nil || !strings.Contains(err.Error(), "a change of its own") {
		t.Errorf("with a binding: %v", err)
	}
	b.RevokeKey("B", openpgp.Compromised)
	again := mstIn(t, b, "B", openpgp.Compromised)
	if _, err := ceremony.NextMainSet(again); err == nil || !strings.Contains(err.Error(), "holds a key revocation already") {
		t.Errorf("revoked twice: %v", err)
	}
}
