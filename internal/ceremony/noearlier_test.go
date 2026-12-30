package ceremony_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// A person who had no key before (record 0027): the wanted files and the bundle are read, and every ceremony but the
// revoke of a key is refused as not built.

// neRoot is the root file of such a person. adopted is one more entry before the two born keys.
func neRoot(adopted string) string {
	return "version: 1\nkind: openpgp\nencryption: false\nkeys:\n" + adopted +
		"  - {label: B, role: published, card: root-a, replaces: none, user_ids: [quokka@example.org]}\n" +
		"  - {label: C, role: standby, card: root-b, user_ids: [quokka@example.org]}\n"
}

func neFiles() map[string]string {
	card := func(serial string) string {
		return "version: 1\nserial: \"" + serial + "\"\nkind: root\napplications: [piv]\n"
	}
	person := strings.NewReplacer("Example Person", "Quokka Tester", "person@example.org", "quokka@example.org", "[openpgp-card]", "[openpgp-card, piv]").Replace(pfPersonal)
	return map[string]string{
		"ritueel.yaml": person, "want/roots/openpgp.yaml": neRoot(""),
		"want/cards/root-a.yaml": card("1234567"), "want/cards/root-b.yaml": card("1234568"),
	}
}

func neFind(t *testing.T, dir string) (*ceremony.Found, error) {
	t.Helper()
	return ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(t, dir), Now: func() time.Time { return severaltest.Born.AddDate(0, 1, 0) }})
}

// nePut writes the wanted files into the folder of a bundle, over the ones that stand.
func nePut(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for p, text := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestARootFileWithNoEarlierKeyIsNotBuiltYet(t *testing.T) {
	dir := pfWrite(t, neFiles())
	before := tree(t, dir)
	f, err := neFind(t, dir)
	if f != nil || !errors.Is(err, ceremony.ErrNotBuilt) || !strings.Contains(err.Error(), "want/roots/openpgp.yaml says replaces: none") || !pfPrintable(err.Error()) {
		t.Errorf("Find = %+v, %v", f, err)
	}
	sameTree(t, "Find", before, tree(t, dir))
}

func TestARootFileWithNoEarlierKeyInABundleThatAdoptedOne(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	nePut(t, b.Dir, neFiles())
	f, err := neFind(t, b.Dir)
	if f != nil || err == nil || errors.Is(err, ceremony.ErrNotBuilt) || !strings.Contains(err.Error(), "want/roots/openpgp.yaml: the published key says replaces: none, and this bundle holds an adopted key") {
		t.Errorf("Find = %+v, %v", f, err)
	}
}

func TestABundleThatStartedWithABirthIsReadAndNoCeremonyIsPlanned(t *testing.T) {
	b := severaltest.New(t)
	b.FirstBirth(nil)
	day := severaltest.Card{Name: "day", Serial: "7000001"}
	b.BindCard("B", "sign", "daily", day, false, severaltest.Born.Add(time.Hour))
	nePut(t, b.Dir, neFiles())
	before := tree(t, b.Dir)
	const words = "started with the birth of its main keys and no earlier key"
	if f, err := neFind(t, b.Dir); f != nil || !errors.Is(err, ceremony.ErrNotBuilt) || !strings.Contains(err.Error(), words) {
		t.Errorf("Find = %+v, %v", f, err)
	}
	// also when the root file names an adopted key: the history says what the bundle is
	nePut(t, b.Dir, map[string]string{"want/roots/openpgp.yaml": fmt.Sprintf("version: 1\nkind: openpgp\nencryption: false\nkeys:\n  - {label: A, role: adopted, fingerprint: %q, valid_until: \"2029-01-02\"}\n", b.Fingerprint("A"))})
	if f, err := neFind(t, b.Dir); f != nil || !errors.Is(err, ceremony.ErrNotBuilt) || !strings.Contains(err.Error(), words) {
		t.Errorf("with an adopted key in the root file: Find = %+v, %v", f, err)
	}
	nePut(t, b.Dir, neFiles())

	fsys := pfOpen(t, b.Dir)
	if r, err := ceremony.JudgeCardRevocation(context.Background(), fsys, "day", openpgp.Compromised, severaltest.Born.AddDate(0, 1, 0)); r != nil || !errors.Is(err, ceremony.ErrNotBuilt) {
		t.Errorf("the revocation of a card: %+v, %v", r, err)
	}
	rep, err := ceremony.CheckRestore(context.Background(), ceremony.RestoreIn{FS: fsys, BundleDir: b.Dir, KeyDir: t.TempDir(), Passphrases: noPassphrase{}, Now: severaltest.Born.AddDate(0, 1, 0)})
	var ref *ceremony.RefusedError
	if rep != nil || !errors.As(err, &ref) || strings.Join(ref.Reasons, " ") != ceremony.ReasonNoAdoption || !strings.Contains(ref.Msg, "no key file to restore-check") {
		t.Errorf("the restore check: %+v, %v", rep, err)
	}
	sameTree(t, "the reads", before, tree(t, b.Dir))
}
