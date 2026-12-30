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
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// A person who had no key before (record 0027): what Find says of the wanted files and of the bundle. The
// ceremonies are in first_run_test.go.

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

// The root cards come first, one at a time, and nothing speaks of a key that is adopted.
func TestARootFileWithNoEarlierKeyAdoptsItsRootCardsFirst(t *testing.T) {
	dir := pfWrite(t, neFiles())
	before := tree(t, dir)
	f, err := neFind(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !f.AdoptsCard() || f.Adopts() || f.Adopted() || f.BearsMainKeys() || !f.NoEarlierKey() || f.State != nil && f.State.Newest != nil {
		t.Errorf("Find = %+v", f)
	}
	if got := fmt.Sprintf("%v", f.Applies); !strings.Contains(got, "adopt-card") || !strings.Contains(got, "root-a") || strings.Contains(got, "root-b") {
		t.Errorf("applies %s", got)
	}
	fbWords(t, "the notes", strings.Join(f.Notes, "\n"))
	sameTree(t, "Find", before, tree(t, dir))
}

// Whether a person had a key before is said by the history once it holds a key, and by the root file until then.
func TestNoEarlierKeyOfWhatWasFound(t *testing.T) {
	var none *ceremony.Found
	if none.NoEarlierKey() {
		t.Error("nothing found says that there was no earlier key")
	}
	for _, tc := range []struct {
		f    *ceremony.Found
		want bool
	}{
		{&ceremony.Found{}, false},
		{&ceremony.Found{Key: &personalstate.State{}}, false},
		{&ceremony.Found{Key: &personalstate.State{NoEarlierKey: true}}, true},
	} {
		if got := tc.f.NoEarlierKey(); got != tc.want {
			t.Errorf("%+v: %t", tc.f, got)
		}
	}
}

// A birth that stopped is no key, so the bundle is still read by its root file. A history that wrote a card for a key had one, which is lost.
func TestAKeyThatIsMissingIsNoPersonWithNoKeyBefore(t *testing.T) {
	b := severaltest.New(t)
	b.Load(severaltest.Card{Name: "day", Serial: "7000001"}, files.LoadKey{Fingerprint: strings.Repeat("A1", 20)})
	nePut(t, b.Dir, neFiles())
	before := tree(t, b.Dir)
	if f, err := neFind(t, b.Dir); f != nil || len(rrReasons(err)) == 0 {
		t.Errorf("Find = %+v, %v", f, err)
	}
	sameTree(t, "Find", before, tree(t, b.Dir))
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

// The whole life of such a bundle is in first_run_test.go. Here the root file does not list the keys that the bundle holds.
func TestABundleThatStartedWithABirthIsHeldToItsRootFile(t *testing.T) {
	b := severaltest.New(t)
	b.FirstBirth(nil)
	day := severaltest.Card{Name: "day", Serial: "7000001"}
	b.BindCard("B", "sign", "daily", day, false, severaltest.Born.Add(time.Hour))
	nePut(t, b.Dir, neFiles())
	const words = "must list the main keys as the newest trust set holds them: each key with its label, its role and its root card, the published key with replaces: none, since you had no key before it"
	for name, root := range map[string]string{
		"the keys in the other roles": strings.NewReplacer("label: B", "label: C", "label: C", "label: B").Replace(neRoot("")),
		// the history says what the bundle is
		"an adopted key": fmt.Sprintf("version: 1\nkind: openpgp\nencryption: false\nkeys:\n  - {label: A, role: adopted, fingerprint: %q, valid_until: \"2029-01-02\"}\n", b.Fingerprint("A")),
	} {
		nePut(t, b.Dir, map[string]string{"want/roots/openpgp.yaml": root})
		if f, err := neFind(t, b.Dir); f != nil || !errors.Is(err, ceremony.ErrNotBuilt) || !strings.Contains(err.Error(), words) {
			t.Errorf("%s: Find = %+v, %v", name, f, err)
		}
	}
	nePut(t, b.Dir, neFiles())
	before := tree(t, b.Dir)

	fsys := pfOpen(t, b.Dir)
	r, err := ceremony.JudgeCardRevocation(context.Background(), fsys, "day", openpgp.Compromised, severaltest.Born.AddDate(0, 1, 0))
	if err != nil || r.UnderAdopted() || r.By.Label != "B" || len(r.Subkeys) != 1 {
		t.Errorf("the revocation of a card: %+v, %v", r, err)
	}
	rep, err := ceremony.CheckRestore(context.Background(), ceremony.RestoreIn{FS: fsys, BundleDir: b.Dir, KeyDir: t.TempDir(), Passphrases: noPassphrase{}, Now: severaltest.Born.AddDate(0, 1, 0)})
	var ref *ceremony.RefusedError
	if rep != nil || !errors.As(err, &ref) || strings.Join(ref.Reasons, " ") != ceremony.ReasonNoAdoption || !strings.Contains(ref.Msg, "no key file to restore-check") {
		t.Errorf("the restore check: %+v, %v", rep, err)
	}
	sameTree(t, "the reads", before, tree(t, b.Dir))
}
