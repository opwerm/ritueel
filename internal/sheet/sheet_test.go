package sheet_test

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/sheet"
)

const recorded = "../../testdata/recorded-bundles/first-apply-x509-test-root"

var (
	owner = sheet.Owner{ID: "me"}
	now   = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
)

func copyOf(t *testing.T, dir string) string {
	t.Helper()
	to := t.TempDir()
	if err := os.CopyFS(to, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	return to
}

func read(t *testing.T, dir string, at time.Time) *sheet.Facts {
	t.Helper()
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	before := snapshot(t, dir)
	f, err := sheet.Read(context.Background(), fsys, at, owner)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot(t, dir) != before {
		t.Fatal("reading changed the bundle")
	}
	return f
}

func snapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		b.WriteString(path + " " + string(data) + "\n")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func keyOf(t *testing.T, f *sheet.Facts, id string) sheet.Key {
	t.Helper()
	i := slices.IndexFunc(f.Keys, func(k sheet.Key) bool { return k.ID == id })
	if i < 0 {
		t.Fatalf("no key %s in %+v", id, f)
	}
	return f.Keys[i]
}

func cardOf(t *testing.T, f *sheet.Facts, id string) sheet.Card {
	t.Helper()
	i := slices.IndexFunc(f.Cards, func(c sheet.Card) bool { return c.ID == id })
	if i < 0 {
		t.Fatalf("no card %s in %+v", id, f)
	}
	return f.Cards[i]
}

func doing(t *testing.T, list []sheet.Doing, do string) sheet.Doing {
	t.Helper()
	i := slices.IndexFunc(list, func(d sheet.Doing) bool { return d.Do == do })
	if i < 0 {
		t.Fatalf("no %s in %+v", do, list)
	}
	return list[i]
}

// The recorded bundle is a test root in two key files. Its sheet is held to every word, so that a change is seen.
func TestTheRecordedBundle(t *testing.T) {
	got, err := json.MarshalIndent(read(t, recorded, now), "", " ")
	if err != nil {
		t.Fatal(err)
	}
	const want = `{
 "keys": [
  {
   "id": "me/root-main",
   "kind": "top",
   "way": "root",
   "place": "file",
   "title": "Example",
   "names": [
    "A",
    "B"
   ],
   "things": [
    {
     "name": "A",
     "kind": "file",
     "role": "root"
    },
    {
     "name": "B",
     "kind": "file",
     "role": "root"
    }
   ],
   "until": "20 November 2029",
   "renewBy": "20 December 2027",
   "fingerprints": [
    {
     "name": "A",
     "text": "c6d5f01f3e6b17bd72ed7cf7defc17bcba8874bbff47c4526e5e0762a325897a"
    },
    {
     "name": "B",
     "text": "73aaf6508ff0db338bb6f075369fdab60e6e7d321a40c5316d37b960cc00f57f"
    }
   ],
   "out": [],
   "cards": [],
   "places": [],
   "test": true,
   "signs": [],
   "doings": [
    {
     "do": "sign",
     "built": false,
     "why": "Once for each key of a service. With the root keys on two cards, proven with test keys only: the window and the goal sign with test cards only. Or in AWS KMS, never run against the real service: there the window and the goal sign with a test root only."
    },
    {
     "do": "renew",
     "built": false,
     "why": "With the root keys on two cards, proven with test keys only. Or in AWS KMS, never run against the real service."
    },
    {
     "do": "replace",
     "built": false,
     "why": "One root key at a time, on a new card, and proven with test keys only. The old key ends after the day that you name."
    },
    {
     "do": "end",
     "built": false,
     "why": "A root key that was replaced, after its overlap, and proven with test keys only. A lost or stolen key is ended from its card."
    }
   ]
  }
 ],
 "cards": []
}`
	if string(got) != want {
		t.Errorf("got:\n%s", got)
	}
}

// A file that is missing or changed gives no key at all and a sentence: nothing is guessed.
func TestADamagedBundleIsNotKnown(t *testing.T) {
	const history = "history/20261120T100000Z-apply/"
	for name, damage := range map[string]func(string) error{
		"a changed root file":   func(dir string) error { return flip(dir, "roots/A/root.json") },
		"a changed root list":   func(dir string) error { return flip(dir, "trust/1-9c9a9768/root-list.json") },
		"a changed certificate": func(dir string) error { return flip(dir, "trust/1-9c9a9768/ca-bundle.pem") },
		"a missing root file":   func(dir string) error { return os.Remove(filepath.Join(dir, "roots/B/root.json")) },
		"a missing list":        func(dir string) error { return os.RemoveAll(filepath.Join(dir, "trust")) },
		"a missing plan":        func(dir string) error { return os.Remove(filepath.Join(dir, history+"plan.json")) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := copyOf(t, recorded)
			if err := damage(dir); err != nil {
				t.Fatal(err)
			}
			f := read(t, dir, now)
			if len(f.Keys) != 0 || len(f.Cards) != 0 || len(f.NotKnown) == 0 {
				t.Errorf("%+v", f)
			}
			for _, s := range f.NotKnown {
				if strings.Contains(s, dir) {
					t.Errorf("a path of the person in %q", s)
				}
			}
		})
	}
}

func flip(dir, name string) error {
	p := filepath.Join(dir, filepath.FromSlash(name))
	data, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	data[len(data)/2] ^= 1
	return os.WriteFile(p, data, 0o644)
}

// The settings say only what the root is called. Without them the name is not known and the rest stands.
func TestWithoutSettingsTheNameIsNotKnown(t *testing.T) {
	dir := copyOf(t, recorded)
	if err := os.Remove(filepath.Join(dir, "ritueel.yaml")); err != nil {
		t.Fatal(err)
	}
	if k := keyOf(t, read(t, dir, now), "me/root-main"); k.Title != sheet.NotKnown || k.Until != "20 November 2029" {
		t.Errorf("%+v", k)
	}
}

func TestABundleWithNoCeremonyHasNoSheet(t *testing.T) {
	dir := t.TempDir()
	f := read(t, dir, now)
	if len(f.Keys) != 0 || len(f.Cards) != 0 || len(f.NotKnown) != 1 {
		t.Errorf("a folder that is no bundle: %+v", f)
	}
	writeFile(t, dir, "ritueel.yaml", "version: 1\n")
	if f = read(t, dir, now); len(f.Keys) != 0 || len(f.Cards) != 0 || len(f.NotKnown) != 0 {
		t.Errorf("a bundle with no ceremony: %+v", f)
	}
}

func TestAReadThatIsStopped(t *testing.T) {
	fsys, err := fsx.OpenFS(recorded)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sheet.Read(ctx, fsys, now, owner); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
}

func TestACompanyRootOnTwoCards(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	f := read(t, b.Dir, companytest.Born.AddDate(0, 1, 0))
	root := keyOf(t, f, "me/root-main")
	if root.Place != "cards" || root.Title != "Example Co" || !slices.Equal(root.Names, []string{"root-1", "root-2"}) ||
		root.Until != "14 November 2029" || root.RenewBy != "14 December 2027" || !root.Test {
		t.Errorf("%+v", root)
	}
	if len(root.Cards) != 2 || root.Cards[0].ID != "root-1" || !slices.Equal(root.Cards[0].Others, []string{"Example Co, software key"}) {
		t.Errorf("%+v", root.Cards)
	}
	if !doing(t, root.Doings, "renew").Built || !doing(t, root.Doings, "sign").Built || !doing(t, root.Doings, "lost-card").Built {
		t.Errorf("%+v", root.Doings)
	}
	soft := keyOf(t, f, "me/software-main")
	if soft.Way != "software" || soft.Until != "14 November 2029" || len(soft.Fingerprints) != 2 || doing(t, soft.Doings, "renew").Built {
		t.Errorf("%+v", soft)
	}
	card := cardOf(t, f, "root-1")
	if len(card.Keys) != 2 || card.Pin == nil || card.Pin.Which != "root-card" || card.Pin.Shortest != 6 || card.Pin.Longest != 8 ||
		card.Lost != nil || !doing(t, card.Doings, "lost-card").Built {
		t.Errorf("%+v", card)
	}
}

// A root that signed an intermediate reads as before, with the ends of its renewal. The sheet does not show the intermediate yet.
func TestACompanyRootThatSignedAnIntermediate(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	b.Renew("A", companytest.Renewal{Request: requesttest.New(t, "mesh", "mesh.example.org"), Names: []string{"mesh.example.org"}})
	if root := keyOf(t, read(t, b.Dir, companytest.Born.AddDate(1, 0, 0)), "me/root-main"); root.Place != "cards" || len(root.Fingerprints) == 0 {
		t.Errorf("%+v", root)
	}
}

func severalKeys(t *testing.T) (*severaltest.Bundle, string) {
	t.Helper()
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	fp := b.BindCard("B", "sign", "day-sign", severaltest.Card{Name: "day-a", Serial: "7000001"}, true, severaltest.Born.Add(time.Hour))
	return b, fp
}

// A certificate root has a sheet for its root key, and none for a key for software.
func TestACertificateRootHasNoKeyForSoftware(t *testing.T) {
	b := companytest.New(t)
	b.CertificateOnly = true
	b.Birth("A", "B")
	f := read(t, b.Dir, companytest.Born.AddDate(0, 1, 0))
	root := keyOf(t, f, "me/root-main")
	if root.Title != "Example Co" || root.Until != "14 November 2029" || root.RenewBy != "14 December 2027" || !doing(t, root.Doings, "renew").Built {
		t.Errorf("%+v", root)
	}
	if len(f.Keys) != 1 || len(root.Cards) != 2 || len(root.Cards[0].Others) != 0 || len(cardOf(t, f, "root-1").Keys) != 1 {
		t.Errorf("%+v", f.Keys)
	}
}

func TestAPersonsKeysAndCards(t *testing.T) {
	b, fp := severalKeys(t)
	writeFile(t, b.Dir, "want/cards/day-a.yaml", "version: 1\nserial: \"7000001\"\nkind: day-to-day\napplications: [openpgp]\n")
	f := read(t, b.Dir, severaltest.Born.AddDate(0, 1, 0))

	main := keyOf(t, f, "me/main")
	if main.Kind != "top" || main.Place != "cards" || len(main.Names) != 2 || main.Until == sheet.NotKnown ||
		main.Fingerprints[0].Text != b.Fingerprint("B") || !slices.Equal(main.Signs, []string{"me/day-a"}) {
		t.Errorf("%+v", main)
	}
	// no card file names the root card that holds B and C: it is not known, and no serial is shown in its place
	if !slices.Equal(main.Names, []string{sheet.NotKnown, sheet.NotKnown}) || len(f.NotKnown) == 0 {
		t.Errorf("%q %q", main.Names, f.NotKnown)
	}
	old := keyOf(t, f, "me/old")
	if old.Kind != "brought" || old.Fingerprints[0].Text != b.Fingerprint("A") || old.Until != "2 January 2029" {
		t.Errorf("%+v", old)
	}
	day := keyOf(t, f, "me/day-a")
	if day.Kind != "day" || day.SignedBy != "me/main" || !slices.Equal(day.Names, []string{"day-a"}) || day.Fingerprints[0].Text != fp {
		t.Errorf("%+v", day)
	}
	card := cardOf(t, f, "day-a")
	if card.Pin == nil || card.Pin.Which != "gpg" || card.Pin.Longest != 127 || card.Lost == nil || card.Lost.Keys != 1 ||
		!doing(t, card.Doings, "lost-card").Built || card.Keys[0].ID != "me/day-a" {
		t.Errorf("%+v", card)
	}
	if out, _ := json.Marshal(f); strings.Contains(string(out), "7000001") || strings.Contains(string(out), "quokka") {
		t.Errorf("a serial or an address in the sheets: %s", out)
	}
}

// With the card files the root cards have their names.
func TestTheNamesOfTheRootCards(t *testing.T) {
	b, _ := severalKeys(t)
	writeFile(t, b.Dir, "want/cards/root-a.yaml", "version: 1\nserial: \""+severaltest.Serial+"\"\nkind: root\napplications: [piv]\n")
	f := read(t, b.Dir, severaltest.Born.AddDate(0, 1, 0))
	if main := keyOf(t, f, "me/main"); !slices.Equal(main.Names, []string{"root-a", "root-a"}) {
		t.Errorf("%q", main.Names)
	}
	// the fixture has the published and the standby key on one card
	if card := cardOf(t, f, "root-a"); card.Pin == nil || card.Pin.Which != "root-card" || len(card.Keys) != 2 || card.Lost == nil {
		t.Errorf("%+v", card)
	}
}

// A born key that a new pair replaced has a sheet of its own, and the day-to-day card under it names that sheet (record 0035).
func TestTheKeyThatANewPairReplaced(t *testing.T) {
	b := severaltest.New(t)
	b.FirstBirth(nil)
	b.BindCard("B", "sign", "day-sign", severaltest.Card{Name: "day-a", Serial: "7000001"}, true, severaltest.Born.Add(time.Hour))
	writeFile(t, b.Dir, "want/cards/day-a.yaml", "version: 1\nserial: \"7000001\"\nkind: day-to-day\napplications: [openpgp]\n")
	writeFile(t, b.Dir, "want/cards/root-a.yaml", "version: 1\nserial: \""+severaltest.Serial+"\"\nkind: root\napplications: [piv]\n")
	b.NewPair(severaltest.Pair{First: "D", Second: "E", By: "B"})
	f := read(t, b.Dir, severaltest.Reborn.AddDate(0, 1, 0))

	old := keyOf(t, f, "me/old")
	if old.Kind != "old" || old.Place != "cards" || !slices.Equal(old.Names, []string{"root-a"}) || len(old.Fingerprints) != 1 || old.Fingerprints[0].Text != b.Fingerprint("B") ||
		old.Until == sheet.NotKnown || !slices.Equal(old.Signs, []string{"me/main", "me/day-a"}) || old.Cards[0].ID != "root-a" || doing(t, old.Doings, "end").Built {
		t.Errorf("%+v", old)
	}
	if day := keyOf(t, f, "me/day-a"); day.SignedBy != old.ID || !day.Under {
		t.Errorf("%+v", day)
	}
	if main := keyOf(t, f, "me/main"); main.Fingerprints[0].Text != b.Fingerprint("D") || len(main.Signs) != 0 {
		t.Errorf("%+v", main)
	}
	for _, k := range f.Keys {
		if k.SignedBy != "" {
			keyOf(t, f, k.SignedBy)
		}
	}
	card := cardOf(t, f, "root-a")
	if !slices.ContainsFunc(card.Keys, func(k sheet.CardKey) bool { return k.ID == "me/old" && k.Text == "Your earlier main key" }) || card.Lost == nil {
		t.Errorf("%+v", card)
	}
}

// With one key, the adopted one, it lives in the key file.
func TestOneKeyInAFile(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	f := read(t, b.Dir, severaltest.Adopted.AddDate(0, 1, 0))
	main := keyOf(t, f, "me/main")
	if len(f.Keys) != 1 || len(f.Cards) != 0 || main.Place != "file" || !slices.Equal(main.Names, []string{"key A"}) ||
		main.Until != "2 January 2029" || doing(t, main.Doings, "renew").Built || !doing(t, main.Doings, "add-card").Built {
		t.Errorf("%+v", f)
	}
}

func TestACardWhoseKeysEndedAndACardFileThatCannotBeRead(t *testing.T) {
	b, fp := severalKeys(t)
	writeFile(t, b.Dir, "want/cards/day-a.yaml", "version: 1\nserial: \"7000001\"\nkind: day-to-day\napplications: [openpgp]\n")
	writeFile(t, b.Dir, "want/cards/day-b.yaml", "nothing that is read\n")
	b.Revoke("B", severaltest.Born.Add(2*time.Hour), fp)
	f := read(t, b.Dir, severaltest.Born.AddDate(0, 1, 0))
	if card := cardOf(t, f, "day-a"); len(card.Keys) != 0 || card.Lost != nil {
		t.Errorf("%+v", card)
	}
	if slices.ContainsFunc(f.Keys, func(k sheet.Key) bool { return k.Kind == "day" }) {
		t.Errorf("a sheet of keys that ended: %+v", f.Keys)
	}
	said := strings.Join(f.NotKnown, "\n")
	for _, want := range []string{"A card file cannot be read", "holds no valid key"} {
		if !strings.Contains(said, want) {
			t.Errorf("%q is not said: %q", want, said)
		}
	}
}

func writeFile(t *testing.T, dir, name, text string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}
