//go:build linux || darwin

package bundle_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/bundle"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

// adBundle is a company with the root keys A and B.
func adBundle(t *testing.T) *companytest.Bundle {
	t.Helper()
	b := companytest.New(t)
	b.Files["ritueel.yaml"] = []byte("version: 1\nname: Example\nrelease_address: release@example.org\npolicy:\n  stores: [software]\n  min_firmware: 5.7.0\n" +
		"  pin_policy: [once]\n  require_name_constraints: true\n  validity_months: 13\n")
	b.Birth("A", "B")
	return b
}

// adRoots is how many roots the bundle gives, and the number of the set that they are read from.
func adRoots(t *testing.T, b *companytest.Bundle) (int, int64, error) {
	t.Helper()
	held, err := bundle.Open(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	refs, set, err := held.Roots()
	return len(refs), set.Number, err
}

func adHolds(t *testing.T, b *companytest.Bundle, what string, roots int, set int64) {
	t.Helper()
	if n, from, err := adRoots(t, b); err != nil || n != roots || from != set {
		t.Errorf("%s: %d roots of the set %d, %v; want %d of %d", what, n, from, err, roots, set)
	}
}

func adRefused(t *testing.T, b *companytest.Bundle, what string, words ...string) {
	t.Helper()
	n, _, err := adRoots(t, b)
	if err == nil || n != 0 {
		t.Errorf("%s: %d roots were read", what, n)
		return
	}
	for _, w := range words {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("%s: %v does not say %q", what, err, w)
		}
	}
}

// A root key that was added is read from the newest set once its ceremony is complete, and not before.
func TestAnAddedRootKeyIsReadOnlyFromACompletedCeremony(t *testing.T) {
	b := adBundle(t)
	adHolds(t, b, "before", 2, 1)
	c := b.Add("C", "A", companytest.Addition{})
	adHolds(t, b, "complete", 3, 2)

	// everything stands but the record, as after a stop right before it
	c.Record = nil
	b.Write()
	adRefused(t, b, "open", "is of the adding of a root key that is not finished (history/"+c.Folder+" has an attempt and no record)", "finish or close it")
}

// Every host holds the set before a closed adding, and no old key signed itself away: it is the root again at once.
func TestTheSetBeforeAClosedAddingIsTheRootAgain(t *testing.T) {
	inSet := func(path string) bool { return strings.HasPrefix(path, "trust/") }
	for name, keep := range map[string]func(string) bool{
		"everything stands": func(string) bool { return true },
		"no root file":      func(p string) bool { return !strings.HasSuffix(p, "/"+files.RootJSONFile) },
		"the vouches only":  func(p string) bool { return strings.Contains(p, "/vouches/") },
		"no list":           func(p string) bool { return inSet(p) && !strings.Contains(p, "root-list") },
		"nothing":           func(string) bool { return false },
	} {
		b := adBundle(t)
		b.Close(b.Add("C", "A", companytest.Addition{}), keep)
		adHolds(t, b, name, 2, 1)
	}

	// a second closed one, and then one that completes: the newest set that is not dead is read each time
	b := adBundle(t)
	b.Close(b.Add("C", "A", companytest.Addition{}), inSet)
	second := b.Add("D", "A", companytest.Addition{After: 200 * 24 * time.Hour})
	adHolds(t, b, "a completed one after it", 3, 3)
	b.Close(second, inSet)
	adHolds(t, b, "two closed ones", 2, 1)
	b.Renew("A", companytest.Renewal{})
	adHolds(t, b, "a renewal after them", 2, 4)
}

// A stop before the first file of the set can leave its folder empty, and no record can list it.
func TestTheEmptyFolderOfAClosedAddingIsPassedOver(t *testing.T) {
	b := adBundle(t)
	c := b.Add("C", "A", companytest.Addition{})
	set := filepath.Join(b.Dir, filepath.FromSlash(b.SetDir(c)))
	b.Close(c, func(string) bool { return false })
	if err := os.MkdirAll(filepath.Join(set, "vouches"), 0o700); err != nil {
		t.Fatal(err)
	}
	adHolds(t, b, "an empty folder", 2, 1)
	if err := os.WriteFile(filepath.Join(set, "vouches", fsx.TempPrefix+"x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	adHolds(t, b, "a temporary name", 2, 1)
	// a file that no record lists is not what the closing record explains
	if err := os.WriteFile(filepath.Join(set, "root-list.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	adRefused(t, b, "a file in it")
}

// The set of a stopped renewal that took the number of a closed adding with no folder is not said to be of that adding.
func TestAClosedAddingWithoutAFolderSaysNothingOfALaterSet(t *testing.T) {
	b := adBundle(t)
	b.Close(b.Add("C", "A", companytest.Addition{}), func(string) bool { return false })
	c := b.Renew("A", companytest.Renewal{})
	if c.Sequence != 2 {
		t.Fatalf("the renewal has the number %d", c.Sequence)
	}
	c.Record = nil
	b.Write()
	if _, _, err := adRoots(t, b); err != nil && strings.Contains(err.Error(), "adding of a root key") {
		t.Errorf("%v", err)
	}
}

// Only the closing record that names the attempt, the plan and the set of the adding lets a set be passed over. In every
// other case the newest set is refused, and no older one is read.
func TestASetIsPassedOverOnlyForItsOwnClosedAdding(t *testing.T) {
	all := func(string) bool { return true }
	closed := func() (b *companytest.Bundle, add, closing *companytest.Ceremony) {
		b = adBundle(t)
		add = b.Add("C", "A", companytest.Addition{})
		return b, add, b.Close(add, all)
	}

	b, _, closing := closed()
	adReplace(t, b, closing, closing.Record.Closes.AttemptSHA256, strings.Repeat("0", 64))
	adRefused(t, b, "the record closes another attempt", "was closed")

	b, add, _ := closed()
	b.Files[add.Path(files.PlanFile)] = append(b.Files[add.Path(files.PlanFile)], '\n')
	b.Write()
	adRefused(t, b, "the plan is not the one of the attempt", "no completed ceremony of the history lists it")

	b, _, closing = closed()
	digest := strings.Repeat("1", 64)
	b.Files["history/20270101T000000Z-apply/"+files.RecordFile] = []byte(`{"artifacts":[{"path":"` + b.SetDir(closing) + `/root-list.json","sha256":"` + digest +
		`"}],"ceremony":"20270101T000000Z-apply","command":"apply","outcome":"completed","plan_sha256":"` + digest + `","transcript_sha256":"` + digest +
		`","version":1,"wanted":[{"path":"ritueel.yaml","sha256":"` + digest + `"}]}`)
	b.Write()
	adRefused(t, b, "a completed record lists the set too", "was closed")

	// A closing record of a version that is not known may say anything, so no root is read beside it.
	b, _, closing = closed()
	adReplace(t, b, closing, `"version":1`, `"version":9`)
	adRefused(t, b, "an unknown version", "version 9 is not known")
}

// The set with a new key is read only when a completed ceremony lists it, also when the plan that says what the set is
// cannot be read. A bundle with no history has nothing that could say it, and is read as before.
func TestASetWithANewKeyThatNoCompletedCeremonyListsIsNotRead(t *testing.T) {
	const words = "no completed ceremony of the history lists it"
	b := adBundle(t)
	c := b.Add("C", "A", companytest.Addition{})
	c.Record = nil
	b.Files[c.Path(files.PlanFile)] = []byte("{}")
	b.Write()
	adRefused(t, b, "an open adding with a damaged plan", words)

	b = adBundle(t)
	c = b.Add("C", "A", companytest.Addition{})
	b.Files[c.Path(files.PlanFile)] = []byte("{}")
	b.Write()
	adHolds(t, b, "a completed one with a damaged plan, which check history finds", 3, 2)
	adReplace(t, b, c, `"completed"`, `"complete"`)
	adRefused(t, b, "a record that cannot be read", words)
	if err := os.RemoveAll(filepath.Join(b.Dir, "history")); err != nil {
		t.Fatal(err)
	}
	adHolds(t, b, "no history", 3, 2)
}

// adReplace changes the bytes of the record on the disk.
func adReplace(t *testing.T, b *companytest.Bundle, c *companytest.Ceremony, old, to string) {
	t.Helper()
	path := filepath.Join(b.Dir, filepath.FromSlash(c.Path(files.RecordFile)))
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), old) {
		t.Fatalf("the record does not hold %s", old)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), old, to, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The set of a closed birth keeps its rule: there is no set before it that anybody holds.
func TestAClosedBirthIsNotPassedOver(t *testing.T) {
	b := adBundle(t)
	b.Close(b.Birth("C", "D"), func(string) bool { return true })
	adRefused(t, b, "a closed birth", "is of a birth of a company's root that was closed")
}

// With nothing but the set of a closed adding there is no trust set.
func TestAClosedAddingAloneIsNoTrustSet(t *testing.T) {
	b := adBundle(t)
	b.Close(b.Add("C", "A", companytest.Addition{}), func(string) bool { return true })
	if err := os.RemoveAll(filepath.Join(b.Dir, filepath.FromSlash(b.SetDir(b.Ceremonies[0])))); err != nil {
		t.Fatal(err)
	}
	if _, _, err := adRoots(t, b); !errors.Is(err, bundle.ErrNoTrustSet) {
		t.Errorf("%v", err)
	}
}
