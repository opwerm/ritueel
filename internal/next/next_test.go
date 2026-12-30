package next_test

import (
	"crypto/sha256"
	"errors"
	"go/build"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/bundle"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/next"
)

// The choice and the run of a test root, with no terminal and no command line. The other ceremonies are run through this
// package by the tests of package cli, where the made-up cards are wired: the names there hold ThroughThePackage.

var clock = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)

func now() time.Time { return clock }

// newBundle is a new bundle that asks for a software test root.
func newBundle(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ca")
	if _, err := bundle.Create(dir, bundle.StarterOptions{TestRoot: true}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "want", "roots", "openpgp.yaml")); err != nil {
		t.Fatal(err)
	}
	return dir
}

func newKeyDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// treeOf is every path of a folder with its mode, and the digest of a file.
func treeOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		out[p] = info.Mode().String()
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			out[p] += string(sum[:])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameTree(t *testing.T, before, after map[string]string) {
	t.Helper()
	if !maps.Equal(before, after) {
		t.Errorf("the folder changed: %v, then %v", slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after)))
	}
}

// open opens the bundle, and closes it at the end of the test when the test did not.
func open(t *testing.T, dir string) *next.Bundle {
	t.Helper()
	b, err := next.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func nextOf(t *testing.T, b *next.Bundle, o next.Options) *next.Ceremony {
	t.Helper()
	k, err := b.Next(t.Context(), now, o)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// env is a console that shows nothing and has nobody in front of it.
func env() ceremony.Env {
	return ceremony.Env{Now: now, In: strings.NewReader(""), Out: ceremony.NewConsole(io.Discard, io.Discard)}
}

// planned is the ceremony of the bundle in dir with its plan made.
func planned(t *testing.T, dir string) *next.Ceremony {
	t.Helper()
	k := nextOf(t, open(t, dir), next.Options{})
	if err := k.MakePlan(t.Context(), next.PlanInputs{Env: env()}); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestATestRootIsFoundPlannedAndRunWithoutATerminal(t *testing.T) {
	dir, keys := newBundle(t), newKeyDir(t)
	b := open(t, dir)
	if always, err := b.AlwaysNeedsKeyDir(); err != nil || !always {
		t.Errorf("the key directory of a test root: %v, %v", always, err)
	}
	before := treeOf(t, dir)
	k := nextOf(t, b, next.Options{})
	if k.Kind() != next.TestRoot || !k.NeedsKeyDir() || k.CardMakesKeys() || k.OnRootCard() || k.HoldsKey() || k.Plan() != nil || k.Found() == nil {
		t.Errorf("what is next: %+v", k)
	}
	if err := k.CheckKeyDir(keys); err != nil {
		t.Errorf("an empty key directory: %v", err)
	}
	if err := k.CheckKeyDir(filepath.Join(dir, "want")); err == nil {
		t.Error("a key directory in the bundle is taken")
	}
	if err := k.MakePlan(t.Context(), next.PlanInputs{Env: env()}); err != nil {
		t.Fatal(err)
	}
	sameTree(t, before, treeOf(t, dir)) // the choice and the plan write nothing

	needs, err := k.Needs()
	if err != nil {
		t.Fatal(err)
	}
	if needs.KeyDir != next.NewKeyDir || !needs.Signs || needs.Digest != k.Plan().SHA256 || needs.EndNotices || needs.Export || needs.RecoveryFile ||
		len(needs.Cards) != 0 || len(needs.Secrets) != 0 {
		t.Errorf("the needs: %+v", needs)
	}
	done, err := k.Run(t.Context(), next.Inputs{Env: env(), Confirm: ceremony.Confirm{Flag: true, Digest: needs.Digest}, KeyDir: keys})
	if err != nil {
		t.Fatalf("the run: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, done.RecordPath)); err != nil {
		t.Error(err)
	}
	// a test root has one apply, and the refusal of a second one comes out of the choice as package ceremony made it
	if _, err := open(t, dir).Next(t.Context(), now, next.Options{}); err == nil || !strings.HasPrefix(err.Error(), "this version makes the first apply only") {
		t.Errorf("after the run: %v", err)
	}
}

func TestASavedPlanIsNextAndRuns(t *testing.T) {
	dir, keys := newBundle(t), newKeyDir(t)
	b := open(t, dir)
	k := nextOf(t, b, next.Options{})
	if err := k.MakePlan(t.Context(), next.PlanInputs{Env: env()}); err != nil {
		t.Fatal(err)
	}
	if err := k.WritePlan(); err != nil {
		t.Fatal(err)
	}
	written := treeOf(t, dir)
	if err := k.WritePlan(); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a second plan of the same second: %v, want fs.ErrExist", err)
	}
	sameTree(t, written, treeOf(t, dir))

	saved := nextOf(t, b, next.Options{SavedPlan: "history/" + k.Plan().Name + "/plan.json"})
	if saved.Kind() != next.TestRoot || saved.Found() != nil || saved.Plan() == nil || saved.Plan().SHA256 != k.Plan().SHA256 || saved.HoldsKey() {
		t.Fatalf("the saved plan: %+v", saved)
	}
	if err := saved.WritePlan(); err == nil {
		t.Error("a saved plan was saved again")
	}
	if err := saved.MakePlan(t.Context(), next.PlanInputs{}); err != nil || saved.Plan().SHA256 != k.Plan().SHA256 {
		t.Errorf("a saved ceremony keeps its plan: %v", err)
	}
	_, err := saved.Run(t.Context(), next.Inputs{Env: env(), Confirm: ceremony.Confirm{Flag: true, Digest: strings.Repeat("0", 64)}, KeyDir: keys})
	if !errors.Is(err, ceremony.ErrNotConfirmed) {
		t.Errorf("another digest: %v, want ErrNotConfirmed", err)
	}
	sameTree(t, written, treeOf(t, dir))
	if _, err := saved.Run(t.Context(), next.Inputs{Env: env(), Confirm: ceremony.Confirm{Flag: true, Digest: saved.Plan().SHA256}, KeyDir: keys}); err != nil {
		t.Errorf("the run: %v", err)
	}
}

func TestARunWithoutWhatItNeedsIsRefusedBeforeItStarts(t *testing.T) {
	dir := newBundle(t)
	k := nextOf(t, open(t, dir), next.Options{})
	before := treeOf(t, dir)
	if _, err := k.Needs(); err == nil {
		t.Error("the needs of no plan")
	}
	if _, err := k.Run(t.Context(), next.Inputs{Env: env()}); err == nil {
		t.Error("a run without a plan")
	}
	if err := k.WritePlan(); err == nil {
		t.Error("no plan was written, and no error came")
	}
	if err := k.MakePlan(t.Context(), next.PlanInputs{Env: env()}); err != nil {
		t.Fatal(err)
	}
	_, err := k.Run(t.Context(), next.Inputs{Env: env(), Confirm: ceremony.Confirm{Flag: true, Digest: k.Plan().SHA256}})
	var usage *ceremony.UsageError
	if !errors.As(err, &usage) || !strings.Contains(usage.Msg, "folder of the key files") {
		t.Errorf("no key directory: %v", err)
	}
	sameTree(t, before, treeOf(t, dir))
}

func TestAFolderThatIsNoBundleHasNoNextCeremony(t *testing.T) {
	b := open(t, t.TempDir())
	if always, err := b.AlwaysNeedsKeyDir(); err != nil || !always {
		t.Errorf("(%v, %v)", always, err)
	}
	if k, err := b.Next(t.Context(), now, next.Options{}); err == nil {
		t.Errorf("a ceremony was found: %+v", k)
	}
	if _, err := b.Next(t.Context(), now, next.Options{SavedPlan: "history/x/plan.json"}); err == nil {
		t.Error("a saved plan was found")
	}
	broken := newBundle(t)
	if err := os.WriteFile(filepath.Join(broken, "ritueel.yaml"), []byte("version: no\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, broken).AlwaysNeedsKeyDir(); err == nil || !strings.Contains(err.Error(), "a wanted file is refused") {
		t.Errorf("a settings file that cannot be read: %v", err)
	}
}

// newPerson is a new bundle of a person, with their name, their address and, for one with no key before, two root cards.
func newPerson(t *testing.T, noEarlierKey bool) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "person")
	if _, err := bundle.Create(dir, bundle.StarterOptions{Template: bundle.TemplatePersonal, NoEarlierKey: noEarlierKey, Now: clock}); err != nil {
		t.Fatal(err)
	}
	words := strings.NewReplacer("Ada Example", "Eve Example", "ada@example.com", "eve@example.org",
		strings.Repeat("0", 40), "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678")
	for _, path := range []string{"ritueel.yaml", "want/roots/openpgp.yaml"} {
		text, err := os.ReadFile(filepath.Join(dir, path))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, path), []byte(words.Replace(string(text))), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if !noEarlierKey {
		return dir
	}
	if err := os.MkdirAll(filepath.Join(dir, "want", "cards"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, serial := range map[string]string{"root-a": "101", "root-b": "202"} {
		text := "version: 1\nserial: \"" + serial + "\"\nkind: root\napplications: [piv]\n"
		if err := os.WriteFile(filepath.Join(dir, "want", "cards", name+".yaml"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// A person who had no key before starts with a root card and is never asked for a key folder. A person with a key starts with that key.
func TestAPersonWithNoKeyBeforeStartsWithARootCard(t *testing.T) {
	k := nextOf(t, open(t, newPerson(t, true)), next.Options{})
	if k.Kind() != next.RootCardAdoption || k.NeedsKeyDir() || !k.NoEarlierKey() || k.HoldsKey() {
		t.Errorf("with no key before: %v, a key folder %v, no key before %v", k.Kind(), k.NeedsKeyDir(), k.NoEarlierKey())
	}
	k = nextOf(t, open(t, newPerson(t, false)), next.Options{})
	if k.Kind() != next.KeyAdoption || !k.NeedsKeyDir() || k.NoEarlierKey() {
		t.Errorf("with a key: %v, a key folder %v, no key before %v", k.Kind(), k.NeedsKeyDir(), k.NoEarlierKey())
	}
}

// The package is for every front of the program, so it knows neither the terminal nor the command line.
func TestThePackageKnowsNoTerminalAndNoCommandLine(t *testing.T) {
	p, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range p.Imports {
		for _, bad := range []string{"internal/cli", "internal/prompt", "internal/passfd", "urfave/cli", "golang.org/x/term"} {
			if strings.Contains(path, bad) {
				t.Errorf("the package imports %s", path)
			}
		}
	}
	if len(p.Imports) == 0 {
		t.Error("no import was read")
	}
}
