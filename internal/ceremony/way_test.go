package ceremony

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate"
)

// wayBundle makes a folder with the given records of the chain and the given paths, and the state of a history that holds them.
func wayBundle(t *testing.T, changes []string, open []string, paths ...string) (fsx.FS, *history.State) {
	t.Helper()
	dir := t.TempDir()
	st := &history.State{Unfinished: open}
	for i, change := range changes {
		folder := "2026112" + string(rune('0'+i)) + "T100000Z-apply"
		rec := &files.Record{
			Version: 1, Ceremony: folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted,
			PlanSHA256: strings.Repeat("a", 64), TranscriptSHA256: strings.Repeat("b", 64),
			Wanted: []files.FileRef{{Path: "ritueel.yaml", SHA256: strings.Repeat("c", 64)}}, Artifacts: []files.FileRef{},
			Applied: []any{map[string]any{"change": change, "object": "openpgp/A"}},
		}
		b, err := rec.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "history", folder), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "history", folder, "record.json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
		st.Chain = append(st.Chain, history.CeremonyInfo{Folder: folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted, SHA256: files.Digest(b)})
		st.Records++
	}
	for _, p := range paths {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if strings.HasSuffix(p, "/") {
			if err := os.MkdirAll(full, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	return fsys, st
}

// What stands in the way of a new apply is said from the facts of the bundle.
func TestWhatStandsInTheWayOfANewApplyIsSaidFromTheFactsOfTheBundle(t *testing.T) {
	for name, c := range map[string]struct {
		changes []string
		open    []string
		paths   []string
		want    []string
	}{
		"nothing":                   {nil, []string{"x-apply"}, nil, nil},
		"an empty folder of a root": {nil, []string{"x-apply"}, []string{"roots/A/", "trust/"}, nil},
		"another attempt is open":   {nil, []string{"x-apply", "y-apply"}, nil, []string{wayOtherOpen}},
		"a completed adoption can be applied to again": {[]string{"adopt"}, []string{"x-apply"}, nil, nil},
		"a record of another kind":                     {[]string{"create"}, []string{"x-apply"}, nil, []string{wayOtherKind}},
		"an adoption and a change":                     {[]string{"adopt", "identity"}, []string{"x-apply"}, nil, nil},
		"a change with no adoption":                    {[]string{"identity"}, []string{"x-apply"}, nil, []string{wayOtherKind}},
		"an adoption and another kind":                 {[]string{"adopt", "create"}, []string{"x-apply"}, nil, []string{wayOtherKind}},
		"two adoptions":                                {[]string{"adopt", "adopt"}, []string{"x-apply"}, nil, []string{wayOtherKind}},
		"a root file":                                  {nil, []string{"x-apply"}, []string{"roots/B/root.json"}, []string{wayFiles}},
		"a file in roots":                              {nil, []string{"x-apply"}, []string{"roots/note"}, []string{wayFiles}},
		"a trust set":                                  {nil, []string{"x-apply"}, []string{"trust/1-abcdef12/a.pgp"}, []string{wayFiles}},
		"a temporary name":                             {nil, []string{"x-apply"}, []string{"roots/.rt-1/x", "trust/.rt-2/"}, nil},
		"everything":                                   {nil, []string{"x-apply", "y-apply"}, []string{"roots/B/root.json"}, []string{wayOtherOpen, wayFiles}},
		// the record of a completed adoption lists the files of its key: no unlisted file is asked of such a bundle, with or without another open attempt
		"an adoption and its files":              {[]string{"adopt"}, []string{"x-apply"}, []string{"roots/A/root.json", "trust/1-abcdef12/a.pgp"}, nil},
		"an adoption, files and an open attempt": {[]string{"adopt"}, []string{"x-apply", "y-apply"}, []string{"roots/A/root.json", "trust/1-abcdef12/a.pgp"}, []string{wayOtherOpen}},
		"an adoption and a file not its own":     {[]string{"adopt"}, []string{"x-apply"}, []string{"roots/B/root.json"}, nil},
	} {
		fsys, st := wayBundle(t, c.changes, c.open, c.paths...)
		got, known := inTheWay(fsys, st, "x-apply")
		if !known || !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, known %v, want %q", name, got, known, c.want)
		}
	}
	// a history whose records cannot be read says nothing
	fsys, st := wayBundle(t, []string{"adopt"}, []string{"x-apply"})
	st.Chain[0].SHA256 = strings.Repeat("0", 64)
	if got, known := inTheWay(fsys, st, "x-apply"); known || got != nil {
		t.Errorf("a record that is not the one the chain gives: %q %v", got, known)
	}
}

// The way on after the close promises apply again only when nothing stands in the way, and promises nothing otherwise.
func TestTheWayOnAfterTheCloseOfAnAdoptionPromisesOnlyWhatTheFactsMakeTrue(t *testing.T) {
	promise := "run ritueel apply again in this bundle"
	for name, c := range map[string]struct {
		way     *closeWay
		promise bool
		want    string
	}{
		"nothing in the way":   {&closeWay{known: true}, true, ""},
		"something in the way": {&closeWay{known: true, words: []string{wayOtherOpen, wayFiles}}, false, "ritueel apply cannot be run again in this bundle yet: " + wayOtherOpen + "; " + wayFiles},
		"not established":      {&closeWay{}, false, "whether ritueel apply can be run again in this bundle was not established"},
		"no facts":             {nil, false, "whether ritueel apply can be run again in this bundle was not established"},
	} {
		text := strings.Join(wayOn(true, c.way), "\n")
		if strings.Contains(text, promise) != c.promise || (c.want != "" && !strings.Contains(text, c.want)) || strings.Contains(text, "new bundle") {
			t.Errorf("%s:\n%s", name, text)
		}
		if !strings.Contains(text, "it is not to be used as the copy for the restore check") {
			t.Errorf("%s: the stopped key directory is not named:\n%s", name, text)
		}
	}
}

// A bundle that holds an adoption and a change of its user IDs is judged as the bundle of an adoption is: the files of its key are asked for (its newest trust
// set), and what the plan of a further change needs is the state that they give. The refusal as not built stands for the run of a change, which is not built
// yet; the real bundles with changes are in the tests of the commands (cli/change_chain_test.go).
func TestABundleWithAnAdoptionAndAChangeIsJudgedAsAnAdoptedBundleIs(t *testing.T) {
	judge := func(changes ...string) (personalstate.Phase, error) {
		fsys, st := wayBundle(t, changes, nil)
		facts, err := personalstate.ReadFacts(fsys, st)
		if err != nil {
			t.Fatal(err)
		}
		return judgeBundle(fsys, &history.Inspection{State: st}, facts)
	}
	adopted, errAdopted := judge("adopt")
	changed, errChanged := judge("adopt", "identity")
	if adopted != personalstate.PhaseAdopted || changed != personalstate.PhaseChanged {
		t.Fatalf("phases %v %v", adopted, changed)
	}
	// the same step answers for both: the key files are asked for, and the bundle that holds no inspection says so for both
	if errAdopted == nil || errChanged == nil || errAdopted.Error() != errChanged.Error() || errors.Is(errChanged, ErrNotBuilt) {
		t.Errorf("the adopted bundle: %v; the changed one: %v", errAdopted, errChanged)
	}
	// a change with no adoption before it is a record of another kind
	if fsys, st := wayBundle(t, []string{"identity", "adopt"}, nil); true {
		facts, err := personalstate.ReadFacts(fsys, st)
		if err != nil {
			t.Fatal(err)
		}
		if phase, err := judgeBundle(fsys, &history.Inspection{State: st}, facts); phase != personalstate.PhaseOtherKind || !strings.Contains(err.Error(), ceremonyKindWords) {
			t.Errorf("a change before the adoption: %v %v", phase, err)
		}
	}
}
