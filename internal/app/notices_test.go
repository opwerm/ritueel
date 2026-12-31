//go:build linux

package app

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The program ends in the middle of the copy, and the places are chosen the other way round at the next start: the place
// with a part of the files is then the first one. It is not taken for the first copy, and both places get every file.
func TestACopyThatStoppedInTheMiddleIsNotTheFirstCopy(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.born = true
	r.start()
	r.walk(at("files", PhaseForm))
	r.stop()
	in := func(place Spot) string {
		return filepath.Join(place.Path, "ritueel-"+filepath.Base(r.bundle()), noticeFolderName)
	}
	full, part := in(r.places.folders[0]), in(r.places.folders[1])
	all := r.tree(full)
	f := r.factsNow()
	one := f.Prints[f.Standby] + ".compromised.asc"
	data, ok := all[filepath.Join(full, one)]
	if !ok || len(all) < 2 {
		t.Fatalf("the first copy holds %d files", len(all))
	}
	if err := os.MkdirAll(part, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(part, one), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	r.places.folders[0], r.places.folders[1] = r.places.folders[1], r.places.folders[0]
	r.start()
	r.walk(finished)
	for _, dir := range []string{full, part} {
		got := r.tree(dir)
		for path, want := range all {
			if got[filepath.Join(dir, filepath.Base(path))] != want {
				t.Errorf("a place lacks %s", filepath.Base(path))
			}
		}
	}
	r.clean()
}

// After a restart the two places can stand the other way round, and the place that is first then holds the files of an
// earlier try only. The step saves the files of the keys that were made, and is done when both places hold them.
func TestTheSecondCopyIsOfTheKeysThatWereMade(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.born = true
	r.start()
	r.walk(at("files", PhaseForm))
	r.stop()
	r.places.folders[0], r.places.folders[1] = r.places.folders[1], r.places.folders[0]
	dead := filepath.Join(r.places.folders[0].Path, "ritueel-"+filepath.Base(r.bundle()), noticeName(2), "0123.compromised.asc")
	if err := os.MkdirAll(filepath.Dir(dead), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dead, []byte("of a try that stopped"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.start()
	r.walk(finished)
	f := r.factsNow()
	print := f.Prints[f.Standby]
	for _, place := range r.places.folders[:2] {
		found, err := filepath.Glob(filepath.Join(place.Path, "ritueel-*", "*", print+".*.asc"))
		if err != nil || len(found) == 0 {
			t.Errorf("%s has no file of the standby key: %v", place.Name, err)
		}
	}
	r.clean()
	if slices.Contains(r.person.said, noWords) {
		t.Errorf("said %q", r.person.said)
	}
}
