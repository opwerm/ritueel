//go:build linux

package app

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/places"
)

// use chooses the folder in Documents on the page that chooses, and gives the state after it.
func (r *rig) useFolderNamed(name string) View {
	r.t.Helper()
	v := r.press(`{"do":"open-folder"}`, func(v View) bool { return v.Choose != nil })
	if v.Choose.Kind != chooseKeys {
		r.t.Fatalf("the page chooses %q", v.Choose.Kind)
	}
	i := slices.IndexFunc(v.Choose.Places, func(p places.Place) bool { return p.Path == r.computer.at("Documents") })
	if i < 0 {
		r.t.Fatalf("no place for the documents: %+v", v.Choose.Places)
	}
	text, err := json.Marshal(map[string]any{"do": "choose-use", "place": v.Choose.Places[i].Path, "names": []string{name}})
	if err != nil {
		r.t.Fatal(err)
	}
	return r.press(string(text), func(v View) bool { return v.Choose == nil })
}

func TestKeysInAFolderThatLiesElsewhereAreAddedAndStayThere(t *testing.T) {
	t.Parallel()
	// the keys are made by a practice on one computer, and brought to another
	made, practice := practiseRig(t)
	made.start()
	made.practised()
	kept, err := practice.Read()
	if err != nil || len(kept.Owners) != 1 {
		t.Fatalf("the keys to bring: %+v, %v", kept, err)
	}

	r := newRig(t)
	brought := func(name string) string {
		t.Helper()
		dir := r.computer.at("Documents", name)
		if err := os.CopyFS(dir, os.DirFS(kept.Owners[0].Bundles[0])); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	dir := brought("my-keys")
	newer := brought("newer-keys")
	broken := brought("broken-keys")
	settings, err := os.ReadFile(newer + "/ritueel.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newer+"/ritueel.yaml", []byte(strings.Replace(string(settings), "version: 1", "version: 2", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(broken + "/history"); err != nil {
		t.Fatal(err)
	}
	r.start()

	for name, words := range map[string]string{
		"copies":      "not a folder of ritueel",
		"newer-keys":  "newer version",
		"broken-keys": "does not check",
	} {
		v := r.useFolderNamed(name)
		if v.Changes == nil {
			t.Fatalf("%s: no facts for the page: %s; faults %v", name, asJSON(t, v), r.faults)
		}
		if v.Changes.Found != nil || !strings.Contains(v.Changes.Refused, words) {
			t.Errorf("%s: found %+v, refused %q", name, v.Changes.Found, v.Changes.Refused)
		}
	}

	v := r.useFolderNamed("my-keys")
	found := v.Changes.Found
	if found == nil || v.Changes.Refused != "" || found.Keys != "GPG key" || found.Place != placeCards || found.Until == "" || !strings.HasSuffix(found.Folder, "my-keys") {
		t.Fatalf("what was found: %+v, refused %q", found, v.Changes.Refused)
	}
	v = r.press(`{"do":"open-keys"}`, func(v View) bool { return len(v.Owners) == 1 && len(v.Owners[0].Groups) == 1 })
	if v.Changes.Found != nil {
		t.Errorf("the folder is still waiting: %+v", v.Changes.Found)
	}
	book, err := r.keeper.Read()
	if err != nil || len(book.Owners) != 1 || !slices.Equal(book.Owners[0].Bundles, []string{dir}) {
		t.Errorf("the list: %+v, %v", book, err)
	}

	v = r.useFolderNamed("my-keys")
	if v.Changes.Found != nil || !strings.Contains(v.Changes.Refused, "on your list already") {
		t.Errorf("a second time: %q", v.Changes.Refused)
	}
}
