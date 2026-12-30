//go:build linux

package app

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The commands that ritueel saves are those of the guides, and each guide has its title.
func TestUseCommandsAreThoseOfTheGuides(t *testing.T) {
	t.Parallel()
	var all strings.Builder
	for _, g := range useGuides {
		data, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", g.slug+".md"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(data), "# "+g.title+"\n") {
			t.Errorf("the guide %s has another title than %q", g.slug, g.title)
		}
		all.Write(data)
	}
	for _, command := range useCommands("KEY") {
		// The file of the public key has a name of its own in the app.
		verb, _, _ := strings.Cut(command, " KEY")
		if !strings.Contains(all.String(), verb) {
			t.Errorf("no guide has the command %q", verb)
		}
	}
}

func TestTheStepOfThisComputerSavesTheKeyAndKeepsALine(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	at := r.walk(at("use-card", PhaseForm))
	i := slices.IndexFunc(at.Cards, func(c Card) bool { return c.Name == "day-a" })
	if i < 0 || at.Cards[i].Use == nil || at.Cards[i].Use.Address == "" || at.Cards[i].Use.Saved != nil {
		t.Fatalf("the card does not say what its page needs: %+v", at.Cards)
	}

	if err := r.do(`{"do":"use-save","card":"day-a"}`); err != nil {
		t.Fatal(err)
	}
	saved := r.walk(func(v View) bool {
		return slices.ContainsFunc(v.Cards, func(c Card) bool { return c.Name == "day-a" && c.Use != nil && c.Use.Saved != nil })
	})
	use := saved.Cards[slices.IndexFunc(saved.Cards, func(c Card) bool { return c.Name == "day-a" })].Use
	documents, err := r.places.Documents()
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(filepath.Dir(documents.Path), use.Saved.Folder)
	text, err := os.ReadFile(filepath.Join(folder, "use-day-a.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range append(useCommands(use.File), use.Address, "https://ritueel.id/guides/openpgp-sign-git/") {
		if !strings.Contains(string(text), want) {
			t.Errorf("the file does not have %q:\n%s", want, text)
		}
	}
	key, err := os.ReadFile(filepath.Join(folder, use.File))
	if err != nil || !strings.HasPrefix(string(key), "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		t.Errorf("the public key is not saved: %v", err)
	}

	// walk leaves the step for later, so the line stays after the goal, until the person says that it is done.
	last := r.walk(finished)
	line := func(v View) bool { return slices.Contains(v.Left, Left{Kind: leftUseCard, Card: "day-a"}) }
	if !line(last) {
		t.Fatalf("no line is left: %+v", last.Left)
	}
	if err := r.do(`{"do":"card-used","card":"day-a"}`); err != nil {
		t.Fatal(err)
	}
	r.walk(func(v View) bool { return finished(v) && !line(v) })
}
