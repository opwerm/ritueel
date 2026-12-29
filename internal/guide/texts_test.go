package guide_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/guide"
)

// constants returns the string constants of the Go files of a folder, without its tests, whose name starts with the prefix. A constant that is made from
// another one is left out: the other one is found under its own name.
func constants(t *testing.T, dir, prefix string) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, s := range g.Specs {
				v := s.(*ast.ValueSpec)
				for i, n := range v.Names {
					if !strings.HasPrefix(n.Name, prefix) || i >= len(v.Values) {
						continue
					}
					if lit, ok := v.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						word, err := strconv.Unquote(lit.Value)
						if err != nil {
							t.Fatal(err)
						}
						out[n.Name] = word
					}
				}
			}
		}
	}
	return out
}

// words fails the test when a text cannot be shown as it is on a page, in a terminal and on the site.
func words(t *testing.T, what, text string) {
	t.Helper()
	if strings.TrimSpace(text) != text || text == "" {
		t.Errorf("%s is empty or has a space at an end: %q", what, text)
	}
	// the one word with an underscore is the name of a member of a card file
	for _, r := range strings.ReplaceAll(text, "admin_pin_generation", "") {
		if r < ' ' || r > '~' || strings.ContainsRune("<>`*_#[]{}|\\", r) {
			t.Errorf("%s holds the character %q: %q", what, r, text)
			return
		}
	}
	for _, w := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return r < 'a' || r > 'z' }) {
		if slices.Contains([]string{"red", "green", "blue", "yellow", "orange", "grey", "gray", "colour", "color"}, w) {
			t.Errorf("%s names a colour: %q", what, text)
		}
	}
}

func title(t *testing.T, what, text string) {
	t.Helper()
	words(t, what, text)
	if n := len(strings.Fields(text)); n > 6 {
		t.Errorf("%s has %d words, and at most 6 are allowed: %q", what, n, text)
	}
}

func sentence(t *testing.T, what, text string) {
	t.Helper()
	words(t, what, text)
	if !strings.HasSuffix(text, ".") {
		t.Errorf("%s does not end with a full stop: %q", what, text)
	}
}

func page(t *testing.T, what, learn string) {
	t.Helper()
	for _, end := range []string{".md", ".mdx"} {
		if _, err := os.Stat(filepath.Join("..", "..", "docs", filepath.FromSlash(learn)+end)); err == nil {
			return
		}
	}
	t.Errorf("%s names the page %q, and docs/ has no such page", what, learn)
}

func TestTextsAreWhole(t *testing.T) {
	kinds := constants(t, ".", "Kind")
	if len(kinds) == 0 {
		t.Fatal("no kind was found in the source")
	}
	for name, kind := range kinds {
		if _, ok := guide.TextOf(guide.Kind(kind)); !ok {
			t.Errorf("%s (%s) has no text", name, kind)
		}
	}
	titles := map[string]guide.Kind{}
	for _, x := range guide.Texts() {
		k := string(x.Kind)
		title(t, k+": the title", x.Title)
		sentence(t, k+": what it does", x.Does)
		sentence(t, k+": what is true after it", x.After)
		sentence(t, k+": what to do when it stopped", x.Stopped)
		page(t, k, x.Learn)
		if o, ok := titles[x.Title]; ok {
			t.Errorf("%s and %s have the same title", o, k)
		}
		titles[x.Title] = x.Kind
	}
	if len(guide.Texts()) != len(kinds) {
		t.Errorf("there are %d texts for %d kinds", len(guide.Texts()), len(kinds))
	}
	if _, ok := guide.TextOf("no-such-kind"); ok {
		t.Error("a kind that does not exist has a text")
	}
}

func TestGoalsAreWhole(t *testing.T) {
	ids := constants(t, ".", "Goal")
	if len(ids) != len(guide.Goals()) {
		t.Errorf("there are %d goals for %d names", len(guide.Goals()), len(ids))
	}
	for name, id := range ids {
		if _, ok := guide.GoalOf(guide.GoalID(id)); !ok {
			t.Errorf("%s (%s) is not in the catalogue", name, id)
		}
	}
	for _, g := range guide.Goals() {
		title(t, string(g.ID)+": the title", g.Title)
		sentence(t, string(g.ID)+": the summary", g.Summary)
		if strings.Count(g.Summary, ".") != 1 {
			t.Errorf("%s: the summary is not one sentence: %q", g.ID, g.Summary)
		}
		page(t, string(g.ID), g.Learn)
		for _, q := range g.Asks {
			what := string(g.ID) + ": the question " + string(q.ID)
			words(t, what, q.Text)
			if !strings.HasSuffix(q.Text, "?") {
				t.Errorf("%s does not end with a question mark: %q", what, q.Text)
			}
			if (q.Type == guide.TypeChoice) != (len(q.Choices) > 0) || (q.Type == guide.TypeCount) != (q.Max > q.Min) {
				t.Errorf("%s has choices or bounds that do not fit its type", what)
			}
			for _, c := range q.Choices {
				title(t, what+", the choice "+c.ID, c.Title)
				sentence(t, what+", the choice "+c.ID, c.Summary)
			}
		}
	}
}

// The words of the engine are read from its source, so that a new one without a step fails here.
func TestEveryChangeOfTheEngineHasAStep(t *testing.T) {
	// no command of this version writes the change identity: a change of the names of a key is not built
	noStep := []string{"identity"}

	changes := constants(t, filepath.Join("..", "ceremony", "files"), "Change")
	for name, word := range constants(t, filepath.Join("..", "ceremony"), "change") {
		changes[name] = word
	}
	if len(changes) < 14 {
		t.Fatalf("only %d words were found in the engine: %v", len(changes), changes)
	}
	built := map[string]bool{}
	everyAnswer(func(a guide.Answers) {
		steps, err := guide.Expect(a)
		if err != nil {
			return
		}
		for _, s := range steps {
			if s.Built && s.Change != "" {
				built[s.Change] = true
			}
		}
	})
	known := map[string]bool{}
	for name, word := range changes {
		known[word] = true
		if slices.Contains(noStep, word) == built[word] {
			t.Errorf("%s: a built step with the change %q is %v, want %v", name, word, built[word], !built[word])
		}
	}
	for word := range built {
		if !known[word] {
			t.Errorf("a step has the change %q, which the engine does not know", word)
		}
	}
}

// Each command of a list has words that the command line knows.
func TestCommandsAreKnown(t *testing.T) {
	flags := constants(t, filepath.Join("..", "cli"), "flag")
	known := []string{"dir"}
	for _, f := range flags {
		known = append(known, f)
	}
	everyCommand := map[string]bool{}
	everyAnswer(func(a guide.Answers) {
		steps, err := guide.Expect(a)
		if err != nil {
			return
		}
		for _, s := range steps {
			if s.Command != "" {
				everyCommand[s.Command] = true
			}
		}
	})
	if len(everyCommand) == 0 {
		t.Fatal("no step has a command")
	}
	for c := range everyCommand {
		fields := strings.Fields(strings.TrimPrefix(c, "ritueel --dir PERSON "))
		if fields[0] == "ritueel" {
			fields = fields[1:]
		}
		if !slices.Contains([]string{"new", "apply", "revoke", "check"}, fields[0]) {
			t.Errorf("%q starts with a command that the list does not use", c)
		}
		for _, f := range fields {
			if name, ok := strings.CutPrefix(f, "--"); ok && !slices.Contains(known, name) {
				t.Errorf("%q has the flag --%s, which the command line does not know", c, name)
			}
		}
	}
}
