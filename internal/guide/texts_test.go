package guide_test

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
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
		// the words of the records, and words that the guides and the app do not use
		if slices.Contains([]string{"bundle", "bundles", "primary", "delegation", "delegations", "move", "moves", "moved", "moving", "home", "homes", "daily"}, w) {
			t.Errorf("%s holds the word %q, which a person does not read: %q", what, w, text)
		}
	}
	// one word for one card
	if strings.Contains(text, "for every day") {
		t.Errorf("%s says %q, and the word is day-to-day card: %q", what, "for every day", text)
	}
	for _, c := range []string{"ritueel keys", "ritueel cards", "ritueel practise"} {
		if strings.Contains(text, c) {
			t.Errorf("%s offers the command %q, which is not built: %q", what, c, text)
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
		// the name of a goal may have seven words
		words(t, string(g.ID)+": the title", g.Title)
		if n := len(strings.Fields(g.Title)); n > 7 {
			t.Errorf("%s: the title has %d words", g.ID, n)
		}
		sentence(t, string(g.ID)+": the summary", g.Summary)
		if strings.Count(g.Summary, ".") != 1 {
			t.Errorf("%s: the summary is not one sentence: %q", g.ID, g.Summary)
		}
		page(t, string(g.ID), g.Guide)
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
			for _, k := range q.For {
				if _, ok := g.Way(k); !ok {
					t.Errorf("%s is for the key %q, which the goal is not about", what, k)
				}
			}
		}
	}
}

// The names and the commands are the agreed ones, in the order in which they are shown.
func TestTheGoalsAndTheirCommands(t *testing.T) {
	var got []string
	for _, g := range guide.Goals() {
		got = append(got, g.Title+" | "+g.Command)
	}
	want := []string{
		"Make my GPG key | ritueel keys make gpg",
		"Make my own certificate root | ritueel keys make root",
		"Make a GPG key for my software | ritueel keys make software",
		"Add a day-to-day card | ritueel keys add",
		"Sign an intermediate | ritueel keys sign intermediate",
		"Renew for a year | ritueel keys renew",
		"Replace a key | ritueel keys replace",
		"End a key | ritueel keys end",
		"Publish my public key | ritueel keys publish",
		"A card is lost or stolen | ritueel cards lost",
		"Practise with test cards | ritueel practise",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the goals are %q, want %q", got, want)
	}
}

// A command is built when the command line has its first word. Whoever builds one sets the field.
func TestCommandsOfTheGoals(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "cli", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var source strings.Builder
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		source.Write(b)
	}
	word := func(w string) bool { return regexp.MustCompile(`\bname:\s+"` + w + `"`).MatchString(source.String()) }
	if !word("apply") {
		t.Fatal("the words of the command line were not found in its source")
	}
	for _, g := range guide.Goals() {
		if f := strings.Fields(g.Command); g.CommandBuilt != word(f[1]) {
			t.Errorf("%s: command_built is %v, and the command line says otherwise about %q", g.ID, g.CommandBuilt, g.Command)
		}
	}
}

func TestWaysAreWhole(t *testing.T) {
	for _, g := range guide.Goals() {
		if len(g.Keys) == 0 {
			t.Errorf("%s is about no kind of key", g.ID)
		}
		var kinds []string
		for _, w := range g.Keys {
			what := string(g.ID) + ", " + string(w.Key)
			kinds = append(kinds, string(w.Key))
			if len(w.Places) == 0 {
				t.Errorf("%s has no place", what)
			}
			for _, p := range w.Built {
				if !slices.Contains(w.Places, p) || p == guide.PlaceCloud {
					t.Errorf("%s says that the place %q is built", what, p)
				}
			}
			sentence(t, what+": the limit", w.Limit)
			if (len(w.Built) == 0) != (w.Limit == "This is not built yet.") || (len(w.Built) == 0 && len(w.Today) > 0) {
				t.Errorf("%s: what is built, the limit and the present commands do not fit", what)
			}
			var asked []guide.QuestionID
			for _, q := range g.Questions(w.Key) {
				if slices.Contains(asked, q.ID) {
					t.Errorf("%s asks %s twice", what, q.ID)
				}
				asked = append(asked, q.ID)
			}
			// what fits a GPG key only is never asked of a certificate root
			if w.Key == guide.KeyRoot && (slices.Contains(asked, guide.AskOldKey) || slices.Contains(asked, guide.AskDailyCards)) {
				t.Errorf("%s asks a question of a GPG key: %q", what, asked)
			}
		}
		var choices []string
		for _, q := range g.Questions("") {
			if q.ID == guide.AskKey {
				for _, c := range q.Choices {
					choices = append(choices, c.ID)
				}
			}
		}
		if len(g.Keys) == 1 {
			kinds = nil
		}
		if !slices.Equal(choices, kinds) {
			t.Errorf("%s: the choices of the key are %q, want %q", g.ID, choices, kinds)
		}
	}
}

// The catalogue says that a goal works in a place exactly when there is a list for it, with real keys.
func TestTheCatalogueAndTheListsAgree(t *testing.T) {
	for _, g := range guide.Goals() {
		for _, w := range g.Keys {
			for _, p := range w.Places {
				lost := []string{""}
				if g.ID == guide.GoalLostCard {
					lost = []string{"root-a", "day-a"}
				}
				for _, name := range lost {
					steps, err := guide.Expect(guide.Answers{Goal: g.ID, Key: w.Key, Place: p, OldKey: true, DailyCards: 1, Lost: name})
					var n *guide.NotBuilt
					if slices.Contains(w.Built, p) {
						if err != nil || len(steps) == 0 {
							t.Errorf("%s, %s, %s: the catalogue says built, and there is no list: %v", g.ID, w.Key, p, err)
						}
					} else if !errors.As(err, &n) || steps != nil {
						t.Errorf("%s, %s, %s: the catalogue says not built, and Expect gives %d steps and %v", g.ID, w.Key, p, len(steps), err)
					}
				}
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
			if s.Change != "" {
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
	for _, g := range guide.Goals() {
		for _, w := range g.Keys {
			for _, c := range w.Today {
				everyCommand[c] = true
			}
		}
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
