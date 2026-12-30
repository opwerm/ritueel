package stophelp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var codeShape = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

// sources reads every Go file of internal/ that is not a test. It returns the reason codes (a constant
// named Reason..., reason..., Code... or typed Code or Reason) and the stop points of the work with a root
// card (typed RootStopPoint), each with the file that states it.
func sources(t *testing.T) (reasons, stops map[string]string) {
	t.Helper()
	reasons, stops = map[string]string{}, map[string]string{}
	name := regexp.MustCompile(`^(Reason|reason|Code)[A-Z]`)
	fset := token.NewFileSet()
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && (d.Name() == "testdata" || d.Name() == "stophelp"):
			return fs.SkipDir
		case d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go"):
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ValueSpec:
				kind := ""
				if id, ok := n.Type.(*ast.Ident); ok {
					kind = id.Name
				}
				for i, id := range n.Names {
					if i >= len(n.Values) || !name.MatchString(id.Name) && kind != "Code" && kind != "Reason" && kind != "RootStopPoint" {
						continue
					}
					lit, ok := n.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					v, err := strconv.Unquote(lit.Value)
					if err != nil || !codeShape.MatchString(v) {
						continue
					}
					if kind == "RootStopPoint" {
						stops[v] = path
					} else {
						reasons[v] = path
					}
				}
			case *ast.KeyValueExpr:
				// A code written into a list of reasons without a constant would escape the table.
				key, ok := n.Key.(*ast.Ident)
				list, isList := n.Value.(*ast.CompositeLit)
				if !ok || !isList || key.Name != "Reasons" {
					return true
				}
				for _, e := range list.Elts {
					if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						t.Errorf("%s: the reason code %s is not a constant", fset.Position(lit.Pos()), lit.Value)
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(reasons) < 100 || len(stops) == 0 {
		t.Fatalf("the sources gave %d reason codes and %d stop points: the search is broken", len(reasons), len(stops))
	}
	return reasons, stops
}

func TestEveryReasonOfTheEngineHasACodeOrIsListedAsNotMet(t *testing.T) {
	reasons, _ := sources(t)
	placed := map[string]string{}
	for _, e := range Entries() {
		for _, r := range e.Reasons {
			if other, ok := placed[r]; ok {
				t.Errorf("%s is under %s and under %s", r, other, e.Code)
			}
			placed[r] = e.Code
		}
	}
	for r, why := range NotMet() {
		if other, ok := placed[r]; ok {
			t.Errorf("%s is under %s and in the list of those that no person meets", r, other)
		}
		if why == "" {
			t.Errorf("%s is in the list with no reason", r)
		}
		placed[r] = "not met"
	}
	for r, path := range reasons {
		if _, ok := placed[r]; !ok {
			t.Errorf("%s (%s) has no help code and is not in the list of those that no person meets", r, path)
		}
	}
	for r, code := range placed {
		if _, ok := reasons[r]; !ok {
			t.Errorf("%s (%s) is not a reason code of the engine", r, code)
		}
	}
}

func TestEveryStopPointOfTheRootCardHasACode(t *testing.T) {
	_, stops := sources(t)
	placed := map[string]bool{}
	for _, e := range Entries() {
		for _, s := range e.Stops {
			if placed[s] {
				t.Errorf("the stop point %s is under two codes", s)
			}
			placed[s] = true
			if _, ok := stops[s]; !ok {
				t.Errorf("%s: %s is not a stop point", e.Code, s)
			}
		}
	}
	for s := range stops {
		if !placed[s] {
			t.Errorf("the stop point %s has no help code", s)
		}
	}
}

func TestTheEntriesAreWholeAndTheCodesAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range Entries() {
		if !codeShape.MatchString(e.Code) || seen[e.Code] {
			t.Errorf("%q: a code is small letters, digits and hyphens, and is used once", e.Code)
		}
		seen[e.Code] = true
		if e.What == "" || e.Kept == "" || e.Do == "" {
			t.Errorf("%s: a sentence is missing", e.Code)
		}
	}
	// The three codes that the site shows already keep their names.
	for _, c := range []string{"touch-late", "card-unplugged", "fingerprint-differs"} {
		if !seen[c] {
			t.Errorf("the code %s is gone", c)
		}
	}
}

func TestLookups(t *testing.T) {
	if e, ok := ForReason("wrong-pin"); !ok || e.Code != "pin-wrong" {
		t.Errorf("wrong-pin: %q %v", e.Code, ok)
	}
	if e, ok := ForStop("missed-touch"); !ok || e.Code != "touch-late" {
		t.Errorf("missed-touch: %q %v", e.Code, ok)
	}
	for _, r := range []string{"", "no-such-reason", "declined"} {
		if e, ok := ForReason(r); ok {
			t.Errorf("%q gave %s", r, e.Code)
		}
	}
	if _, ok := ForStop("no-such-point"); ok {
		t.Error("an unknown stop point gave a code")
	}
	// A caller cannot change the table.
	Entries()[0].Reasons = nil
	first := Entries()
	for _, e := range first {
		if len(e.Reasons) > 0 {
			e.Reasons[0] = "changed"
			break
		}
	}
	if _, ok := ForReason("changed"); ok {
		t.Error("the table was changed through a copy")
	}
}

// section is the part of docs/help.md for one entry.
func section(e Entry) string {
	s := "## " + e.Code + "\n\n**" + e.What + "**\n\n" +
		"- **What is unchanged:** " + e.Kept + "\n" +
		"- **What to do:** " + e.Do + "\n"
	if len(e.Reasons) > 0 {
		s += "- **Reason names:** `" + strings.Join(e.Reasons, "`, `") + "`\n"
	}
	return s
}

func TestTheHelpPageHasOnePartForEachCodeAndNoOther(t *testing.T) {
	data, err := os.ReadFile("../../docs/help.md")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(string(data), "\n## ")
	var got []string
	bodies := map[string]string{}
	for _, p := range parts[1:] {
		code, _, _ := strings.Cut(p, "\n")
		got = append(got, code)
		bodies[code] = "## " + strings.TrimRight(p, "\n") + "\n"
	}
	var want []string
	for _, e := range Entries() {
		want = append(want, e.Code)
		if body, ok := bodies[e.Code]; ok && body != section(e) {
			t.Errorf("docs/help.md, %s, is\n%s\nand the table says\n%s", e.Code, body, section(e))
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("the parts of docs/help.md are\n%v\nand the codes are\n%v", got, want)
	}
}
