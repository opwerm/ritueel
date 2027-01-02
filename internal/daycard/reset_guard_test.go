package daycard_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/testrepo"
)

const module = "ritueel.id/ritueel/"

// resetWays are the four functions that lead to a reset of the GPG part of a card, and for each the folders of the packages
// whose code may name it. Whoever adds a folder here gives that package the means to delete the keys of a card for ever:
// it must show the card to a person first, and hand over what that person saw. The one package that does so is cardreset;
// the window and the command line go through it.
var resetWays = map[string][]string{
	"internal/smartcard/openpgpapp.OpenReset":   {"internal/smartcard/mgmtapp"},
	"internal/smartcard/mgmtapp.OpenForReset":   {"internal/smartcard/usbreader"},
	"internal/smartcard/usbreader.OpenForReset": {"internal/cardreset"},
	"internal/daycard.NewReset":                 {"internal/cardreset"},
}

// resetUses returns the functions of resetWays that one source file names, apart from their own declaration. An import of
// one of the packages with a dot counts as a use of it, because the name of the package is then not seen.
func resetUses(t *testing.T, path, src string) (out []string) {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	guarded := func(folder, name string) (string, bool) {
		way := folder + "." + name
		_, ok := resetWays[way]
		return way, ok
	}
	packages := map[string]string{} // the local name of an import to the folder of the package
	for _, i := range f.Imports {
		p, err := strconv.Unquote(i.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		folder, ours := strings.CutPrefix(p, module)
		if !ours {
			continue
		}
		name := folder[strings.LastIndex(folder, "/")+1:]
		if i.Name != nil {
			name = i.Name.Name
		}
		if name != "." {
			packages[name] = folder
			continue
		}
		for way := range resetWays {
			if way[:strings.LastIndex(way, ".")] == folder {
				out = append(out, way)
			}
		}
	}
	here := filepath.ToSlash(filepath.Dir(path))
	skip := map[*ast.Ident]bool{} // a declaration, and the second half of a selector
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncDecl:
			skip[n.Name] = true
		case *ast.SelectorExpr:
			skip[n.Sel] = true
			if x, ok := n.X.(*ast.Ident); ok && packages[x.Name] != "" {
				if way, ok := guarded(packages[x.Name], n.Sel.Name); ok {
					out = append(out, way)
				}
			}
		case *ast.Ident:
			if way, ok := guarded(here, n.Name); ok && !skip[n] {
				out = append(out, way)
			}
		}
		return true
	})
	return out
}

// Only the packages of the list can reach a reset. The list is exact, so that a use that ended leaves it too.
func TestWhoMayOpenACardForAReset(t *testing.T) {
	root := testrepo.Root(t)
	files, declared := 0, 0
	found := map[string][]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); path != root && (strings.HasPrefix(n, ".") || n == "node_modules" || n == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		src := string(testrepo.Read(t, rel))
		files++
		folder := filepath.ToSlash(filepath.Dir(rel))
		for way := range resetWays {
			if at := strings.LastIndex(way, "."); way[:at] == folder && strings.Contains(src, "\nfunc "+way[at+1:]+"(") {
				declared++
			}
		}
		for _, way := range resetUses(t, rel, src) {
			if !slices.Contains(found[way], folder) {
				found[way] = append(found[way], folder)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for way, want := range resetWays {
		slices.Sort(found[way])
		if !slices.Equal(found[way], want) {
			t.Errorf("%s is named in %v, and the list has %v", way, found[way], want)
		}
	}
	if files < 100 || declared != len(resetWays) {
		t.Errorf("the scan met %d files and %d of the %d functions: it looks at the wrong places", files, declared, len(resetWays))
	}
}

// The scan finds what it looks for.
func TestTheScanForAResetFinds(t *testing.T) {
	daycardImport := `"` + module + `internal/daycard"`
	readerImport := `"` + module + `internal/smartcard/usbreader"`
	for name, tc := range map[string]struct {
		path, src string
		want      int
	}{
		"a call":                {"internal/x/x.go", "package x\nimport " + daycardImport + "\nvar _ = daycard.NewReset(s, i)", 1},
		"a value":               {"internal/x/x.go", "package x\nimport " + daycardImport + "\nvar f = daycard.NewReset", 1},
		"a renamed import":      {"internal/x/x.go", "package x\nimport d " + daycardImport + "\nvar f = d.NewReset", 1},
		"a dot import":          {"internal/x/x.go", "package x\nimport . " + daycardImport, 1},
		"the reader":            {"internal/x/x.go", "package x\nimport " + readerImport + "\nfunc f() { usbreader.OpenForReset(c, o) }", 1},
		"another function":      {"internal/x/x.go", "package x\nimport " + readerImport + "\nfunc f() { usbreader.Open(c, o) }", 0},
		"another package":       {"internal/x/x.go", "package x\nimport \"" + module + "internal/y/daycard\"\nvar f = daycard.NewReset", 0},
		"the declaration":       {"internal/daycard/x.go", "package daycard\nfunc NewReset() {}", 0},
		"its own package":       {"internal/daycard/x.go", "package daycard\nfunc NewReset() {}\nfunc f() { NewReset() }", 1},
		"a value of its own":    {"internal/smartcard/usbreader/x.go", "package usbreader\nvar F = OpenForReset", 1},
		"the same name of none": {"internal/x/x.go", "package x\nfunc NewReset() {}\nfunc f() { NewReset() }", 0},
	} {
		if got := resetUses(t, tc.path, tc.src); len(got) != tc.want {
			t.Errorf("%s: %v, want %d", name, got, tc.want)
		}
	}
}
