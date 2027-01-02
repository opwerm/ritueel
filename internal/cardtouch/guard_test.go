package cardtouch

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/testrepo"
)

const (
	hidPath = "atoom.id/key/usbhid"
	ownDir  = "internal/cardtouch"
)

// findings returns what one source file does that this package forbids: an import of the module of the passkey side by a
// program that is not this package, and a use of the real tree of the machine in a test.
func findings(t *testing.T, path, src string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	dir, test := filepath.ToSlash(filepath.Dir(path)), strings.HasSuffix(path, "_test.go")
	var out []string
	for _, i := range f.Imports {
		p, err := strconv.Unquote(i.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		// the app names the types that a Side of a test gives
		if (p == hidPath || strings.HasPrefix(p, hidPath+"/")) && dir != ownDir && !test {
			out = append(out, "import "+p)
		}
		if !test && p == hidPath+"/usbhidtest" {
			out = append(out, "test support "+p)
		}
	}
	if test {
		ast.Inspect(f, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				switch s.Sel.Name {
				case "DiscoverHost", "DefaultSysfsDir", "DefaultDevDir":
					out = append(out, s.Sel.Name)
				}
			}
			return true
		})
	}
	return out
}

// A card in daily use may be plugged into the machine that runs the tests.
func TestOnlyThisPackageReachesThePasskeySide(t *testing.T) {
	root := testrepo.Root(t)
	files := 0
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
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files++
		for _, f := range findings(t, rel, string(testrepo.Read(t, rel))) {
			t.Errorf("%s: %s", rel, f)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 {
		t.Errorf("the scan met %d files: it looks at the wrong folder", files)
	}
}

func TestTheProgramNamesItsSide(t *testing.T) {
	// without it the page is not told when no card can blink
	if !strings.Contains(string(testrepo.Read(t, "internal/appcmd/computer.go")), "Touch:    cardtouch.Host(),") {
		t.Error("the program names no passkey side")
	}
}

func TestTheScanFinds(t *testing.T) {
	use := "import \"" + hidPath + "\"\n"
	for name, tc := range map[string]struct {
		path, src string
		want      int
	}{
		"the app":                {"internal/app/x.go", "package app\n" + use, 1},
		"this package":           {ownDir + "/x.go", "package cardtouch\n" + use, 0},
		"a test":                 {"internal/app/x_test.go", "package app\n" + use, 0},
		"the real tree":          {"internal/app/x_test.go", "package app\n" + use + "var _ = usbhid.DiscoverHost", 1},
		"simulated in a program": {ownDir + "/x.go", "package cardtouch\nimport \"" + hidPath + "/usbhidtest\"", 1},
	} {
		if got := findings(t, tc.path, tc.src); len(got) != tc.want {
			t.Errorf("%s: %v, want %d", name, got, tc.want)
		}
	}
}
