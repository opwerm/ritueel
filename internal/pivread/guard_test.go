package pivread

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

const (
	module    = "ritueel.id/ritueel/"
	readerDir = "internal/pivread"
	resetDir  = "internal/cardreset"
)

// users are the packages whose code may read the PIV part of a card by this package: the emptying of a part, and the window
// and the command line, which show the page of a card and test its PIN. Whoever adds one says here what it reads the card
// for: a second way to claim a card is a second program that holds it while another one wants it.
var users = []string{resetDir, "internal/app", "internal/cli"}

// doubles are the packages with a function ForTest that puts something in the place of a real card. No program names it.
var doubles = []string{readerDir, resetDir}

// findings are the uses of this package, and of the doubles, that one source file of a program must not have.
func findings(t *testing.T, path, src string) (out []string) {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	here := filepath.ToSlash(filepath.Dir(path))
	names := map[string]string{} // the local name of an import to its folder
	for _, i := range f.Imports {
		p, err := strconv.Unquote(i.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		folder, ours := strings.CutPrefix(p, module)
		if !ours || !slices.Contains(doubles, folder) {
			continue
		}
		if folder == readerDir && !slices.Contains(users, here) {
			out = append(out, "import "+folder)
		}
		name := folder[strings.LastIndex(folder, "/")+1:]
		if i.Name != nil {
			name = i.Name.Name
		}
		if name == "." {
			out = append(out, "dot import "+folder)
			continue
		}
		names[name] = folder
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok && names[x.Name] != "" && n.Sel.Name == "ForTest" {
				out = append(out, x.Name+".ForTest")
			}
		case *ast.CallExpr:
			if x, ok := n.Fun.(*ast.Ident); ok && x.Name == "ForTest" && slices.Contains(doubles, here) {
				out = append(out, "ForTest")
			}
		}
		return true
	})
	return out
}

func TestWhoMayReadThePIVPart(t *testing.T) {
	root := testrepo.Root(t)
	files, readers := 0, 0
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
		if strings.Contains(src, `"`+module+readerDir+`"`) {
			readers++
		}
		for _, f := range findings(t, rel, src) {
			t.Errorf("%s: %s", rel, f)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 || readers == 0 {
		t.Errorf("the scan met %d files and %d readers: it looks at the wrong places", files, readers)
	}
}

// The scan finds what it looks for.
func TestTheScanFinds(t *testing.T) {
	reader, reset := `import "`+module+readerDir+`"`, `import "`+module+resetDir+`"`
	for name, tc := range map[string]struct {
		path, src string
		want      int
	}{
		"the emptying":             {resetDir + "/x.go", "package cardreset\n" + reader + "\nvar _ = pivread.Read", 0},
		"the window":               {"internal/app/x.go", "package app\n" + reader, 0},
		"a ceremony":               {"internal/ceremony/x.go", "package ceremony\n" + reader, 1},
		"a folder below a user":    {"internal/app/sub/x.go", "package sub\n" + reader, 1},
		"another name":             {"internal/x/x.go", "package x\nimport p \"" + module + readerDir + "\"", 1},
		"a reading that is made":   {resetDir + "/x.go", "package cardreset\n" + reader + "\nvar _ = pivread.ForTest", 1},
		"the same, renamed":        {resetDir + "/x.go", "package cardreset\nimport p \"" + module + readerDir + "\"\nvar _ = p.ForTest", 1},
		"a dot import":             {resetDir + "/x.go", "package cardreset\nimport . \"" + module + readerDir + "\"", 1},
		"made in the package":      {readerDir + "/x.go", "package pivread\nvar _ = ForTest(nil, 1, nil)", 1},
		"the window, the emptying": {"internal/app/x.go", "package app\n" + reset + "\nvar _ = cardreset.Look", 0},
		"the window with a double": {"internal/app/x.go", "package app\n" + reset + "\nvar _ = cardreset.ForTest", 1},
		"a double in the emptying": {resetDir + "/x.go", "package cardreset\nvar _ = ForTest(nil, o, d)", 1},
	} {
		if got := findings(t, tc.path, tc.src); len(got) != tc.want {
			t.Errorf("%s: %v, want %d", name, got, tc.want)
		}
	}
}
