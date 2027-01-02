package usbreader_test

import (
	"go/ast"
	"go/build/constraint"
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
	usbPath    = "atoom.id/key/usbccid"
	readerPath = "ritueel.id/ritueel/internal/smartcard/usbreader"
	readerDir  = "internal/smartcard/usbreader"
)

// opens names what reaches the USB devices of the machine: the calls and constants of the two packages.
var opens = map[string]map[string]bool{
	usbPath:    {"DiscoverHost": true, "Open": true, "DefaultSysfsDir": true, "DefaultDevDir": true},
	readerPath: {"Open": true, "OpenManagement": true, "OpenForReset": true, "List": true, "Watch": true, "Identify": true, "Plugs": true},
}

// findings returns what one source file does that this package forbids: an import of the USB transport outside of
// this package, and, in a test without the tag realcard, a use of a name that reaches a real device.
func findings(t *testing.T, path, src string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	here := filepath.ToSlash(filepath.Dir(path)) == readerDir
	names := map[string]map[string]bool{} // the names of the imports to their forbidden members
	for _, i := range f.Imports {
		p, err := strconv.Unquote(i.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		if (p == usbPath || strings.HasPrefix(p, usbPath+"/")) && !here {
			out = append(out, "import "+p)
		}
		if members := opens[p]; members != nil {
			name := p[strings.LastIndex(p, "/")+1:]
			if i.Name != nil {
				name = i.Name.Name
			}
			if name == "." {
				out = append(out, "dot import "+p)
			}
			names[name] = members
		}
	}
	if !strings.HasSuffix(path, "_test.go") || needsRealCard(f) {
		return out
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok && names[x.Name][n.Sel.Name] {
				out = append(out, x.Name+"."+n.Sel.Name)
			}
		case *ast.CallExpr:
			// The tests inside of the package call its functions without its name.
			if x, ok := n.Fun.(*ast.Ident); ok && opens[readerPath][x.Name] && here && f.Name.Name == "usbreader" {
				out = append(out, x.Name)
			}
		}
		return true
	})
	return out
}

// needsRealCard says whether a file is left out of every build that does not set the tag realcard.
func needsRealCard(f *ast.File) bool {
	for _, g := range f.Comments {
		for _, c := range g.List {
			if c.Pos() < f.Package && constraint.IsGoBuild(c.Text) {
				x, err := constraint.Parse(c.Text)
				return err == nil && !x.Eval(func(tag string) bool { return tag != "realcard" })
			}
		}
	}
	return false
}

// A machine that runs the tests may have a card in daily use plugged in. No test that a normal run builds may
// reach it, and no other package goes around the checks of this one.
func TestNoTestReachesARealDevice(t *testing.T) {
	root := testrepo.Root(t)
	files, tagged := 0, 0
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
		src := string(testrepo.Read(t, rel))
		files++
		if strings.Contains(src, "//go:build realcard") {
			tagged++
		}
		for _, f := range findings(t, rel, src) {
			t.Errorf("%s: %s", rel, f)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 || tagged == 0 {
		t.Errorf("the scan met %d files, %d with the tag: it looks at the wrong folder", files, tagged)
	}
}

// The scan finds what it looks for.
func TestTheScanFinds(t *testing.T) {
	usb, reader := `import "`+usbPath+`"`, `import "`+readerPath+`"`
	for name, tc := range map[string]struct {
		path, src string
		want      int
	}{
		"another package":       {"internal/x/x.go", "package x\n" + usb, 1},
		"a part of the module":  {"internal/x/x.go", "package x\nimport \"" + usbPath + "/ccid\"", 1},
		"this package":          {readerDir + "/x.go", "package usbreader\n" + usb + "\nvar _ = usbccid.DiscoverHost", 0},
		"a scan in a test":      {readerDir + "/x_test.go", "package usbreader\n" + usb + "\nvar _ = usbccid.DiscoverHost", 1},
		"a real directory":      {readerDir + "/x_test.go", "package usbreader\n" + usb + "\nvar _ = usbccid.DefaultDevDir", 1},
		"a renamed import":      {readerDir + "/x_test.go", "package usbreader\nimport u \"" + usbPath + "\"\nvar _ = u.Open", 1},
		"a dot import":          {readerDir + "/x_test.go", "package usbreader\nimport . \"" + usbPath + "\"", 1},
		"a made-up tree":        {readerDir + "/x_test.go", "package usbreader\n" + usb + "\nvar _ = usbccid.Discover", 0},
		"Open in this package":  {readerDir + "/x_test.go", "package usbreader\nfunc f() { Open(Choice{}, o) }", 1},
		"management here":       {readerDir + "/x_test.go", "package usbreader\nfunc f() { OpenManagement(Choice{}, o) }", 1},
		"management elsewhere":  {"internal/x/x_test.go", "package x\n" + reader + "\nvar _ = usbreader.OpenManagement", 1},
		"a reset here":          {readerDir + "/x_test.go", "package usbreader\nfunc f() { OpenForReset(Choice{}, o) }", 1},
		"a reset elsewhere":     {"internal/x/x_test.go", "package x\n" + reader + "\nvar _ = usbreader.OpenForReset", 1},
		"Open in another":       {"internal/x/x_test.go", "package x\n" + reader + "\nvar _ = usbreader.Open", 1},
		"List in this package":  {readerDir + "/x_test.go", "package usbreader\nfunc f() { List() }", 1},
		"List in another":       {"internal/x/x_test.go", "package x\n" + reader + "\nvar _ = usbreader.List", 1},
		"Watch in this package": {readerDir + "/x_test.go", "package usbreader\nfunc f() { Watch(ctx, tell) }", 1},
		"Watch in another":      {"internal/x/x_test.go", "package x\n" + reader + "\nvar _ = usbreader.Watch", 1},
		"Identify here":         {readerDir + "/x_test.go", "package usbreader\nfunc f() { Identify(p) }", 1},
		"Identify in another":   {"internal/x/x_test.go", "package x\n" + reader + "\nvar _ = usbreader.Identify", 1},
		"a Plug in another":     {"internal/x/x_test.go", "package x\n" + reader + "\nvar _ = usbreader.Plug{}", 0},
		"Open in a command":     {"internal/x/x.go", "package x\n" + reader + "\nvar _ = usbreader.Open", 0},
		"with the tag":          {"internal/x/x_test.go", "//go:build realcard\n\npackage x\n" + reader + "\nvar _ = usbreader.Open", 0},
		"with the tag and more": {"internal/x/x_test.go", "//go:build linux && realcard\n\npackage x\n" + reader + "\nvar _ = usbreader.Open", 0},
		"the tag is a choice":   {"internal/x/x_test.go", "//go:build linux || realcard\n\npackage x\n" + reader + "\nvar _ = usbreader.Open", 1},
		"without the tag":       {"internal/x/x_test.go", "//go:build !realcard\n\npackage x\n" + reader + "\nvar _ = usbreader.Open", 1},
	} {
		if got := findings(t, tc.path, tc.src); len(got) != tc.want {
			t.Errorf("%s: %v, want %d", name, got, tc.want)
		}
	}
}
