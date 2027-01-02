package rootcard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/testrepo"
)

const (
	cardPath    = "ritueel.id/ritueel/internal/rootcard"
	cardDir     = "internal/rootcard"
	supportPath = cardPath + "/rootcardtest"
	supportDir  = cardDir + "/rootcardtest"
	driverPath  = "atoom.id/key/yubikey"
	// appDir is the app, which opens a root card for its PIN and for no work with a key.
	appDir = "internal/app"
	// viewDir judges what was read of a card. It knows the form of a reading and opens no card.
	viewDir = "internal/cardview"
	// readerDir reads the PIV part of a card for the page of a card, the test of a PIN and the emptying of a part.
	readerDir = "internal/pivread"
	// resetDir empties a part of a card. It gets what is in the PIV part from readerDir and never opens a root card.
	resetDir = "internal/cardreset"
)

// opening are the only names of this package that the code of readerDir may use. JobTestPIN is the one job whose rule allows
// reads alone. That no try of a PIN is sent there is held by the interface that it keeps an open card in.
var opening = []string{"Open", "Options", "JobTestPIN", "State", "ErrNoCard", "ErrFirmware"}

// readings are the only names of this package that the code and the tests of viewDir may use: the types of a reading and
// their constants. None of them opens a card, sends a command or names a job.
var readings = []string{
	"State", "SlotState", "Secret", "Answer", "NotReported", "Yes", "No",
	"Certificate", "NoCertificate", "Placeholder", "OtherCertificate",
}

// simulated are the packages that hold a card or a maker that is not one.
var simulated = []string{
	supportPath, driverPath + "/yubikeytest", "atoom.id/key/pivattest/pivtest", "atoom.id/key/pivattest/attesttest",
}

// findings returns what one source file does that this package forbids: an import of this package by a program
// that is neither a ceremony nor the app nor cardview nor pivread, a name in cardview that is not one of a reading, a name in
// pivread that is not needed to open a card for reads, a job of the app with a root card that is not its PIN, an import of
// the driver outside of this package and its test support, a simulated card or maker in a program, a call of ForTest in a
// program, and a start of the driver on the devices of the machine in a test or in the test support.
func findings(t *testing.T, path, src string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.ToSlash(filepath.Dir(path))
	test := strings.HasSuffix(path, "_test.go")
	support := dir == supportDir
	program := !test && !support
	var out []string
	names := map[string]string{} // the name under which the file knows the driver and this package
	for _, i := range f.Imports {
		p, err := strconv.Unquote(i.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case p == cardPath && program && dir != "internal/ceremony" && dir != appDir && dir != viewDir && dir != readerDir:
			out = append(out, "import "+p)
		case (p == driverPath || strings.HasPrefix(p, driverPath+"/")) && dir != cardDir && !support:
			out = append(out, "import "+p)
		case program && slices.Contains(simulated, p):
			out = append(out, "test support "+p)
		}
		if p == driverPath || p == cardPath {
			names[p] = p[strings.LastIndex(p, "/")+1:]
			if i.Name != nil {
				names[p] = i.Name.Name
			}
			if names[p] == "." {
				out = append(out, "dot import "+p)
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			x, ok := s.X.(*ast.Ident)
			switch {
			case !ok:
			case dir == viewDir && x.Name == names[cardPath] && !slices.Contains(readings, s.Sel.Name):
				out = append(out, x.Name+"."+s.Sel.Name)
			case program && dir == readerDir && x.Name == names[cardPath] && !slices.Contains(opening, s.Sel.Name):
				out = append(out, x.Name+"."+s.Sel.Name)
			case (test || support) && x.Name == names[driverPath] && s.Sel.Name == "New":
				out = append(out, x.Name+".New")
			case program && x.Name == names[cardPath] && s.Sel.Name == "ForTest":
				out = append(out, x.Name+".ForTest")
			case program && dir == appDir && x.Name == names[cardPath] && strings.HasPrefix(s.Sel.Name, "Job") && s.Sel.Name != "JobSetPIN":
				out = append(out, x.Name+"."+s.Sel.Name)
			}
		}
		if c, ok := n.(*ast.CallExpr); ok {
			if x, ok := c.Fun.(*ast.Ident); ok {
				if (test && x.Name == "startDriver") || (program && dir == cardDir && x.Name == "ForTest") {
					out = append(out, x.Name)
				}
			}
		}
		return true
	})
	return out
}

// A card in daily use may be plugged into the machine that runs the tests. Only a ceremony reaches this package,
// and no test reaches a device.
func TestOnlyCeremoniesReachTheCardAndNoTestADevice(t *testing.T) {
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

// The start of the driver refuses in a test binary before it does anything else. It is read in the source: calling
// it would reach the devices if the check were gone.
func TestTheStartRefusesInATest(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "card.go", testrepo.Read(t, cardDir, "card.go"), 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "startDriver" {
			continue
		}
		first, ok := fn.Body.List[0].(*ast.IfStmt)
		if !ok {
			t.Fatal("the first statement is not the check")
		}
		call, ok := first.Cond.(*ast.CallExpr)
		if !ok {
			t.Fatal("the condition is not testing.Testing()")
		}
		if s, ok := call.Fun.(*ast.SelectorExpr); !ok || s.Sel.Name != "Testing" {
			t.Fatal("the condition is not testing.Testing()")
		}
		if _, ok := first.Body.List[len(first.Body.List)-1].(*ast.ReturnStmt); !ok {
			t.Fatal("the check does not return")
		}
		return
	}
	t.Fatal("there is no startDriver")
}

// ForTest and the test support panic in a program. Both are read in the source: a test cannot run them as a program.
func TestTheTestSupportPanicsInAProgram(t *testing.T) {
	for _, tc := range []struct{ dir, file, function string }{
		{cardDir, "fortest.go", "ForTest"},
		{supportDir, "guard.go", "init"},
		{readerDir, "fortest.go", "ForTest"},
		{resetDir, "fortest.go", "ForTest"},
	} {
		f, err := parser.ParseFile(token.NewFileSet(), tc.file, testrepo.Read(t, tc.dir, tc.file), 0)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Name.Name != tc.function || len(fn.Body.List) == 0 {
				continue
			}
			first, ok := fn.Body.List[0].(*ast.IfStmt)
			if !ok {
				continue
			}
			not, ok := first.Cond.(*ast.UnaryExpr)
			if !ok || not.Op != token.NOT || types.ExprString(not.X) != "testing.Testing()" || len(first.Body.List) != 1 {
				continue
			}
			if s, ok := first.Body.List[0].(*ast.ExprStmt); ok {
				c, ok := s.X.(*ast.CallExpr)
				found = ok && types.ExprString(c.Fun) == "panic"
			}
		}
		if !found {
			t.Errorf("%s does not start with a panic for a program that is not a test", tc.function)
		}
	}
}

// The scan finds what it looks for.
func TestTheScanFinds(t *testing.T) {
	card, driver := `import "`+cardPath+`"`, `import "`+driverPath+`"`
	for name, tc := range map[string]struct {
		path, src string
		want      int
	}{
		"a command":              {"internal/cli/x.go", "package cli\n" + card, 1},
		"a ceremony":             {"internal/ceremony/x.go", "package ceremony\n" + card, 0},
		"the app sets a PIN":     {appDir + "/x.go", "package app\n" + card + "\nvar _ = rootcard.JobSetPIN", 0},
		"another job of the app": {appDir + "/x.go", "package app\n" + card + "\nvar _ = rootcard.JobAdopt", 1},
		"the view of a reading": {viewDir + "/x.go", "package cardview\n" + card +
			"\nfunc f(s rootcard.State) bool { return s.Slots[0].Key == rootcard.Yes && s.Slots[0].Certificate == rootcard.Placeholder }", 0},
		"the view opens a card":       {viewDir + "/x.go", "package cardview\n" + card + "\nvar _, _ = rootcard.Open(nil, o)", 1},
		"the view has a card":         {viewDir + "/x.go", "package cardview\n" + card + "\nfunc f(c *rootcard.Card) { c.Close() }", 1},
		"the view names a job":        {viewDir + "/x.go", "package cardview\n" + card + "\nvar _ = rootcard.JobTestPIN", 1},
		"the view under another name": {viewDir + "/x.go", "package cardview\nimport r \"" + cardPath + "\"\nvar _ = r.Options{}", 1},
		"the view with a dot import":  {viewDir + "/x.go", "package cardview\nimport . \"" + cardPath + "\"", 1},
		"a test of the view":          {viewDir + "/x_test.go", "package cardview\n" + card + "\nvar _, _ = rootcard.Open(nil, o)", 1},
		"a folder below the view":     {viewDir + "/sub/x.go", "package sub\n" + card, 1},
		"the package of the reset":    {resetDir + "/x.go", "package cardreset\n" + card, 1},
		"the reader opens a card": {readerDir + "/x.go", "package pivread\n" + card +
			"\nfunc f() (rootcard.State, error) { c, err := rootcard.Open(nil, rootcard.Options{Job: rootcard.JobTestPIN}); return rootcard.State{}, err }", 0},
		"the reader has another job":  {readerDir + "/x.go", "package pivread\n" + card + "\nvar _ = rootcard.JobChangePIN", 1},
		"the reader has a whole card": {readerDir + "/x.go", "package pivread\n" + card + "\nfunc f(c *rootcard.Card) { c.Close() }", 1},
		"the reader has a memory":     {readerDir + "/x.go", "package pivread\n" + card + "\nvar _ rootcard.PINMemory", 1},
		"a folder below the reader":   {readerDir + "/sub/x.go", "package sub\n" + card, 1},

		"a test":                 {"internal/cli/x_test.go", "package cli\n" + card, 0},
		"the driver elsewhere":   {"internal/ceremony/x.go", "package ceremony\n" + driver, 1},
		"the driver here":        {cardDir + "/x.go", "package rootcard\n" + driver + "\nvar _ = yubikey.New", 0},
		"the driver started":     {cardDir + "/x_test.go", "package rootcard\n" + driver + "\nvar _ = yubikey.New", 1},
		"a renamed driver":       {cardDir + "/x_test.go", "package rootcard\nimport y \"" + driverPath + "\"\nvar _ = y.New", 1},
		"the start called":       {cardDir + "/x_test.go", "package rootcard\nfunc f() { startDriver(o) }", 1},
		"simulated in a program": {cardDir + "/x.go", "package rootcard\nimport \"" + driverPath + "/yubikeytest\"", 1},
		"simulated in a test":    {cardDir + "/x_test.go", "package rootcard\nimport \"" + driverPath + "/yubikeytest\"", 0},
		"support in a program":   {"internal/ceremony/x.go", "package ceremony\nimport \"" + supportPath + "\"", 1},
		"support in a test":      {"internal/ceremony/x_test.go", "package ceremony\nimport \"" + supportPath + "\"", 0},
		"support itself":         {supportDir + "/x.go", "package rootcardtest\n" + card + "\n" + driver + "\nvar _ = rootcard.ForTest", 0},
		"support starts":         {supportDir + "/x.go", "package rootcardtest\n" + driver + "\nvar _ = yubikey.New", 1},
		"a maker in a program":   {cardDir + "/x.go", "package rootcard\nimport \"atoom.id/key/pivattest/attesttest\"", 1},
		"ForTest in a ceremony":  {"internal/ceremony/x.go", "package ceremony\n" + card + "\nvar _ = rootcard.ForTest", 1},
		"ForTest renamed":        {"internal/ceremony/x.go", "package ceremony\nimport r \"" + cardPath + "\"\nvar _ = r.ForTest", 1},
		"ForTest here":           {cardDir + "/x.go", "package rootcard\nfunc f() { ForTest(nil) }", 1},
		"a dot import":           {"internal/ceremony/x.go", "package ceremony\nimport . \"" + cardPath + "\"", 1},
	} {
		if got := findings(t, tc.path, tc.src); len(got) != tc.want {
			t.Errorf("%s: %v, want %d", name, got, tc.want)
		}
	}
}
