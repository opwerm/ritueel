package mgmtcardtest_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/testrepo"
)

// The package is a card that is not one: no Go file of the module that is not a test file imports it.
func TestNoNonTestFileOfTheModuleImportsTheTestSupport(t *testing.T) {
	const packagePath = "ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	root := testrepo.Root(t)
	looked := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "testdata", "vendor", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		looked[filepath.ToSlash(rel)] = true
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			if p, err := strconv.Unquote(imp.Path.Value); err == nil && p == packagePath {
				t.Errorf("%s imports the test support package %s", rel, packagePath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"cmd/ritueel/main.go", "internal/smartcard/mgmtcardtest/card.go", "internal/smartcard/mgmtapp/session.go"} {
		if !looked[want] {
			t.Errorf("%s was not looked at", want)
		}
	}
}
