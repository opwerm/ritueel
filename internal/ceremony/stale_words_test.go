package ceremony

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// refused adds "nothing was written", so no caller writes it: a line would say it twice.
func TestNoRefusalSaysNothingWasWrittenTwice(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset, calls := token.NewFileSet(), 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok || len(c.Args) < 2 {
				return true
			}
			if id, ok := c.Fun.(*ast.Ident); !ok || id.Name != "refused" {
				return true
			}
			calls++
			// the last literal of the text, and the constant that says the same when it is an argument
			format := c.Args[1]
			for b, ok := format.(*ast.BinaryExpr); ok; b, ok = format.(*ast.BinaryExpr) {
				format = b.Y
			}
			if l, ok := format.(*ast.BasicLit); ok {
				if s, err := strconv.Unquote(l.Value); err == nil && strings.HasSuffix(s, "nothing was written") {
					t.Errorf("%s: the text ends so", fset.Position(c.Pos()))
				}
			}
			for _, a := range c.Args[1:] {
				if id, ok := a.(*ast.Ident); ok && id.Name == "mainRunNothing" {
					t.Errorf("%s: mainRunNothing is given", fset.Position(c.Pos()))
				}
			}
			return true
		})
	}
	if calls < 20 {
		t.Errorf("only %d calls of refused were seen", calls)
	}
}
