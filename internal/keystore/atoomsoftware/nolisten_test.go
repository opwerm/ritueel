package atoomsoftware_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/testrepo"
)

// ritueel is not a network service (record 0012, rule 1): no Go file of the program, apart from the tests, makes a
// listener, serves HTTP or serves the socket of atoom. Only this package, the signer of a root card, the signer of a
// cloud key and that of a release (record 0031) link a driver in process (record 0012, rule 2). Of the socket package only InProcess is allowed, so that a
// function which a later version adds is refused too.
func TestNoFileOfTheProgramListensOnASocketOrServesTheKeyPort(t *testing.T) {
	root := testrepo.Root(t)
	banned := map[string][]string{
		"net":  {"Listen", "ListenPacket", "ListenTCP", "ListenUDP", "ListenUnix", "ListenUnixgram", "ListenIP", "ListenMulticastUDP", "ListenConfig"},
		"http": {"ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS", "Server"},
	}
	const (
		cardSigner    = "internal/rootcard/sign.go"
		cloudSigner   = "internal/cloudkms/ceremony.go"
		releaseSigner = "internal/cloudkms/signingkey.go"
	)
	checked := 0
	for _, top := range []string{"cmd", "internal", "tools"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
			if err != nil {
				return err
			}
			checked++
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			links := strings.HasPrefix(rel, "internal/keystore/atoomsoftware/") || rel == cardSigner || rel == cloudSigner || rel == releaseSigner
			for _, imp := range f.Imports {
				path := strings.Trim(imp.Path.Value, `"`)
				if path == "atoom.id/socket" && (!links || imp.Name != nil) {
					t.Errorf("%s imports the socket package of atoom: only internal/keystore/atoomsoftware, %s, %s and %s link a driver, under its own name", rel, cardSigner, cloudSigner, releaseSigner)
				}
				if strings.HasPrefix(path, "atoom.id/socket/") || path == "atoom.id/driver" || strings.HasPrefix(path, "atoom.id/driver/") {
					t.Errorf("%s imports %s, which is for programs that serve", rel, path)
				}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				id, ok := sel.X.(*ast.Ident)
				if ok && (slices.Contains(banned[id.Name], sel.Sel.Name) || id.Name == "socket" && sel.Sel.Name != "InProcess") {
					t.Errorf("%s uses %s.%s", rel, id.Name, sel.Sel.Name)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 50 {
		t.Fatalf("only %d files were looked at", checked)
	}
}
