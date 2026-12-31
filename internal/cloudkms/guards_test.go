package cloudkms

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/testrepo"
)

const (
	ownDir  = "internal/cloudkms"
	testDir = ownDir + "/kmstest"
	testPkg = "ritueel.id/ritueel/" + testDir
	driver  = "atoom.id/key/awskms"
	library = "github.com/aws/"
)

// The parts of the AWS libraries that this package needs. None of them reads a file, an environment variable or a
// credential when it is imported.
var libraryParts = []string{
	"github.com/aws/aws-sdk-go-v2/aws", "github.com/aws/aws-sdk-go-v2/service/kms", "github.com/aws/aws-sdk-go-v2/service/kms/types",
	"github.com/aws/aws-sdk-go-v2/service/sts", "github.com/aws/aws-sdk-go-v2/service/sts/types", "github.com/aws/smithy-go",
}

// Names that load a configuration, build a client that can connect, or read the environment. A caller gives this
// package its clients, and loadFile makes one.
var loaders = []string{"Entry", "LoadDefaultConfig", "NewFromConfig", "NewDefaultConfig", "Getenv", "LookupEnv"}

// loadFile is the one file that takes the caller's credentials. It may import one more part of the library, and use
// two of the names. A test cannot connect through it: see TestTheLoaderDoesNotConnectInATest. Its test imports the part
// too, to give it a configuration of the test, and uses none of the names.
const (
	loadFile = ownDir + "/load.go"
	loadTest = ownDir + "/load_test.go"
	loadPart = "github.com/aws/aws-sdk-go-v2/config"
)

var loadNames = []string{"LoadDefaultConfig", "NewFromConfig"}

// realRunDir is the script of a run with test keys on the real service. Nothing else outside this package may use what
// realrun.go gives: it signs to be refused, and it ends keys.
const realRunDir = "tools/kmsrun"

var realRunNames = []string{"RealRun", "RealRunRole", "RealRunAPI", "ConnectRealRun"}

// broken lists the rules that a source file breaks. rel is its path in the module.
func broken(t testing.TB, rel string, src []byte) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), rel, src, 0)
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	own, test, inTest := strings.HasPrefix(rel, ownDir+"/"), strings.HasSuffix(rel, "_test.go"), strings.HasPrefix(rel, testDir+"/")
	var out []string
	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		cloud := strings.HasPrefix(p, library) || p == driver || strings.HasPrefix(p, driver+"/")
		switch {
		case p == testPkg && !test && !inTest:
			out = append(out, "a program file imports the made-up service")
		case cloud && !own:
			out = append(out, "a library of the cloud outside "+ownDir)
		case cloud && p != driver && !slices.Contains(libraryParts, p) && (rel != loadFile && rel != loadTest || p != loadPart):
			out = append(out, "a part of the library that is not listed: "+p)
		case own && (p == "net" || strings.HasPrefix(p, "net/") || p == "os" || strings.HasPrefix(p, "os/") || p == "syscall" || p == "unsafe"):
			out = append(out, "a way outside: "+p)
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		switch {
		case !ok:
		case own && slices.Contains(loaders, id.Name) && (rel != loadFile || !slices.Contains(loadNames, id.Name)):
			out = append(out, "it names "+id.Name)
		case id.Name == "BypassPolicyLockoutSafetyCheck" && !test && !inTest:
			out = append(out, "it can turn the lockout check off")
		case slices.Contains(realRunNames, id.Name) && !own && !strings.HasPrefix(rel, realRunDir+"/"):
			out = append(out, "a run with test keys on the real service, outside "+realRunDir)
		}
		return true
	})
	return out
}

// The loader is stopped in a test binary, so no test of the module reads the credentials of the machine or connects.
func TestTheLoaderDoesNotConnectInATest(t *testing.T) {
	if _, err := load(t.Context(), testRegion); err != errTestService { //nolint:errorlint // this very error
		t.Errorf("load gives %v", err)
	}
	if api, err := ConnectSigning(t.Context(), testRegion); api != nil || err != errTestService { //nolint:errorlint // this very error
		t.Errorf("ConnectSigning gives %v, %v", api, err)
	}
	if api, err := connectEvidence(t.Context(), testRegion, ""); api != nil || err != errTestService { //nolint:errorlint // this very error
		t.Errorf("connectEvidence gives %v, %v", api, err)
	}
	if _, err := read(t.Context(), testRegion); err != errTestService { //nolint:errorlint // this very error
		t.Errorf("read gives %v without files of its own", err)
	}
	if a, err := ConnectAdmin(t.Context(), testSettings(), "admin"); a.Key != nil || err != errTestService { //nolint:errorlint // this very error
		t.Errorf("ConnectAdmin gives %v, %v", a, err)
	}
	if a, err := ConnectSigningAdmin(t.Context(), signingSettings(), "admin"); a.Key != nil || err != errTestService { //nolint:errorlint // this very error
		t.Errorf("ConnectSigningAdmin gives %v, %v", a, err)
	}
	if r, err := ConnectRealRun(t.Context(), testSettings(), "admin"); r.Key != nil || err != errTestService { //nolint:errorlint // this very error
		t.Errorf("ConnectRealRun gives %v, %v", r, err)
	}
	if c, err := ConnectCeremony(t.Context(), testSettings(), ""); c != nil || err != errTestService { //nolint:errorlint // this very error
		t.Errorf("ConnectCeremony gives %v, %v", c, err)
	}
}

// The configuration is loaded in one place, which refuses another address, and every function that makes a client that can connect takes it from there.
func TestEveryClientComesFromTheOneLoader(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), loadFile, testrepo.Read(t, ownDir, "load.go"), 0)
	if err != nil {
		t.Fatal(err)
	}
	// ownAddress makes clients to ask them for their address, and gives none away
	want := map[string]string{
		"load": "read", "loadProfile": "load", "connect": "loadProfile", "ConnectSigningAdmin": "loadProfile", "ConnectSigning": "load", "connectEvidence": "load",
	}
	loads := 0
	for _, d := range file.Decls {
		f, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		var names []string
		ast.Inspect(f.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				switch fun := call.Fun.(type) {
				case *ast.Ident:
					names = append(names, fun.Name)
				case *ast.SelectorExpr:
					names = append(names, fun.Sel.Name)
				}
			}
			return true
		})
		name := f.Name.Name
		if slices.Contains(names, "LoadDefaultConfig") {
			loads++
			if name != "read" || !slices.Contains(names, "ownAddress") {
				t.Errorf("%s loads a configuration, and only read does, which looks at the address", name)
			}
		}
		if slices.Contains(names, "NewFromConfig") && name != "ownAddress" && want[name] == "" {
			t.Errorf("%s makes a client: say here from which loader", name)
		}
		if from := want[name]; from != "" {
			if !slices.Contains(names, from) {
				t.Errorf("%s does not take the configuration from %s", name, from)
			}
			delete(want, name)
		}
	}
	if loads != 1 || len(want) != 0 {
		t.Errorf("%d places load a configuration, and these were not found: %v", loads, want)
	}
}

// Only this package has the libraries of the cloud. Only its file load.go loads a configuration and a credential, and
// neither the package nor its tests can open a file or a connection by themselves.
func TestOnlyThisPackageHasTheCloudAndOneFileLoads(t *testing.T) {
	// The rules find what they look for.
	for _, c := range []struct {
		rel, src string
		want     int
	}{
		{ownDir + "/x.go", `import "github.com/aws/aws-sdk-go-v2/service/kms"`, 0},
		{ownDir + "/x.go", `import "` + driver + `"`, 0},
		{ownDir + "/x.go", `import "github.com/aws/aws-sdk-go-v2/config"`, 1},
		{ownDir + "/x.go", `import "github.com/aws/aws-sdk-go-v2/credentials"`, 1},
		{ownDir + "/x_test.go", `import "net/http"`, 1},
		{ownDir + "/x_test.go", `import "os"`, 1},
		{ownDir + "/x.go", `import "` + testPkg + `"`, 1},
		{ownDir + "/x_test.go", `import "` + testPkg + `"`, 0},
		{ownDir + "/x.go", "var x = awskms.Entry()", 1},
		{ownDir + "/x.go", "var x = kms.NewFromConfig", 1},
		{ownDir + "/x.go", "var x = config.LoadDefaultConfig", 1},
		{loadFile, `import "` + loadPart + `"; var x, y = config.LoadDefaultConfig, kms.NewFromConfig`, 0},
		{loadFile, `import "github.com/aws/aws-sdk-go-v2/credentials"`, 1},
		{loadFile, `import "` + loadPart + `/x"`, 1},
		{loadFile, `import "os"; var x = os.Getenv`, 2},
		{loadFile, "var x = awskms.Entry()", 1},
		{loadTest, `import "` + loadPart + `"`, 0},
		{loadTest, `import "` + loadPart + `"; var x = config.LoadDefaultConfig`, 1},
		{ownDir + "/kmstest/load.go", `import "` + loadPart + `"`, 1},
		{"internal/cli/load.go", `import "` + loadPart + `"`, 1},
		{ownDir + "/x.go", "var x = kms.CreateKeyInput{BypassPolicyLockoutSafetyCheck: true}", 1},
		{testDir + "/x.go", "var x = in.BypassPolicyLockoutSafetyCheck", 0},
		{"internal/cli/x.go", `import "github.com/aws/smithy-go"`, 1},
		{"internal/cli/x_test.go", `import "` + driver + `"`, 1},
		{"internal/cli/x.go", `import "` + testPkg + `"`, 1},
		{"internal/cli/x.go", `import "os"`, 0},
		{"internal/cli/x.go", "var x = cloudkms.ConnectRealRun", 1},
		{"cmd/ritueel/x_test.go", "var x cloudkms.RealRun", 1},
		{realRunDir + "/x.go", "var x = cloudkms.ConnectRealRun", 0},
		{realRunDir + "/x.go", `import "github.com/aws/aws-sdk-go-v2/service/kms"`, 1},
		{realRunDir + "/x.go", `import "` + testPkg + `"`, 1},
	} {
		if got := broken(t, c.rel, []byte("package x\n"+c.src+"\n")); len(got) != c.want {
			t.Fatalf("%s with %s breaks %q, want %d rules", c.rel, c.src, got, c.want)
		}
	}

	root := testrepo.Root(t)
	all, own := 0, 0
	for _, dir := range []string{"cmd", "internal", "tools"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || !strings.HasSuffix(p, ".go") {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			all++
			if strings.HasPrefix(rel, ownDir+"/") {
				own++
			}
			if rel == ownDir+"/guards_test.go" {
				return nil // this file reads the others
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, rule := range broken(t, rel, src) {
				t.Errorf("%s: %s", rel, rule)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if all < 100 || own < 12 {
		t.Fatalf("the walk found %d files, %d of them here: a check that finds nothing to check fails", all, own)
	}
}
