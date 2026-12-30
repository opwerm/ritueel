package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// tree writes the files (slash path to content) under a new folder and returns it.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// world is a fake toolchain and module cache: the module `b` is linked only on amd64, `a` only on
// arm64.
func world(t *testing.T) (list func(string) ([]pkg, error), env func() (string, string, error)) {
	t.Helper()
	root := tree(t, map[string]string{
		"goroot/LICENSE":           "the Go licence",
		"goroot/src/fmt/print.go":  "package fmt\n",
		"mod/a/LICENSE":            "licence of a\n",
		"mod/a/NOTICE":             "notice of a\n",
		"mod/a/inner/COPYING.md":   "licence inside a\n",
		"mod/a/inner/license.go":   "package inner\n",
		"mod/a/unused/LICENSE":     "not linked\n",
		"mod/b/LICENCE.txt":        "licence of b\n",
		"mod/main/cmd/ritueel.txt": "",

		"ui/node_modules/z/package.json":                   `{"name":"z","version":"2.0.0","license":"MIT"}`,
		"ui/node_modules/z/license":                        "licence of z\n",
		"ui/node_modules/z/license.js":                     "code\n",
		"ui/node_modules/@s/y/package.json":                `{"name":"@s/y","version":"1.0.0","license":"ISC"}`,
		"ui/node_modules/@s/y/LICENSE.md":                  "licence of y\n",
		"ui/node_modules/@s/y/cjs/y.js":                    "code\n",
		"ui/node_modules/@s/y/cjs/package.json":            `{"type":"commonjs"}`,
		"ui/node_modules/@s/y/node_modules/z/package.json": `{"name":"z","version":"1.0.0","license":"MIT"}`,
		"ui/node_modules/@s/y/node_modules/z/LICENSE":      "licence of the old z\n",
		"ui/modules.json":                                  `["node_modules/z/index.js","node_modules/@s/y/cjs/y.js","node_modules/@s/y/node_modules/z/i.js"]`,
	})
	at := func(name string) string { return filepath.Join(root, filepath.FromSlash(name)) }
	own := pkg{ImportPath: "m/cmd/ritueel", Dir: at("mod/main/cmd"), Module: &module{Path: "m", Main: true}}
	std := pkg{ImportPath: "fmt", Dir: at("goroot/src/fmt"), Standard: true}
	dep := func(path, sub string) pkg {
		return pkg{ImportPath: path, Dir: at("mod/" + path + sub), Module: &module{Path: path, Version: "v1.0.0", Dir: at("mod/" + path)}}
	}
	list = func(arch string) ([]pkg, error) {
		if arch == "amd64" {
			return []pkg{dep("b", ""), std, own}, nil
		}
		return []pkg{dep("a", "/inner"), std, own}, nil
	}
	env = func() (string, string, error) { return at("goroot"), "go1.2.3", nil }
	return list, env
}

// written runs the program with the list of the page that stands beside the fake toolchain.
func written(t *testing.T, list func(string) ([]pkg, error), env func() (string, string, error)) (string, error) {
	t.Helper()
	goroot, _, err := env()
	if err != nil {
		t.Fatal(err)
	}
	return writtenWith(t, list, env, filepath.Join(goroot, "..", "ui", "modules.json"))
}

func writtenWith(t *testing.T, list func(string) ([]pkg, error), env func() (string, string, error), page string) (string, error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out")
	if err := run([]string{"--page", page, "--out", out}, list, env); err != nil {
		return "", err
	}
	text, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(text), nil
}

func TestBothArchitecturesInOrder(t *testing.T) {
	list, env := world(t)
	text, err := written(t, list, env)
	if err != nil {
		t.Fatal(err)
	}
	var headings []string
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if i > 0 && strings.HasPrefix(lines[i-1], "=====") && !strings.HasPrefix(line, "=====") && line != "" {
			headings = append(headings, line)
		}
	}
	want := []string{
		"Go standard library and runtime go1.2.3: LICENSE",
		"a v1.0.0: LICENSE",
		"a v1.0.0: NOTICE",
		"a v1.0.0: inner/COPYING.md",
		"b v1.0.0: LICENCE.txt",
		"@s/y 1.0.0: LICENSE.md",
		"z 1.0.0: LICENSE",
		"z 2.0.0: license",
	}
	if !slices.Equal(headings, want) {
		t.Errorf("headings:\n%q\nwant:\n%q", headings, want)
	}
	if strings.Contains(text, "not linked") || strings.Contains(text, "package inner") {
		t.Error("a file of a folder that is not linked, or a Go file, is in the text")
	}
	if !strings.Contains(text, "the Go licence\n\n====") {
		t.Error("a text without a last line break does not end its line")
	}
	// The same world in other folders gives the same bytes: no path is written.
	list2, env2 := world(t)
	again, err := written(t, list2, env2)
	if err != nil {
		t.Fatal(err)
	}
	if again != text {
		t.Error("two runs differ")
	}
}

func TestModuleWithoutLicenceFails(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"nothing":            {"README.md": "x"},
		"only a notice":      {"NOTICE": "x"},
		"only further down":  {"sub/LICENSE": "x", "sub/p.go": "package sub"},
		"an empty licence":   {"LICENSE": "\n"},
		"a Go file licence_": {"license.go": "package x"},
	} {
		t.Run(name, func(t *testing.T) {
			list, env := world(t)
			bad := tree(t, files)
			with := func(arch string) ([]pkg, error) {
				pkgs, err := list(arch)
				dir := bad
				if name == "only further down" {
					dir = filepath.Join(bad, "sub")
				}
				return append(pkgs, pkg{ImportPath: "bad", Dir: dir, Module: &module{Path: "bad", Version: "v0.1.0", Dir: bad}}), err
			}
			_, err := written(t, with, env)
			if err == nil || !strings.Contains(err.Error(), "bad v0.1.0") {
				t.Errorf("got %v, want a failure that names the module", err)
			}
		})
	}
}

func TestPackageOfThePageFails(t *testing.T) {
	good := `{"name":"bad","version":"0.1.0","license":"MIT"}`
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"no licence file":          {map[string]string{"node_modules/bad/package.json": good}, "bad 0.1.0"},
		"an empty licence":         {map[string]string{"node_modules/bad/package.json": good, "node_modules/bad/LICENSE": " "}, "is empty"},
		"only code":                {map[string]string{"node_modules/bad/package.json": good, "node_modules/bad/license.js": "x"}, "no licence file"},
		"a licence not allowed":    {map[string]string{"node_modules/bad/package.json": `{"name":"bad","version":"0.1.0","license":"GPL-3.0-only"}`, "node_modules/bad/LICENSE": "x"}, "GPL-3.0-only"},
		"no licence named":         {map[string]string{"node_modules/bad/package.json": `{"name":"bad","version":"0.1.0"}`, "node_modules/bad/LICENSE": "x"}, "not one of"},
		"the package is not there": {map[string]string{}, "node_modules/bad"},
	} {
		t.Run(name, func(t *testing.T) {
			list, env := world(t)
			c.files["modules.json"] = `["node_modules/bad/index.js"]`
			_, err := writtenWith(t, list, env, filepath.Join(tree(t, c.files), "modules.json"))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want a failure with %q", err, c.want)
			}
		})
	}
}

func TestAListOfThePageThatSaysNothingFails(t *testing.T) {
	for name, content := range map[string]string{
		"empty":             `[]`,
		"not JSON":          `x`,
		"not in a package":  `["src/a.ts"]`,
		"out of the folder": `["../node_modules/z/index.js"]`,
	} {
		t.Run(name, func(t *testing.T) {
			list, env := world(t)
			if _, err := writtenWith(t, list, env, filepath.Join(tree(t, map[string]string{"modules.json": content}), "modules.json")); err == nil {
				t.Error("it passed")
			}
		})
	}
	list, env := world(t)
	if _, err := writtenWith(t, list, env, filepath.Join(t.TempDir(), "none")); err == nil || !strings.Contains(err.Error(), "just ui-page") {
		t.Errorf("got %v, want a failure that says how to make the list", err)
	}
}

func TestNothingListedFails(t *testing.T) {
	_, env := world(t)
	if _, err := written(t, func(string) ([]pkg, error) { return nil, nil }, env); err == nil {
		t.Error("an empty list passed")
	}
}

func TestOutIsRequired(t *testing.T) {
	list, env := world(t)
	if err := run(nil, list, env); err == nil || err.Error() != usage {
		t.Errorf("got %v, want the usage", err)
	}
}
