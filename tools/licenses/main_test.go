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

func written(t *testing.T, list func(string) ([]pkg, error), env func() (string, string, error)) (string, error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out")
	if err := run([]string{"--out", out}, list, env); err != nil {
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
