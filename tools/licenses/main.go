// Command licenses writes the file THIRD_PARTY_LICENSES: the licence and NOTICE texts of the Go
// toolchain (its standard library and runtime are part of every binary), of every module that is
// really linked into ./cmd/ritueel, for linux/amd64 and linux/arm64 together, and of every npm package
// whose code is in the page that the binary holds. GoReleaser runs it
// before a release build and before a snapshot (.goreleaser.yaml), and the file goes into each
// archive. It is not kept in git. It uses only the standard library.
//
// The texts are the files as they are in the module cache and in GOROOT. For each module that is its
// root folder and every folder between the root and a linked package, so that code with its own
// licence inside a module brings it too. It fails when a linked module has no licence file.
//
// The npm packages are the ones of the list that the build of the page writes (ui/vite.program.config.ts),
// so `just ui-page` runs first. Their files are read from node_modules in the folder of that list, by
// the same rule as for Go modules. Each package must also name, in its package.json, one of the licences
// in `allowed`.
//
// The same modules, packages, texts and Go version give the same bytes: no path, time or host name is written.
//
// Usage, in the module's folder: licenses --page LIST --out FILE
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const usage = "usage: licenses --page LIST --out FILE"

// allowed are the licences that an npm package in the page may have, as its package.json names it.
var allowed = []string{"0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT"}

// target is the package whose linked modules are listed: the one program of a release.
const target = "./cmd/ritueel"

// arches are the machines of the release (.goreleaser.yaml). The list is the union of both.
var arches = []string{"amd64", "arm64"}

var (
	// licenceName is a file that gives a licence; noticeName is one that goes with it.
	licenceName = regexp.MustCompile(`(?i)^(licen[cs]e|copying|unlicense)([._-].*)?$`)
	noticeName  = regexp.MustCompile(`(?i)^notice([._-].*)?$`)
)

// pkg is what is read of one package of `go list -json`.
type pkg struct {
	ImportPath string
	Dir        string
	Standard   bool
	Module     *module
}

type module struct {
	Path    string
	Version string
	Dir     string
	Main    bool
	Replace *module
}

// component is one thing whose licence goes with the binary.
type component struct {
	name    string
	version string
	root    string
	dirs    map[string]bool // folders of the linked packages, under root
}

func main() {
	if err := run(os.Args[1:], goList, goEnv); err != nil {
		fmt.Fprintln(os.Stderr, "licenses:", err)
		os.Exit(1)
	}
}

func run(args []string, list func(goarch string) ([]pkg, error), env func() (goroot, goversion string, err error)) error {
	fs := flag.NewFlagSet("licenses", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	out := fs.String("out", "", "the file to write")
	page := fs.String("page", "", "the list of the files of npm packages in the page")
	if err := fs.Parse(args); err != nil || *out == "" || *page == "" || fs.NArg() != 0 {
		return errors.New(usage)
	}
	goroot, goversion, err := env()
	if err != nil {
		return err
	}
	components, err := linked(list, goroot, goversion)
	if err != nil {
		return err
	}
	text, err := render(components)
	if err != nil {
		return err
	}
	packages, err := bundled(*page)
	if err != nil {
		return err
	}
	pageText, err := renderPage(packages)
	if err != nil {
		return err
	}
	text = append(text, pageText...)
	return os.WriteFile(*out, text, 0o644)
}

// linked gives the Go toolchain first, then every module with a package in the program for any of
// the arches, sorted by module path.
func linked(list func(goarch string) ([]pkg, error), goroot, goversion string) ([]component, error) {
	if goroot == "" || goversion == "" {
		return nil, errors.New("go env gave no GOROOT or no GOVERSION")
	}
	std := component{name: "Go standard library and runtime", version: goversion, root: goroot, dirs: map[string]bool{}}
	modules := map[string]component{}
	for _, arch := range arches {
		pkgs, err := list(arch)
		if err != nil {
			return nil, fmt.Errorf("linux/%s: %w", arch, err)
		}
		found := 0
		for _, p := range pkgs {
			switch {
			case p.Standard:
				std.dirs[p.Dir] = true
			case p.Module == nil:
				return nil, fmt.Errorf("linux/%s: package %s is in no module", arch, p.ImportPath)
			case p.Module.Main:
				found++
			default:
				m := p.Module
				if m.Replace != nil {
					m = m.Replace
				}
				if m.Dir == "" {
					return nil, fmt.Errorf("module %s %s is not in the module cache (go mod download)", m.Path, m.Version)
				}
				c, ok := modules[p.Module.Path]
				if !ok {
					c = component{name: p.Module.Path, version: p.Module.Version, root: m.Dir, dirs: map[string]bool{}}
					if p.Module.Replace != nil {
						c.version += " => " + strings.TrimSpace(m.Path+" "+m.Version)
					}
					modules[p.Module.Path] = c
				}
				c.dirs[p.Dir] = true
			}
		}
		if found == 0 {
			return nil, fmt.Errorf("linux/%s: no package of this module in the list: nothing was looked at", arch)
		}
	}
	names := make([]string, 0, len(modules))
	for name := range modules {
		names = append(names, name)
	}
	slices.Sort(names)
	components := []component{std}
	for _, name := range names {
		components = append(components, modules[name])
	}
	return components, nil
}

// files gives the licence and NOTICE files of a component, as slash paths under its root, sorted.
// The root itself must hold a licence file.
func files(c component) ([]string, error) {
	folders := map[string]bool{".": true}
	for dir := range c.dirs {
		rel, err := filepath.Rel(c.root, dir)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("%s: the package folder %s is not under %s", c.name, dir, c.root)
		}
		for ; rel != "."; rel = filepath.Dir(rel) {
			folders[rel] = true
		}
	}
	var found []string
	licensed := false
	for folder := range folders {
		entries, err := os.ReadDir(filepath.Join(c.root, folder))
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", c.name, c.version, err)
		}
		for _, e := range entries {
			name := e.Name()
			licence := licenceName.MatchString(name)
			if e.IsDir() || isCode(name) || !licence && !noticeName.MatchString(name) {
				continue
			}
			if licence && folder == "." {
				licensed = true
			}
			found = append(found, filepath.ToSlash(filepath.Join(folder, name)))
		}
	}
	if !licensed {
		return nil, fmt.Errorf("%s %s is linked and has no licence file", c.name, c.version)
	}
	slices.Sort(found)
	return found, nil
}

// isCode says that a file with the name of a licence is a source file, such as license.go.
func isCode(name string) bool {
	return slices.Contains([]string{".go", ".js", ".cjs", ".mjs", ".ts"}, filepath.Ext(name))
}

// bundled gives the npm packages of the files that the list names, sorted by name and version.
func bundled(list string) ([]component, error) {
	raw, err := os.ReadFile(list)
	if err != nil {
		return nil, fmt.Errorf("the list of the page (just ui-page writes it): %w", err)
	}
	var paths []string
	if err := json.Unmarshal(raw, &paths); err != nil {
		return nil, fmt.Errorf("%s: %w", list, err)
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("%s names no package: nothing was looked at", list)
	}
	packages := map[string]component{}
	for _, path := range paths {
		root, err := packageRoot(path)
		if err != nil {
			return nil, err
		}
		dir := filepath.Join(filepath.Dir(list), filepath.FromSlash(root))
		raw, err := os.ReadFile(filepath.Join(dir, "package.json"))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", root, err)
		}
		var meta struct {
			Name, Version string
			License       any
		}
		if err := json.Unmarshal(raw, &meta); err != nil {
			return nil, fmt.Errorf("%s/package.json: %w", root, err)
		}
		if meta.Name == "" || meta.Version == "" {
			return nil, fmt.Errorf("%s/package.json gives no name and version", root)
		}
		if id, ok := meta.License.(string); !ok || !slices.Contains(allowed, id) {
			return nil, fmt.Errorf("%s %s has the licence %v, which is not one of %s", meta.Name, meta.Version, meta.License, strings.Join(allowed, ", "))
		}
		key := meta.Name + " " + meta.Version
		c, ok := packages[key]
		if !ok {
			c = component{name: meta.Name, version: meta.Version, root: dir, dirs: map[string]bool{}}
			packages[key] = c
		}
		c.dirs[filepath.Join(filepath.Dir(list), filepath.FromSlash(filepath.Dir(path)))] = true
	}
	keys := make([]string, 0, len(packages))
	for key := range packages {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	components := make([]component, 0, len(keys))
	for _, key := range keys {
		components = append(components, packages[key])
	}
	return components, nil
}

// packageRoot gives the folder of the package that holds the file at path: the last node_modules and
// the name after it.
func packageRoot(path string) (string, error) {
	parts := strings.Split(path, "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] != "node_modules" {
			continue
		}
		end := i + 2
		if end <= len(parts) && strings.HasPrefix(parts[i+1], "@") {
			end++
		}
		if end < len(parts) && !slices.Contains(parts, "..") {
			return strings.Join(parts[:end], "/"), nil
		}
		break
	}
	return "", fmt.Errorf("%q is not a file of a package in node_modules", path)
}

func render(components []component) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("Third-party software in the ritueel program\n\n")
	b.WriteString("The program is statically linked. It contains code of the Go toolchain and of the modules below,\n")
	b.WriteString("each under its own licence. Their licence and NOTICE files follow, as their authors ship them.\n")
	b.WriteString("The licence of ritueel itself is in the file LICENSE.\n\n")
	if err := renderPart(&b, components); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// renderPage gives the part for the npm packages, in the form of the part for Go.
func renderPage(packages []component) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("\n\nThird-party software in the page of `ritueel app`\n\n")
	b.WriteString("The program holds the page that it shows in its window. That page contains code of the npm packages\n")
	b.WriteString("below, each under its own licence. Their licence and NOTICE files follow, as their authors ship them.\n\n")
	if err := renderPart(&b, packages); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// renderPart writes the list of the components, then their files.
func renderPart(b *bytes.Buffer, components []component) error {
	for _, c := range components {
		fmt.Fprintf(b, "  %s %s\n", c.name, c.version)
	}
	rule := strings.Repeat("=", 80)
	for _, c := range components {
		names, err := files(c)
		if err != nil {
			return err
		}
		for _, name := range names {
			text, err := os.ReadFile(filepath.Join(c.root, filepath.FromSlash(name)))
			if err != nil {
				return fmt.Errorf("%s %s: %w", c.name, c.version, err)
			}
			if len(bytes.TrimSpace(text)) == 0 {
				return fmt.Errorf("%s %s: the file %s is empty", c.name, c.version, name)
			}
			fmt.Fprintf(b, "\n%s\n%s %s: %s\n%s\n\n", rule, c.name, c.version, name, rule)
			b.Write(text)
			if text[len(text)-1] != '\n' {
				b.WriteByte('\n')
			}
		}
	}
	return nil
}

// goList lists the packages of the program as the release builds it for linux on goarch.
func goList(goarch string) ([]pkg, error) {
	cmd := exec.Command("go", "list", "-deps", "-json=ImportPath,Dir,Standard,Module", target)
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+goarch, "CGO_ENABLED=0")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}
	var pkgs []pkg
	for dec := json.NewDecoder(bytes.NewReader(out)); dec.More(); {
		var p pkg
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("go list: %w", err)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs, nil
}

func goEnv() (goroot, goversion string, err error) {
	cmd := exec.Command("go", "env", "-json", "GOROOT", "GOVERSION")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", "", fmt.Errorf("go env: %w", err)
	}
	var v struct{ GOROOT, GOVERSION string }
	if err := json.Unmarshal(out, &v); err != nil {
		return "", "", fmt.Errorf("go env: %w", err)
	}
	return v.GOROOT, v.GOVERSION, nil
}
