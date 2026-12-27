// Command licenses writes the file THIRD_PARTY_LICENSES: the licence and NOTICE texts of the Go
// toolchain (its standard library and runtime are part of every binary) and of every module that is
// really linked into ./cmd/ritueel, for linux/amd64 and linux/arm64 together. GoReleaser runs it
// before a release build and before a snapshot (.goreleaser.yaml), and the file goes into each
// archive. It is not kept in git. It uses only the standard library.
//
// The texts are the files as they are in the module cache and in GOROOT. For each module that is its
// root folder and every folder between the root and a linked package, so that code with its own
// licence inside a module brings it too. It fails when a linked module has no licence file.
//
// The same modules, texts and Go version give the same bytes: no path, time or host name is written.
//
// Usage, in the module's folder: licenses --out FILE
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

const usage = "usage: licenses --out FILE"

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
	if err := fs.Parse(args); err != nil || *out == "" || fs.NArg() != 0 {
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
			if e.IsDir() || strings.HasSuffix(name, ".go") || !licence && !noticeName.MatchString(name) {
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

func render(components []component) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("Third-party software in the ritueel program\n\n")
	b.WriteString("The program is statically linked. It contains code of the Go toolchain and of the modules below,\n")
	b.WriteString("each under its own licence. Their licence and NOTICE files follow, as their authors ship them.\n")
	b.WriteString("The licence of ritueel itself is in the file LICENSE.\n\n")
	for _, c := range components {
		fmt.Fprintf(&b, "  %s %s\n", c.name, c.version)
	}
	rule := strings.Repeat("=", 80)
	for _, c := range components {
		names, err := files(c)
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			text, err := os.ReadFile(filepath.Join(c.root, filepath.FromSlash(name)))
			if err != nil {
				return nil, fmt.Errorf("%s %s: %w", c.name, c.version, err)
			}
			if len(bytes.TrimSpace(text)) == 0 {
				return nil, fmt.Errorf("%s %s: the file %s is empty", c.name, c.version, name)
			}
			fmt.Fprintf(&b, "\n%s\n%s %s: %s\n%s\n\n", rule, c.name, c.version, name, rule)
			b.Write(text)
			if text[len(text)-1] != '\n' {
				b.WriteByte('\n')
			}
		}
	}
	return b.Bytes(), nil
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
