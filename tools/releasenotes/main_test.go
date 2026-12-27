package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const log = `# Changelog

- A bullet under ` + "`## Unreleased`" + ` is added by a pull request.

## Unreleased

- new thing

## 1.0.0 - 2030-02-02

### Added

- the full release

` + "```\n## not a heading\n```" + `

## 1.0.0-rc.1 - 2030-01-01 (first try)

- the candidate

## 0.3.0 - 2029-03-03

<!-- nothing to
say -->

### Added

## 0.2.0

- no date

## 0.1.0 - 2029-01-01
`

func notes(t *testing.T, changelog string, args ...string) (string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "CHANGELOG.md")
	if err := os.WriteFile(path, []byte(changelog), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := run(append([]string{"--changelog", path}, args...), &out)
	return out.String(), err
}

func TestSection(t *testing.T) {
	for _, c := range []struct {
		args []string
		body string
	}{
		// The next heading ends the section; a heading inside a code block does not.
		{[]string{"--tag", "v1.0.0"}, "### Added\n\n- the full release\n\n```\n## not a heading\n```"},
		// A suffix is part of the version.
		{[]string{"--tag", "v1.0.0-rc.1"}, "- the candidate"},
		{[]string{"--unreleased"}, "- new thing"},
	} {
		got, err := notes(t, log, c.args...)
		if err != nil {
			t.Errorf("%v: %v", c.args, err)
			continue
		}
		if want := note + "\n" + c.body + "\n"; got != want {
			t.Errorf("%v:\n%q\nwant:\n%q", c.args, got, want)
		}
	}
}

func TestRefused(t *testing.T) {
	for name, c := range map[string]struct {
		changelog, tag, message string
	}{
		"missing":                    {log, "v2.0.0", "no section"},
		"another suffix":             {log, "v1.0.0-rc.2", "no section"},
		"a prefix of the version":    {log, "v1.0.0-rc", "no section"},
		"no date":                    {log, "v0.2.0", "no section"},
		"only comments, sub-heading": {log, "v0.3.0", "no text"},
		"empty, at the end":          {log, "v0.1.0", "no text"},
		"twice":                      {"## 1.0.0 - 2030-01-01\n\na\n\n## 1.0.0 - 2030-01-02\n\nb\n", "v1.0.0", "2 sections"},
		"not a tag":                  {log, "1.0.0", "is not vX.Y.Z"},
	} {
		got, err := notes(t, c.changelog, "--tag", c.tag)
		if err == nil || !strings.Contains(err.Error(), c.message) || got != "" {
			t.Errorf("%s: got %q and %v, want a failure with %q and no text", name, got, err, c.message)
		}
	}
}

func TestUnreleased(t *testing.T) {
	got, err := notes(t, "## Unreleased\n\n## 1.0.0 - 2030-01-01\n\n- a\n", "--unreleased")
	if err != nil || got != note+"\nNothing yet.\n" {
		t.Errorf("an empty Unreleased: got %q and %v", got, err)
	}
	if _, err := notes(t, "## 1.0.0 - 2030-01-01\n\n- a\n", "--unreleased"); err == nil {
		t.Error("a changelog with no Unreleased passed")
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"--unreleased", "--tag", "v1.0.0"}, {"--unreleased", "x"}} {
		if _, err := notes(t, log, args...); err == nil || err.Error() != usage {
			t.Errorf("%v: got %v, want the usage", args, err)
		}
	}
}
