// Command releasenotes writes the text of a release page: the section of CHANGELOG.md for the
// version of the tag, under a note that the files are not signed. It uses only the standard library.
//
// The heading of a release is `## X.Y.Z - YYYY-MM-DD` (the version of the tag without its `v`, and
// the date), and may carry more words after the date. The section ends at the next `## ` heading.
// With --tag it fails when there is no such section, more than one, or one without text. With
// --unreleased, for the snapshot, it takes the section `## Unreleased`, which must be there and may
// be empty: it is empty in the commit of a release.
//
// Usage: releasenotes [--changelog FILE] (--tag vX.Y.Z[-suffix] | --unreleased)
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

const usage = "usage: releasenotes [--changelog FILE] (--tag vX.Y.Z[-suffix] | --unreleased)"

// note is the first paragraph of every release text.
const note = "**These files are not signed.** `SHA256SUMS` lists digests and proves nothing about who made " +
	"the files. Pin the SHA-256 digest of the archive you use.\n"

var tagForm = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$`)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "releasenotes:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("releasenotes", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	changelog := fs.String("changelog", "CHANGELOG.md", "the changelog")
	tag := fs.String("tag", "", "the tag of the release")
	unreleased := fs.Bool("unreleased", false, "take the section Unreleased")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || (*tag == "") != *unreleased {
		return errors.New(usage)
	}
	text, err := os.ReadFile(*changelog)
	if err != nil {
		return err
	}
	var body string
	if *unreleased {
		body, err = section(string(text), regexp.MustCompile(`^## Unreleased$`), "## Unreleased")
		if body == "" {
			body = "Nothing yet."
		}
	} else {
		if !tagForm.MatchString(*tag) {
			return fmt.Errorf("%q is not vX.Y.Z or vX.Y.Z-suffix", *tag)
		}
		version := strings.TrimPrefix(*tag, "v")
		want := "## " + version + " - YYYY-MM-DD"
		heading := regexp.MustCompile(`^## ` + regexp.QuoteMeta(version) + ` - [0-9]{4}-[0-9]{2}-[0-9]{2}( .*)?$`)
		body, err = section(string(text), heading, want)
		if err == nil && body == "" {
			err = fmt.Errorf("the section `%s` has no text", want)
		}
	}
	if err != nil {
		return fmt.Errorf("%s: %w", *changelog, err)
	}
	_, err = fmt.Fprintf(stdout, "%s\n%s\n", note, body)
	return err
}

// section gives the text under the one heading that matches, without blank lines around it. Lines in
// a fenced code block are text, not headings. A section of sub-headings and comments only has no text.
func section(changelog string, heading *regexp.Regexp, want string) (string, error) {
	var body []string
	found, inside, fenced, hasText, comment := 0, false, false, false, false
	for _, line := range strings.Split(changelog, "\n") {
		line = strings.TrimRight(line, " \t\r")
		if !fenced && strings.HasPrefix(line, "## ") {
			inside = heading.MatchString(line)
			if inside {
				found++
			}
			continue
		}
		if strings.HasPrefix(strings.TrimLeft(line, " "), "```") {
			fenced = !fenced
		}
		if !inside {
			continue
		}
		body = append(body, line)
		trimmed := strings.TrimSpace(line)
		switch {
		case comment:
			comment = !strings.Contains(trimmed, "-->")
		case strings.HasPrefix(trimmed, "<!--"):
			comment = !strings.Contains(trimmed, "-->")
		case trimmed != "" && !strings.HasPrefix(trimmed, "###"):
			hasText = true
		}
	}
	switch {
	case found == 0:
		return "", fmt.Errorf("no section `%s`", want)
	case found > 1:
		return "", fmt.Errorf("%d sections `%s`", found, want)
	case !hasText:
		return "", nil
	}
	return strings.Trim(strings.Join(body, "\n"), "\n"), nil
}
