package weblink

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/stophelp"
)

// helpCodes are the codes of the table of stops, sorted.
func helpCodes(t *testing.T) []string {
	t.Helper()
	var codes []string
	for _, e := range stophelp.Entries() {
		codes = append(codes, e.Code)
	}
	if len(codes) == 0 {
		t.Fatal("the table of stops has no code")
	}
	slices.Sort(codes)
	return codes
}

func TestALinkHasItsAddress(t *testing.T) {
	for want, l := range map[string]Link{
		"https://ritueel.id/guides/openpgp-sign-releases/": {Page: "guide", Slug: "openpgp-sign-releases"},
		"https://ritueel.id/guides/openpgp-sign-git/":      {Page: "guide", Slug: "openpgp-sign-git", Place: "cards"},
		"https://ritueel.id/learn/chain-private-pki/":      {Page: "learn", Slug: "chain-private-pki"},
		"https://ritueel.id/help#touch-late":               {Page: "help", Code: "touch-late"},
		"https://github.com/settings/keys":                 {Page: "github", Kind: "keys"},
		"https://github.com/settings/gpg/new":              {Page: "github", Kind: "gpg"},
		"https://github.com/settings/ssh/new":              {Page: "github", Kind: "ssh"},
		"https://ritueel.id/tested#another-card":           {Page: "another-card"},
	} {
		if got, err := Address(l); got != want || err != nil {
			t.Errorf("%+v gave %q, %v", l, got, err)
		}
	}
}

func TestANameThatIsOnNoListHasNoAddress(t *testing.T) {
	for _, l := range []Link{
		{}, {Page: "guide"}, {Page: "help"}, {Page: "github"},
		{Page: "https://example.com/"}, {Page: "guide", Slug: "https://example.com/"},
		{Page: "guide", Slug: "../help"}, {Page: "guide", Slug: "openpgp-sign-git?key=1234"},
		{Page: "guide", Slug: "openpgp-sign-git", Place: "1234"},
		{Page: "guide", Slug: "openpgp-sign-git", Code: "touch-late"},
		{Page: "guide", Slug: "main-keys-on-cards"}, // A file of the repository, without a page.
		{Page: "learn"}, {Page: "learn", Slug: "openpgp-sign-git"}, {Page: "learn", Slug: "chain-private-pki", Code: "x"},
		{Page: "help", Code: "1234"}, {Page: "help", Code: "touch-late", Slug: "x"},
		{Page: "github", Kind: "settings/keys"}, {Page: "github", Kind: "keys", Place: "cards"},
	} {
		if got, err := Address(l); got != "" || !errors.Is(err, ErrUnknown) {
			t.Errorf("%+v gave %q, %v", l, got, err)
		}
	}
}

// repository reads a file of the repository. ok is false when it is not there.
func repository(t *testing.T, name string) (text string, ok bool) {
	t.Helper()
	data, err := os.ReadFile("../../" + name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data), true
}

func TestEachGuideIsAPageOfTheSite(t *testing.T) {
	text, ok := repository(t, "site/published.txt")
	if !ok {
		t.Fatal("the list of the published pages is not there")
	}
	published := strings.Split(text, "\n")
	for _, slug := range guides {
		if !slices.Contains(published, "guides/"+slug+".md") {
			t.Errorf("the site has no page for the guide %s", slug)
		}
	}
	// A guide of a goal can be linked from the day on which it is a page.
	looked := 0
	for _, g := range guide.Goals() {
		slug, isGuide := strings.CutPrefix(g.Guide, "guides/")
		if !isGuide {
			continue
		}
		looked++
		if slices.Contains(published, g.Guide+".md") && !slices.Contains(guides, slug) {
			t.Errorf("the guide %s of the goal %s is a page now: add it to the list", slug, g.ID)
		}
	}
	if looked == 0 {
		t.Error("no goal has a guide, so this test looks at nothing")
	}
}

func TestEachHelpCodeIsAHeadingOfTheHelpPage(t *testing.T) {
	for _, code := range helpCodes(t) {
		if got, err := Address(Link{Page: "help", Code: code}); got != site+"help#"+code || err != nil {
			t.Errorf("the code %s gave %q, %v", code, got, err)
		}
	}
	text, ok := repository(t, "docs/help.md")
	if !ok {
		t.Fatal("the help page is not there")
	}
	var headings []string
	for _, m := range regexp.MustCompile(`(?m)^## (\S+)$`).FindAllStringSubmatch(text, -1) {
		headings = append(headings, m[1])
	}
	slices.Sort(headings)
	if want := helpCodes(t); !slices.Equal(headings, want) {
		t.Errorf("the help page has %q, and the program knows %q", headings, want)
	}
}

// noScreensOfTheApp fails when the screens have something that [TestTheScreensKnowTheSameLinks] has to compare, in another
// place than the one that it reads.
func noScreensOfTheApp(t *testing.T) {
	t.Helper()
	own := regexp.MustCompile(`HELP_CODES|page:\s*'help'`)
	looked := 0
	err := filepath.WalkDir("../../ui/src", func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && d.Name() == "app" && filepath.Dir(path) == filepath.Clean("../../ui/src"):
			t.Error("ui/src/app is there, and ui/src/app/lib/links.ts is not: point this test at the list of the screens")
			return fs.SkipDir
		case d.IsDir():
			return nil
		}
		text, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		looked++
		if own.Match(text) {
			t.Errorf("%s has help codes, and this test does not compare them", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if looked == 0 {
		t.Error("ui/src has no file, so this test looks at nothing")
	}
}

// The screens write the same addresses as text. Both must know the same names.
func TestTheScreensKnowTheSameLinks(t *testing.T) {
	text, ok := repository(t, "ui/src/app/lib/links.ts")
	if !ok {
		// Not a skip: screens without that file must have no screens of the app and no list or help link of their own.
		noScreensOfTheApp(t)
		return
	}
	list := func(name string) []string {
		t.Helper()
		m := regexp.MustCompile(`(?s)const ` + name + `\b[^=]*= [\[{](.*?)[\]}]`).FindStringSubmatch(text)
		if m == nil {
			t.Fatalf("links.ts has no %s in the form that this test reads", name)
		}
		var out []string
		for _, w := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(m[1], -1) {
			out = append(out, w[1])
		}
		return out
	}
	if got, want := slices.Sorted(slices.Values(list("HELP_CODES"))), helpCodes(t); !slices.Equal(got, want) {
		t.Errorf("the screens know the codes %q, and the program knows %q", got, want)
	}
	for _, slug := range list("GUIDES_ONLINE") {
		if !slices.Contains(guides, slug) {
			t.Errorf("the screens link the guide %s, and the program does not know it", slug)
		}
	}
	var paths []string
	for _, path := range settings {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	if got := slices.Sorted(slices.Values(list("GITHUB"))); !slices.Equal(got, paths) {
		t.Errorf("the screens know %q at GitHub", got)
	}
}
