package weblink

import (
	"errors"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/guide"
)

func TestALinkHasItsAddress(t *testing.T) {
	for want, l := range map[string]Link{
		"https://ritueel.id/guides/openpgp-sign-releases/": {Page: "guide", Slug: "openpgp-sign-releases"},
		"https://ritueel.id/guides/openpgp-sign-git/":      {Page: "guide", Slug: "openpgp-sign-git", Place: "cards"},
		"https://ritueel.id/help#touch-late":               {Page: "help", Code: "touch-late"},
		"https://github.com/settings/keys":                 {Page: "github", Kind: "keys"},
		"https://github.com/settings/gpg/new":              {Page: "github", Kind: "gpg"},
		"https://github.com/settings/ssh/new":              {Page: "github", Kind: "ssh"},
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
	text, ok := repository(t, "docs/help.md")
	if !ok {
		t.Skip("the help page is not in this tree")
	}
	var headings []string
	for _, m := range regexp.MustCompile(`(?m)^## (\S+)$`).FindAllStringSubmatch(text, -1) {
		headings = append(headings, m[1])
	}
	slices.Sort(headings)
	if want := slices.Sorted(slices.Values(codes)); !slices.Equal(headings, want) {
		t.Errorf("the help page has %q, and the program knows %q", headings, want)
	}
}

// The screens write the same addresses as text. Both must know the same names.
func TestTheScreensKnowTheSameLinks(t *testing.T) {
	text, ok := repository(t, "ui/src/app/lib/links.ts")
	if !ok {
		t.Skip("the screens of the app are not in this tree")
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
	if got := list("HELP_CODES"); !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(codes))) {
		t.Errorf("the screens know the codes %q", got)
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
