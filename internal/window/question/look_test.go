package question

import (
	_ "embed" // The colours and the type of the app.
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"regexp"
	"strings"
	"testing"
)

//go:embed look.json
var lookText []byte

// look is look.json: the values that the page has in common with the theme of the app, under the names of the theme.
type look struct {
	Light, Dark, Type map[string]string
}

func readLook(t *testing.T) look {
	t.Helper()
	var l look
	if err := json.Unmarshal(lookText, &l); err != nil {
		t.Fatal(err)
	}
	return l
}

// variables are the names of the same values in page.css.
var variables = map[string]string{
	"--ground": "background.default", "--paper": "background.paper", "--sunk": "sunk", "--ink": "text.primary", "--dim": "text.secondary",
	"--line": "divider", "--rule": "rule", "--pen": "primary.main", "--on-pen": "primary.contrastText", "--crit": "error.main",
	"--serif": "face.serif", "--mono": "face.mono", "--small": "textSize.small", "--body": "textSize.body", "--lead": "textSize.lead",
	"--heading": "typography.h1.fontSize", "--ring": "ring.width", "--ring-offset": "ring.offset", "--ring-radius": "ring.radius",
}

func TestThePageHasTheColoursAndTheTypeOfTheLook(t *testing.T) {
	l := readLook(t)
	blocks := regexp.MustCompile(`(?s):root \{(.*?)\}`).FindAllStringSubmatch(string(style), -1)
	if len(blocks) != 2 {
		t.Fatalf("page.css has %d blocks of variables, want one for the day and one for the night", len(blocks))
	}
	day := maps.Clone(l.Light)
	maps.Copy(day, l.Type)
	for i, want := range []map[string]string{day, l.Dark} {
		got := map[string]string{}
		for _, m := range regexp.MustCompile(`(--[a-z-]+): ([^;]+);`).FindAllStringSubmatch(blocks[i][1], -1) {
			got[variables[m[1]]] = m[2]
		}
		if !maps.Equal(got, want) {
			t.Errorf("block %d of page.css is %v, and look.json has %v", i+1, got, want)
		}
	}
	if rest := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b`).FindAllString(regexp.MustCompile(`(?s):root \{.*?\}`).ReplaceAllString(string(style), ""), -1); len(rest) > 0 {
		t.Errorf("page.css has colours of its own: %v", rest)
	}
}

// themeFile is the theme of the app. The test skips where the app is not there yet.
const themeFile = "../../../ui/src/app/theme.ts"

func TestTheLookIsThatOfTheApp(t *testing.T) {
	theme, err := os.ReadFile(themeFile)
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("the theme of the app is not in this tree")
	}
	if err != nil {
		t.Fatal(err)
	}
	l := readLook(t)
	before, rest, _ := strings.Cut(string(theme), "colorSchemes: {")
	light, rest, _ := strings.Cut(rest, "\n    dark: {")
	dark, after, found := strings.Cut(rest, "\n  face: {")
	if !found {
		t.Fatal("the theme of the app has another form than this test reads")
	}
	general := before + "\n  face: {" + after // The sizes of the text stand before the colours.
	for part, want := range map[string]map[string]string{light: l.Light, dark: l.Dark, general: l.Type} {
		for name, value := range want {
			if got := inTheme(part, name); got != value {
				t.Errorf("%s is %q in the app and %q on the question page", name, got, value)
			}
		}
	}
}

// inTheme finds a value in a part of theme.ts, such as "primary.main" in "primary: { main: '#23476a' }".
func inTheme(part, name string) string {
	path := strings.Split(name, ".")
	last := len(path) - 1
	pattern := `\b` + path[last] + `: (?:'([^']*)'|"([^"]*)")`
	if last > 0 {
		pattern = `\b` + path[last-1] + `(?::| =) \{[^}]*?` + pattern
	}
	m := regexp.MustCompile(pattern).FindStringSubmatch(part)
	if m == nil {
		return ""
	}
	// The app can make the heading smaller inside a goal: var(--h1, ...).
	if inner, ok := strings.CutPrefix(m[1], "var(--h1, "); ok {
		return strings.TrimSuffix(inner, ")")
	}
	return m[1] + m[2]
}
