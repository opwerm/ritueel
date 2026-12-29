package window

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/window/browser"
)

// The versions of the browser that the window takes. The tests of this package ran with each of them. A newer browser can
// do something else with the settings that keep it off the network and forget its pages, and no check of the start would see
// that. The next step is such a check, of what the settings do: that a name leads nowhere, that WebRTC sends nothing, that a
// page that was left does not live on. It would let newer versions in.
//
// The tests run with a newer browser too. When they pass with it, newestBrowser can be raised.
const (
	oldestBrowser = 159
	newestBrowser = 159
)

// tested names a range of versions.
func tested(oldest, newest int) string {
	if oldest == newest {
		return fmt.Sprintf("version %d", oldest)
	}
	return fmt.Sprintf("the versions %d to %d", oldest, newest)
}

// majorOf takes the answer of Browser.getVersion, such as "Chrome/159.0.8154.112", and returns the first number of the
// version.
func majorOf(product string) (int, error) {
	name, version, _ := strings.Cut(product, "/")
	first, _, _ := strings.Cut(version, ".")
	major, err := strconv.Atoi(first)
	if err != nil || (name != "Chrome" && name != "HeadlessChrome" && name != "Chromium") {
		return 0, &browser.Refusal{Why: fmt.Sprintf("the browser does not say its version (%s)", jsonset.Escape(product))}
	}
	return major, nil
}

// judgeVersion refuses a version that was not tested. newer lets a later one in, for the tests.
func judgeVersion(product string, newer bool) error {
	major, err := majorOf(product)
	if err != nil {
		return err
	}
	if major < oldestBrowser || major > newestBrowser && !newer {
		return &browser.Refusal{Why: fmt.Sprintf("the browser has version %d, and this ritueel was tested with %s only", major, tested(oldestBrowser, newestBrowser))}
	}
	return nil
}

// extension is what the page chrome://extensions-internals says of one extension.
type extension struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Location string `json:"location"`
	Path     string `json:"path"`
}

// judgeExtensions takes the text of that page. Every extension must be a part of the browser: its place is COMPONENT, and
// its files are in the folder of the program, which belongs to root.
func judgeExtensions(text, binary string) error {
	var all []extension
	if err := json.Unmarshal([]byte(text), &all); err != nil {
		return &browser.Refusal{Why: "the browser does not say which extensions it has"}
	}
	inside := filepath.Dir(binary) + "/"
	for _, e := range all {
		if e.Location != "COMPONENT" || filepath.Clean(e.Path) != e.Path || !strings.HasPrefix(e.Path, inside) {
			return &browser.Refusal{Why: fmt.Sprintf("the browser has an extension that is not a part of it: %s (%s)", jsonset.Escape(e.Name), jsonset.Escape(e.ID))}
		}
	}
	return nil
}

// judgePolicies takes the values that the page chrome://policy gets. No policy may be active.
func judgePolicies(text string) error {
	var answer struct {
		Groups map[string]struct {
			Policies map[string]json.RawMessage `json:"policies"`
		} `json:"policyGroups"`
	}
	if err := json.Unmarshal([]byte(text), &answer); err != nil {
		return &browser.Refusal{Why: "the browser does not say which policies are active"}
	}
	if known, ok := answer.Groups["chrome"]; !ok || known.Policies == nil {
		return &browser.Refusal{Why: "the browser does not say which policies are active"}
	}
	var names []string
	for _, g := range answer.Groups {
		for name := range g.Policies {
			names = append(names, jsonset.Escape(name))
		}
	}
	if len(names) == 0 {
		return nil
	}
	slices.Sort(names)
	more := ""
	if len(names) > 5 {
		more = fmt.Sprintf(" and %d more", len(names)-5)
		names = names[:5]
	}
	return &browser.Refusal{Why: "this computer sets policies for the browser, which can change what the window does: " + strings.Join(names, ", ") + more}
}
