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

// oldestBrowser is the oldest version that the window takes: the first one that the tests of this package ran with. There
// is no newest one. The start tries what the settings of the browser do, and a newer version that passes is taken.
const oldestBrowser = 159

// judgeVersion takes the answer of Browser.getVersion, such as "Chrome/159.0.8154.112", and returns the version. It
// refuses one that is too old.
func judgeVersion(product string) (version string, err error) {
	name, version, _ := strings.Cut(product, "/")
	first, _, _ := strings.Cut(version, ".")
	major, err := strconv.Atoi(first)
	if err != nil || (name != "Chrome" && name != "HeadlessChrome" && name != "Chromium") {
		return "", &browser.Refusal{Why: fmt.Sprintf("the browser does not say its version (%s)", jsonset.Escape(product))}
	}
	if major < oldestBrowser {
		return "", &browser.Refusal{Why: fmt.Sprintf("the browser has version %d, and ritueel needs version %d or a newer one", major, oldestBrowser)}
	}
	return jsonset.Escape(version), nil
}

// power is what the browser says of one power of a page: whether the page has it, and why not.
type power struct {
	Name    string `json:"feature"`
	Allowed bool   `json:"allowed"`
	Locator struct {
		Reason string `json:"blockReason"`
	} `json:"locator"`
}

// judgePowers looks for each power that the rules of a page take away ([powers]). The browser must know it by that name and
// refuse it because of the rules. Bluetooth is the exception: Chrome on Linux does not have it.
func judgePowers(all []power) error {
	for rule := range strings.SplitSeq(powers, ", ") {
		name := strings.TrimSuffix(rule, "=()")
		i := slices.IndexFunc(all, func(p power) bool { return p.Name == name })
		switch {
		case i < 0 && name == "bluetooth":
		case i < 0:
			return fmt.Errorf("it does not know the rule about %s", name)
		case all[i].Allowed:
			return fmt.Errorf("the page has the power %s", name)
		case all[i].Locator.Reason != "Header":
			return fmt.Errorf("it does not refuse %s because of the rules of the page", name)
		}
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
