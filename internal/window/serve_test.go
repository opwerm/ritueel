package window

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"atoom.id/common/harden"

	"ritueel.id/ritueel/internal/window/browser"
	"ritueel.id/ritueel/internal/window/question"
)

// closedScreen shows nothing: the desk of these tests has no open question.
type closedScreen struct{}

func (closedScreen) Safe(context.Context) error { return nil }
func (closedScreen) Show(context.Context) error { return nil }
func (closedScreen) Leave()                     {}

func TestTheServerAnswersOnlyItsTwoOrigins(t *testing.T) {
	desk, err := question.NewDesk(closedScreen{})
	if errors.Is(err, harden.ErrUnsupported) {
		t.Skip("this system has no locked memory for a secret")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer desk.Close()
	b := newBoard("home")
	place := func() string { return AppOrigin + "/#/roots" }
	s := server{desk: desk, place: place, talk: newTalk(t.Context(), b, desk.Open), app: fstest.MapFS{
		"index.html":    {Data: []byte("app")},
		"assets/a.js":   {Data: []byte("script")},
		"assets/a.wasm": {Data: []byte("other")},
	}}
	const app, ask = AppOrigin, question.Origin
	for _, c := range []struct {
		r    request
		code int // 0 is refused
	}{
		{request{address: app + "/", method: "GET", page: true}, 200},
		{request{address: app + "/index.html?x=1", method: "GET", page: true}, 200},
		{request{address: app + "/assets/a.js", method: "GET"}, 200},
		{request{address: app + "/assets/a.wasm", method: "GET"}, 404},
		{request{address: app + "/assets/", method: "GET"}, 404},
		{request{address: app + "/../go.mod", method: "GET"}, 404},
		{request{address: app + "/%2e%2e/%2e%2e/a.js", method: "GET"}, 404},
		{request{address: app + "/index.html", method: "POST"}, 405},
		{message("/view?after=0", ""), 200},
		{message("/act", `{"do":"start"}`), 202},
		{message("/preview", `{"do":"start"}`), 200},
		{message("/act", `{"do":"start","yes":true}`), 400},
		{message("/act/", `{"do":"start"}`), 405},
		{message("/step", `{"step":"make-root"}`), 405},
		{request{address: app + "/act", method: "POST", body: `{"do":"start"}`, page: true, origin: app, kind: jsonKind}, 403},
		{request{address: app + "/view?after=0", method: "GET", page: true}, 403},
		{request{address: ask + "/act", method: "POST", body: `{"do":"start"}`, script: true, origin: app, kind: jsonKind}, 403},
		{request{address: ask + "/", method: "GET", page: true}, 303}, // No question is open.
		{request{address: ask + "/other.js", method: "GET"}, 404},
		{request{address: ask + "/", method: "GET"}, 403},
		{request{address: ask + "/page.js", method: "GET"}, 200},
		{request{address: ask + "/page.js", method: "GET", page: true}, 403},
		{request{address: ask + "/", method: "POST", page: true}, 403},
		{request{address: "http://ritueel.invalid/", method: "GET", page: true}, 0},
		{request{address: "https://ritueel.invalid:444/", method: "GET", page: true}, 0},
		{request{address: "https://x@ritueel.invalid/", method: "GET", page: true}, 0},
		{request{address: "https://example.com/", method: "GET", page: true}, 0},
		{request{address: "file:///etc/hosts", method: "GET", page: true}, 0},
	} {
		a, ok := s.serve(c.r)
		if ok != (c.code != 0) || a.code != c.code {
			t.Errorf("%+v gave %d, %v, want %d", c.r, a.code, ok, c.code)
		}
		headers := map[string]string{}
		for _, h := range a.headers {
			headers[h[0]] = h[1]
		}
		if policy := headers["Content-Security-Policy"]; ok && !strings.HasPrefix(policy, "default-src 'none'; script-src 'self'; ") {
			t.Errorf("%+v has the policy %q", c.r, policy)
		}
		for _, power := range []string{
			"clipboard-read", "clipboard-write", "fullscreen", "picture-in-picture", "display-capture", "camera", "microphone",
			"usb", "hid", "serial", "bluetooth",
		} {
			if ok && !slices.Contains(strings.Split(headers["Permissions-Policy"], ", "), power+"=()") {
				t.Errorf("%+v leaves the page the power %s", c.r, power)
			}
		}
		if to := headers["Location"]; (c.code == 303) != (to == place()) {
			t.Errorf("%+v leads to %q", c.r, to)
		}
	}
	if got := b.taken(); got != "start" {
		t.Errorf("the program took %q", got)
	}
	// While the checks of the start run there is no program.
	s.talk = nil
	if a, ok := s.serve(message("/view?after=0", "")); !ok || a.code != 409 {
		t.Errorf("a message during the checks gave %d, %v", a.code, ok)
	}
}

func TestThePowersOfAPageAreJudged(t *testing.T) {
	good := func() []power {
		all := []power{{Name: "geolocation", Allowed: true}}
		for rule := range strings.SplitSeq(powers, ", ") {
			if name := strings.TrimSuffix(rule, "=()"); name != "bluetooth" { // As Chrome on Linux answers.
				p := power{Name: name}
				p.Locator.Reason = "Header"
				all = append(all, p)
			}
		}
		return all
	}
	if len(good()) != 11 {
		t.Fatalf("the powers are %+v", good())
	}
	if err := judgePowers(good()); err != nil {
		t.Error(err)
	}
	for says, change := range map[string]func([]power) []power{
		"does not know the rule about clipboard-read": func(all []power) []power { return slices.Delete(all, 1, 2) },
		"has the power clipboard-write":               func(all []power) []power { all[2].Allowed = true; return all },
		"refuse fullscreen because of the rules":      func(all []power) []power { all[3].Locator.Reason = "IframeAttribute"; return all },
		"does not know the rule":                      func([]power) []power { return nil },
	} {
		if err := judgePowers(change(good())); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", says, err)
		}
	}
}

func TestTheChecksOfTheStart(t *testing.T) {
	const binary = "/opt/google/chrome/chrome"
	version := func(product string) error {
		_, err := judgeVersion(product)
		return err
	}
	const builtIn = `{"id":"mhj","name":"PDF","location":"COMPONENT","path":"/opt/google/chrome/resources/pdf"}`
	for _, c := range []struct {
		name string
		err  error
		says string // empty when the check passes
	}{
		{"the oldest version", version("Chrome/159.0.8154.112"), ""},
		{"Chromium", version("Chromium/159.0.1.2"), ""},
		{"an old version", version("Chrome/158.0.1.2"), "version 158, and ritueel needs version 159 or a newer one"},
		{"a newer version", version("Chrome/171.0.1.2"), ""},
		{"another program", version("Firefox/159.0"), "its version"},
		{"no version", version(""), "its version"},

		{"no extension", judgeExtensions(`[]`, binary), ""},
		{"a part of the browser", judgeExtensions(`[`+builtIn+`]`, binary), ""},
		{"an extension of a policy", judgeExtensions(`[`+builtIn+`,{"id":"abc","name":"Watcher","location":"EXTERNAL_POLICY_DOWNLOAD","path":"/run/x"}]`, binary), "Watcher (abc)"},
		{"one that says it is a part", judgeExtensions(`[{"id":"abc","name":"Watcher","location":"COMPONENT","path":"/home/user/x"}]`, binary), "Watcher"},
		{"one that steps out of the folder", judgeExtensions(`[{"id":"abc","name":"Watcher","location":"COMPONENT","path":"/opt/google/chrome/../../../tmp/x"}]`, binary), "Watcher"},
		{"no list", judgeExtensions(`Not found`, binary), "which extensions"},

		{"no policy", judgePolicies(`{"policyGroups":{"chrome":{"policies":{}},"precedence":{"policies":{}}}}`), ""},
		{"a policy", judgePolicies(`{"policyGroups":{"chrome":{"policies":{"ProxyMode":{"value":"direct"}}}}}`), "ProxyMode"},
		{"many policies", judgePolicies(`{"policyGroups":{"chrome":{"policies":{"A":1,"B":1,"C":1,"D":1}},"extensionInstall":{"policies":{"E":1,"F":1,"G":1}}}}`), "A, B, C, D, E and 2 more"},
		{"no answer", judgePolicies(`{}`), "which policies"},
		{"an answer of another form", judgePolicies(`{"policyGroups":{"chrome":{}}}`), "which policies"},
	} {
		if c.says == "" {
			if c.err != nil {
				t.Errorf("%s: %v", c.name, c.err)
			}
			continue
		}
		var refusal *browser.Refusal
		if !errors.As(c.err, &refusal) || !strings.Contains(c.err.Error(), c.says) || !strings.Contains(c.err.Error(), "command line") {
			t.Errorf("%s: %v", c.name, c.err)
		}
	}
}
