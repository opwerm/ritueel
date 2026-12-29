package window

import (
	"bytes"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/window/browser"
	"ritueel.id/ritueel/internal/window/question"
)

// webRTCRule is the flag that lets WebRTC send nothing past a proxy, and there is no proxy.
const webRTCRule = "--webrtc-ip-handling-policy=disable_non_proxied_udp"

// flag replaces a part of a flag. It fails the test when no flag has that part.
func flag(t *testing.T, old, new string) func([]string) []string {
	return func(all []string) []string {
		out := slices.Clone(all)
		for i := range out {
			out[i] = strings.ReplaceAll(out[i], old, new)
		}
		if slices.Equal(all, out) {
			t.Errorf("no flag has %q", old)
		}
		return slices.DeleteFunc(out, func(f string) bool { return f == "" })
	}
}

// header replaces a part of the headers that the pages of one origin get.
func header(origin, old, new string) func(request, answer) answer {
	return func(r request, a answer) answer {
		if !strings.HasPrefix(r.address, origin+"/") {
			return a
		}
		a.headers = slices.Clone(a.headers)
		for i, h := range a.headers {
			a.headers[i][1] = strings.ReplaceAll(h[1], old, new)
		}
		return a
	}
}

// script replaces a part of the script of the question page.
func script(t *testing.T, old, new string) func(request, answer) answer {
	return func(r request, a answer) answer {
		if r.address != question.Origin+"/page.js" {
			return a
		}
		if !bytes.Contains(a.body, []byte(old)) {
			t.Errorf("the script of the question page does not have %q", old)
		}
		a.body = bytes.ReplaceAll(a.body, []byte(old), []byte(new))
		return a
	}
}

// Each check must notice when the thing that it looks for is missing. Otherwise it would pass a newer browser that ignores
// a setting.
func TestABrowserWithoutASettingIsRefused(t *testing.T) {
	t.Parallel()
	binary := installed(t)
	for name, c := range map[string]struct {
		how  trial
		says []string
	}{
		// Everything else still leads nowhere, so nothing of these browsers reaches a network.
		"an address in numbers is reached": {
			trial{flags: flag(t, "MAP * ~NOTFOUND", "MAP * ~NOTFOUND,EXCLUDE 127.0.0.1")},
			[]string{"the way to the network", "http://127.0.0.1/"},
		},
		"a name is reached": {
			trial{flags: flag(t, "MAP * ~NOTFOUND", "MAP * ~NOTFOUND,EXCLUDE localhost")},
			[]string{"the way to the network", "http://localhost/"},
		},
		"WebRTC without a rule": {
			trial{flags: flag(t, webRTCRule, "")},
			[]string{"WebRTC", "past ritueel"},
		},
		"WebRTC with the rule for the public address": {
			trial{flags: flag(t, webRTCRule, "--webrtc-ip-handling-policy=default_public_interface_only")},
			[]string{"WebRTC", "past ritueel"},
		},
		"WebRTC with the rule for the public and private address": {
			trial{flags: flag(t, webRTCRule, "--webrtc-ip-handling-policy=default_public_and_private_interfaces")},
			[]string{"WebRTC", "past ritueel"},
		},
		"a page that was left lives on": {
			trial{flags: flag(t, "BackForwardCache,", "")},
			[]string{"the page cache", "lives on"},
		},
		"two origins share a process": {
			trial{flags: flag(t, "--site-per-process", "--disable-site-isolation-trials")},
			[]string{"the separate processes", "share one process"},
		},
		"a window above the others": {
			trial{flags: func(all []string) []string {
				return flag(t, ",DocumentPictureInPictureAPI", "")(flag(t, "--disable-blink-features=DocumentPictureInPictureAPI", "")(all))
			}},
			[]string{"the app page", "above the others"},
		},
		"the whole screen": {
			trial{change: header(AppOrigin, "fullscreen=(), ", "")},
			[]string{"the app page", "the whole screen"},
		},
		"another window": {
			trial{change: header(AppOrigin, "sandbox allow-scripts", "sandbox allow-popups allow-scripts")},
			[]string{"the app page", "another window"},
		},
		"the clipboard on the app page": {
			trial{change: header(AppOrigin, "clipboard-write=(), ", "")},
			[]string{"the app page", "clipboard-write"},
		},
		"the clipboard on the question page": {
			trial{change: header(question.Origin, "clipboard-read=(), ", "")},
			[]string{"the question page", "clipboard-read"},
		},
		"another name for the origin": {
			trial{change: header(question.Origin, " allow-same-origin", "")},
			[]string{"the question page", "as the origin of a page of " + question.Origin},
		},
		"two characters in one message": {
			trial{change: script(t, "send('add', hex(characters.join('')))", "send('add', hex(characters.join('') + 'a'))")},
			[]string{"the question page", "one by one"},
		},
		"a field that keeps the text": {
			trial{change: script(t, "field.value = 'x'.repeat(count)", "field.value = 'x'.repeat(count - 1) + 'T'")},
			[]string{"the question page", "keeps what is typed"},
		},
		"a page that does not come from ritueel": {
			trial{change: func(r request, a answer) answer {
				if r.address == AppOrigin+"/check.js" {
					a.code, a.body = 404, nil
				}
				return a
			}},
			[]string{"the app page", "script"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if strings.HasPrefix(name, "WebRTC") && !hasRoute() {
				t.Skip("without a network WebRTC does not try to send")
			}
			w, err := played(t.Context(), t, binary, c.how)
			if err == nil {
				_ = w.Close()
				t.Fatal("the window opened")
			}
			var refusal *browser.Refusal
			if !errors.As(err, &refusal) {
				t.Fatalf("this is no refusal: %v", err)
			}
			for _, want := range append(c.says, "version 1", "command line") {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal does not say %q: %v", want, err)
				}
			}
		})
	}
}

// The window is on the screen while ritueel types its test text. One key of a person in between is no reason for a no.
func TestAKeyOfAPersonDuringTheCheckDoesNotRefuseTheBrowser(t *testing.T) {
	t.Parallel()
	first := true
	doubled := script(t, "send('add', hex(characters.join('')))", "send('add', hex(characters.join(''))); send('add', '7a')")
	w, err := played(t.Context(), t, installed(t), trial{change: func(r request, a answer) answer {
		if first && r.address == question.Origin+"/page.js" {
			first = false
			return doubled(r, a)
		}
		return a
	}})
	if err != nil {
		t.Fatal(err)
	}
	if first {
		t.Error("the question page was not tried")
	}
	if err := w.Close(); err != nil {
		t.Error(err)
	}
}

// The log of this test says what the start costs.
func TestTheStartTriesTheBrowserAndLeavesNothingOfIt(t *testing.T) {
	binary := installed(t)
	for range 3 {
		var mu sync.Mutex
		took := map[string]time.Duration{}
		begin := time.Now()
		w, err := played(t.Context(), t, binary, trial{lap: func(what string, d time.Duration) {
			mu.Lock()
			defer mu.Unlock()
			took[what] = d
		}})
		all := time.Since(begin)
		if err != nil {
			t.Fatal(err)
		}
		k := &kit{t: t, Window: w}
		k.onApp()
		var version struct{ Product string }
		k.call("", "Browser.getVersion", nil, &version)
		t.Logf("the start took %d ms with %s", all.Milliseconds(), version.Product)
		for _, what := range []string{
			"the way to the network", "the app page", "WebRTC", "the separate processes", "the page cache", "the question page",
			"the extensions", "the policies of this computer",
		} {
			d, ok := took[what]
			if !ok {
				t.Errorf("the check of %s did not run", what)
			}
			t.Logf("  %4d ms  %s", d.Milliseconds(), what)
		}
		if got := k.eval(`history.length + ' ' + location.href`); got != "1 "+AppOrigin+"/" {
			t.Errorf("the history of the window is %q", got)
		}
		if w.probing() != nil || w.appPlace() != AppOrigin+"/" {
			t.Errorf("the checks still hold the window, or the place of the app page is %s", w.appPlace())
		}
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	}
}

// The program opens no port, so only a test can listen for the packets of WebRTC. The browser without the setting shows that
// the listener would hear one.
func TestWebRTCSendsNoPacket(t *testing.T) {
	t.Parallel()
	binary := installed(t)
	if !hasRoute() {
		t.Skip("without a network WebRTC does not try to send")
	}
	for name, c := range map[string]struct {
		flags func([]string) []string
		sends bool
	}{
		"with the setting":    {nil, false},
		"without the setting": {flag(t, webRTCRule, ""), true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			w, err := played(t.Context(), t, binary, trial{flags: c.flags, port: conn.LocalAddr().(*net.UDPAddr).Port})
			if err == nil {
				defer func() { _ = w.Close() }()
			}
			if (err != nil) != c.sends {
				t.Fatalf("the start ended with: %v", err)
			}
			if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			_, _, err = conn.ReadFrom(make([]byte, 1500))
			if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
			if heard := err == nil; heard != c.sends {
				t.Errorf("a packet came: %t", heard)
			}
		})
	}
}
