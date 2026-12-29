package window

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/window/browser"
	"ritueel.id/ritueel/internal/window/question"
)

// strangerEnv makes the test binary the second process of [TestAnotherProcessCannotOpenTheChannel].
const strangerEnv = "RITUEEL_TEST_STRANGER"

func TestMain(m *testing.M) {
	if files := os.Getenv(strangerEnv); files != "" {
		for _, name := range strings.Split(files, ",") {
			f, err := os.OpenFile(name, os.O_RDWR|syscall.O_NONBLOCK, 0)
			if err == nil {
				_ = f.Close()
				fmt.Println("opened")
				continue
			}
			fmt.Println("refused")
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestTheAppPageCanOnlyAskForAStep(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()

	if got := k.eval(`fetch('/step', {method: 'POST', body: JSON.stringify({step: 'make-root'})}).then(r => r.status)`); got != "202" {
		t.Errorf("the step was answered with %s", got)
	}
	if got := k.eval(`fetch('/step', {method: 'POST', body: JSON.stringify({step: 'make-root'})}).then(r => r.status)`); got != "409" {
		t.Errorf("a second step beside the first was answered with %s", got)
	}
	if got := <-k.Steps(); got != "make-root" {
		t.Errorf("the step is %q", got)
	}

	for what, script := range map[string]string{
		"another server":       `fetch('https://example.com/').then(() => 'reached', () => 'refused')`,
		"this computer":        `fetch('http://127.0.0.1:1/').then(() => 'reached', () => 'refused')`,
		"the question page":    `fetch('` + question.Origin + `/').then(() => 'reached', () => 'refused')`,
		"a new window":         `String(window.open('/') ? 'reached' : 'refused')`,
		"a dialog":             `String(confirm('x') ? 'reached' : 'refused')`,
		"a frame of the page":  `new Promise(r => { const f = document.createElement('iframe'); f.src = '` + question.Origin + `/'; f.onload = () => { try { r(f.contentDocument ? 'reached' : 'refused'); } catch { r('refused'); } }; document.body.append(f); setTimeout(() => r('refused'), 1000); })`,
		"a script of the page": `new Promise(r => { const s = document.createElement('script'); s.src = '` + question.Origin + `/page.js'; s.onload = () => r('reached'); s.onerror = () => r('refused'); document.body.append(s); })`,
		"a service worker":     `navigator.serviceWorker.register('/app.js').then(() => 'reached', () => 'refused')`,
	} {
		if got := k.eval(script); got != "refused" {
			t.Errorf("the app page and %s: %s", what, got)
		}
	}
	k.onApp()
}

func TestNothingOfThePagesReachesTheNetwork(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	k.hasNoNetworkSocket()
	packets, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	streams, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	arrived := make(chan string, 2)
	go func() {
		if n, _, err := packets.ReadFrom(make([]byte, 1500)); err == nil {
			arrived <- fmt.Sprintf("a packet of %d bytes", n)
		}
	}()
	go func() {
		if c, err := streams.Accept(); err == nil {
			_ = c.Close()
			arrived <- "a connection"
		}
	}()
	port := func(a net.Addr) string { _, port, _ := net.SplitHostPort(a.String()); return port }
	k.eval(fmt.Sprintf(`(async () => {
		// WebRTC is stopped by no policy of a page. It asks helpers for its address, and knocks at the address that it is told.
		const p = new RTCPeerConnection({iceServers: [{urls: 'stun:%[1]s'}, {urls: 'turn:%[2]s?transport=tcp', username: 'x', credential: 'x'}]});
		p.createDataChannel('x');
		await p.setLocalDescription(await p.createOffer());
		const other = new RTCPeerConnection();
		await other.setRemoteDescription(p.localDescription);
		await other.setLocalDescription(await other.createAnswer());
		await p.setRemoteDescription(other.localDescription);
		await p.addIceCandidate({sdpMid: '0', candidate: 'candidate:1 1 udp 2113937151 127.0.0.1 %[3]s typ host'});
		await p.addIceCandidate({sdpMid: '0', candidate: 'candidate:2 1 tcp 1518280447 127.0.0.1 %[4]s typ host tcptype passive'});
		try { new WebSocket('ws://%[2]s/'); } catch {}
		navigator.sendBeacon('http://%[2]s/', 'x');
		new Image().src = 'http://%[2]s/x.png';
		await new Promise(done => setTimeout(done, 1500));
	})()`, packets.LocalAddr(), streams.Addr(), port(packets.LocalAddr()), port(streams.Addr())))
	for len(arrived) > 0 {
		t.Errorf("the app page sent %s", <-arrived)
	}
	_, _ = packets.Close(), streams.Close()
}

// hasNoNetworkSocket looks at every descriptor of the browser that can be read, those of its network process included.
func (k *kit) hasNoNetworkSocket() {
	t := k.t
	t.Helper()
	all, err := k.browser.Processes()
	if err != nil || len(all) < 3 {
		t.Fatalf("%d processes, %v", len(all), err)
	}
	inet := inetSockets(t)
	read := 0
	for _, p := range all {
		links, _ := filepath.Glob(fmt.Sprintf("/proc/%d/fd/*", p.PID))
		for _, l := range links {
			to, err := os.Readlink(l)
			if err != nil {
				continue
			}
			read++
			if where := inet[to]; where != "" {
				line, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", p.PID))
				t.Errorf("process %d of the browser has a network socket: %s, %.200q", p.PID, where, line)
			}
		}
	}
	if read == 0 {
		t.Error("no descriptor of the browser could be read")
	}
}

// inetSockets are the network sockets of this computer as the links of descriptors name them.
func inetSockets(t *testing.T) map[string]string {
	out := map[string]string{}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		text, err := os.ReadFile("/proc/net/" + name)
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(text)) {
			if f := strings.Fields(line); len(f) > 9 {
				out["socket:["+f[9]+"]"] = name + " " + f[1] + " to " + f[2] + " state " + f[3]
			}
		}
	}
	return out
}

func TestASecretComesKeyByKeyAndTheBrowserNeverHasTheWhole(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	k.eval(`location.hash = '#/roots/example'`)

	const secret = "Zq7Kx9Wm4Tb2"
	end := k.ask(pinQuestion)
	k.settled("The PIN of the root card")
	k.write("Zq7Kx9XX")
	k.press("Backspace", "deleteBackward")
	k.press("ArrowLeft", "moveLeft") // The cursor stays at the end.
	k.press("Backspace", "deleteBackward")
	k.write("Wm4Tb2")
	if got := k.eval(`document.getElementById('field').value`); got != strings.Repeat("x", len(secret)) {
		t.Errorf("the field holds %q", got)
	}
	k.press("Enter")
	got := take(t, end)
	if got.err != nil || got.text != secret {
		t.Fatalf("the secret is %q, %v", got.text, got.err)
	}
	k.onApp()
	k.until("the place before the question", func() bool { return k.eval(`location.hash`) == "#/roots/example" })

	all, err := k.browser.Processes()
	if err != nil {
		t.Fatal(err)
	}
	looked := 0
	for _, p := range all {
		n, err := copies(p.PID, secret)
		if err != nil {
			continue
		}
		looked++
		if n > 0 {
			t.Errorf("process %d of the browser holds the whole secret %d times", p.PID, n)
		}
	}
	if looked < 3 {
		t.Errorf("only %d of %d processes could be searched", looked, len(all))
	}
}

// copies counts a text in the memory of a process that this test started, as bytes and as pairs of bytes.
func copies(pid int, text string) (int, error) {
	memory, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return 0, err
	}
	defer func() { _ = memory.Close() }()
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return 0, err
	}
	var wide []byte
	for _, b := range []byte(text) {
		wide = append(wide, b, 0)
	}
	count := 0
	part := make([]byte, 4<<20)
	for line := range strings.Lines(string(maps)) {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasPrefix(f[1], "rw") {
			continue
		}
		from, to, _ := strings.Cut(f[0], "-")
		at, _ := strconv.ParseInt(from, 16, 64)
		end, _ := strconv.ParseInt(to, 16, 64)
		for ; at < end; at += int64(len(part)) {
			n, _ := memory.ReadAt(part[:min(int64(len(part)), end-at)], at)
			count += bytes.Count(part[:n], []byte(text)) + bytes.Count(part[:n], wide)
		}
	}
	return count, nil
}

func TestTheSearchFindsAWholeTextInTheBrowser(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	k.eval(`window.kept = ['Vh3Lr8', 'Np6Yd5'].join(''); document.getElementById('in').value = window.kept; 1`)
	all, err := k.browser.Processes()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, p := range all {
		n, _ := copies(p.PID, "Vh3Lr8Np6Yd5")
		found += n
	}
	if found == 0 {
		t.Error("the search finds nothing, so it proves nothing")
	}
}

func TestATextInOnePieceIsTakenAndThePageSaysWhatItMeans(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	k.eval(`(() => { const i = document.getElementById('in'); i.value = 'Gr5-pasted'; i.focus(); i.select(); })()`)
	k.press("c", "copy")

	end := k.ask(pinQuestion)
	k.settled("The PIN")
	k.write("ab")
	k.press("v", "paste")
	k.page("the words about a paste", `document.getElementById('said').textContent.includes('whole copy')`)
	// An input program writes a word and then gives it.
	k.call(k.session, "Input.imeSetComposition", map[string]any{"text": "né", "selectionStart": 2, "selectionEnd": 2}, nil)
	k.call(k.session, "Input.insertText", map[string]any{"text": "né"}, nil)
	k.write("z")
	k.press("Enter")
	if got := take(t, end); got.err != nil || got.text != "abGr5-pastednéz" {
		t.Errorf("the secret is %q, %v", got.text, got.err)
	}
}

func TestSelectingAllAndTypingStartsAgain(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	end := k.ask(pinQuestion)
	k.settled("The PIN")
	k.write("wrong")
	k.press("a", "selectAll")
	k.write("right")
	k.press("a", "selectAll")
	k.press("Delete", "deleteForward")
	k.press("Enter") // Nothing is typed, so nothing ends.
	still(t, end)
	k.write("again")
	// A page that is loaded anew starts empty, and so does the program.
	k.call(k.session, "Page.reload", nil, nil)
	k.page("the empty page", `document.getElementById('field')?.value === '' && performance.now() > 900`)
	k.write("last")
	k.press("Enter")
	if got := take(t, end); got.err != nil || got.text != "last" {
		t.Errorf("the secret is %q, %v", got.text, got.err)
	}
}

func TestAYesNeedsTheNameOfTheRoot(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	end := k.confirm(testPlan())
	k.settled("Start this plan?")
	text := k.eval(`document.body.innerText`)
	for _, want := range []string{"The root signs the certificate of the intermediate example-ci.", "root card A", "Serial number of this card", "10000001", testDigest, "Start: 5 signatures", "example-root", "This plan has 1 part."} {
		if !strings.Contains(text, want) {
			t.Errorf("the page does not say %q", want)
		}
	}
	k.click("yes", 1)
	still(t, end)
	k.write("example-boot")
	k.click("yes", 1)
	k.page("the note about the name", `document.getElementById('note')?.textContent.includes('not the name') && performance.now() > 900`)
	k.write("example-root")
	k.click("yes", 1)
	if err := take(t, end); err != nil {
		t.Errorf("the yes gave %v", err)
	}
}

func TestADoubleClickAnswersOneQuestion(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	first := k.confirm(testPlan())
	k.settled("Start this plan?")
	k.write("example-root")
	k.click("yes", 2)
	if err := take(t, first); err != nil {
		t.Fatal(err)
	}
	second := k.confirm(testPlan())
	k.page("the next question", `location.origin === '`+question.Origin+`' && document.readyState === 'complete'`)
	k.eval(`document.getElementById('field').value = 'example-root'; 1`)
	k.eval(`document.getElementById('yes').dispatchEvent(new MouseEvent('click', {detail: 2, bubbles: true})); 1`)
	still(t, second)
	k.settled("Start this plan?")
	k.click("no", 1)
	if err := take(t, second); !errors.Is(err, question.ErrNo) || errors.Is(err, question.ErrClosed) {
		t.Errorf("the no gave %v", err)
	}
}

func TestAPlanThatChangedAfterItWasShownDoesNotStart(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	file := filepath.Join(t.TempDir(), "digest")
	if err := os.WriteFile(file, []byte(testDigest), 0o600); err != nil {
		t.Fatal(err)
	}
	p := testPlan()
	p.Again = func(context.Context) (string, error) {
		text, err := os.ReadFile(file)
		return string(text), err
	}
	end := k.confirm(p)
	k.settled("Start this plan?")
	if err := os.WriteFile(file, []byte(strings.Repeat("0", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	k.write("example-root")
	k.press("Enter")
	if err := take(t, end); !errors.Is(err, question.ErrPlanChanged) {
		t.Errorf("the changed plan gave %v", err)
	}
}

func TestAnAnswerCountsOnlyFromTheQuestionPageAndForTheOpenQuestion(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	first := k.ask(pinQuestion)
	k.settled("The PIN")
	old := k.eval(`document.body.dataset.number`)
	k.write("1234")
	k.press("Enter")
	take(t, first)

	end := k.ask(pinQuestion)
	k.settled("The PIN")
	number := k.eval(`document.body.dataset.number`)
	if number == old {
		t.Fatal("two questions have one number")
	}
	refused := k.desk.Refused()
	k.eval(`ritueel('` + old + ` no'); 1`)
	k.until("the refusal of the old number", func() bool { return k.desk.Refused() == refused+1 })

	// The app page knows the number of the open question, and says no with it at once.
	// It speaks before its first line of HTML, because the window does not stay there.
	k.call(k.session, "Page.addScriptToEvaluateOnNewDocument", map[string]any{
		"source": `if (location.origin === '` + AppOrigin + `') ritueel('` + number + ` no');`,
	}, nil)
	k.call(k.session, "Page.navigate", map[string]any{"url": AppOrigin + "/"}, nil)
	k.until("the refusal of the app page", func() bool { return k.desk.Refused() == refused+2 })
	still(t, end)

	// The window came back to the question by itself, with a new number.
	k.settled("The PIN")
	if k.eval(`document.body.dataset.number`) == number {
		t.Error("the page was loaded again with the same number")
	}
	k.write("5678")
	k.press("Enter")
	if got := take(t, end); got.err != nil || got.text != "5678" {
		t.Errorf("the secret is %q, %v", got.text, got.err)
	}
}

// While a caller holds the window, the app page does not come between two questions, where it could hear the keys of a
// person who types on.
func TestAHeldWindowShowsNoAppPage(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	k.call(k.session, "Page.addScriptToEvaluateOnNewDocument", map[string]any{
		"source": `if (location.origin === '` + AppOrigin + `') localStorage.loads = 1 + Number(localStorage.loads || 0);`,
	}, nil)
	release, err := k.Hold(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	k.quiet()
	if got := k.eval(`document.querySelectorAll('button, input').length`); got != "0" {
		t.Errorf("the quiet page has %s fields and buttons", got)
	}
	refused := k.desk.Refused()
	k.eval(`ritueel(document.body.dataset.number + ' no'); ritueel(' leave'); 1`)
	k.until("the refusal of two answers to nothing", func() bool { return k.desk.Refused() == refused+2 })

	yes := k.confirm(testPlan())
	k.settled("Start this plan?")
	k.write("example-root")
	k.press("Enter")
	if err := take(t, yes); err != nil {
		t.Fatal(err)
	}
	k.quiet()
	pin := k.ask(pinQuestion)
	k.settled("The PIN")
	k.write("1234")
	k.press("Enter")
	take(t, pin)
	k.quiet()

	// A step is not taken now, and the way back in the history does not lead to the app page.
	if a, _ := k.server.serve(request{address: AppOrigin + "/step", method: "POST", body: `{"step":"make-root"}`}); a.code != 409 {
		t.Errorf("a step in a held window was answered with %d", a.code)
	}
	k.eval(`history.go(1 - history.length); 1`)
	k.until("the quiet page again", func() bool {
		text, err := k.try(`performance.now() < 900 && document.body.innerText.includes('Nothing is asked now.')`)
		return err == nil && text == "true"
	})

	release()
	release() // The second call does nothing.
	k.onApp()
	if got := k.eval(`localStorage.loads`); got != "2" { // On the way back in the history, and now.
		t.Errorf("the app page was loaded %s times", got)
	}
}

func TestTheWayBackToAnOldQuestionLeadsToTheAppPage(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	k.eval(`location.hash = '#/roots/example'`)
	end := k.ask(pinQuestion)
	k.settled("The PIN")
	k.click("no", 1)
	take(t, end)
	k.onApp()
	k.eval(`window.old = true; history.back(); 1`)
	k.page("the app page, loaded anew", `!window.old && location.href === '`+AppOrigin+`/#/roots/example' && !!document.getElementById('in')`)
}

// A plan that is longer than the window opens at its top, and its button counts only after the end of the list was there.
func TestALongPlanIsReadToItsEnd(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	p := testPlan()
	p.Words = []string{"The root signs a certificate for another-ci."}
	for i := range 60 {
		p.Words = append(p.Words, fmt.Sprintf("Nothing changes for the intermediate number %d.", i))
	}
	end := k.confirm(p)
	k.settled("Start this plan?")
	k.write("example-root")
	k.press("Enter")
	still(t, end)
	if got := k.eval(`scrollY + ' ' + document.getElementById('field').value`); got != "0 " {
		t.Errorf("the page moved, or took the name, before the plan was read: %q", got)
	}
	if got := k.eval(`document.body.innerText.split('This plan has 61 parts.').length`); got != "3" {
		t.Errorf("the number of parts is there %s times, plus one", got)
	}
	k.press("PageDown", "scrollPageDown")
	k.page("the next part of the plan, with a key", `scrollY > 0`)
	k.eval(`document.getElementById('yes').click(); 1`)
	still(t, end)
	if got := k.eval(`document.getElementById('said').textContent`); !strings.Contains(got, "end") {
		t.Errorf("the page says %q", got)
	}
	k.eval(`scrollTo(0, document.documentElement.scrollHeight); 1`)
	k.page("the end of the words about reading", `document.querySelectorAll('.unread:not([hidden])').length === 0`)
	k.eval(`document.getElementById('field').focus(); 1`)
	k.write("example-root")
	k.press("Enter")
	if err := take(t, end); err != nil {
		t.Errorf("the yes after the whole plan gave %v", err)
	}
}

// What would let the app page cover the question page, or hand on what a person typed.
func TestTheAppPageHasNoPowerOverTheScreenOrTheClipboard(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	for what, script := range map[string]string{
		"the whole screen":        `document.documentElement.requestFullscreen()`,
		"a window above others":   `documentPictureInPicture.requestWindow({width: 400, height: 400})`,
		"writing the clipboard":   `navigator.clipboard.writeText('123456')`,
		"reading the clipboard":   `navigator.clipboard.readText()`,
		"a picture of the screen": `navigator.mediaDevices.getDisplayMedia()`,
		"a USB device":            `navigator.usb.requestDevice({filters: []})`,
		"a serial port":           `navigator.serial.requestPort()`,
		"a HID device":            `navigator.hid.requestDevice({filters: []})`,
		"a Bluetooth device":      `navigator.bluetooth.requestDevice({acceptAllDevices: true})`,
	} {
		var out struct{ Result struct{ Value string } }
		k.call(k.session, "Runtime.evaluate", map[string]any{
			"expression":   `(async () => { try { await Promise.race([` + script + `, new Promise((_, no) => setTimeout(() => no({name: 'WaitedTooLong'}), 1500))]); return 'reached'; } catch (e) { return e.name; } })()`,
			"awaitPromise": true, "returnByValue": true, "userGesture": true,
		}, &out)
		if got := out.Result.Value; got == "reached" || got == "WaitedTooLong" || got == "" {
			t.Errorf("the app page and %s: %s", what, got)
		} else {
			t.Logf("%s: %s", what, got)
		}
	}
	// A computer without a camera or a microphone says so before it says no. So the browser is asked for its policy.
	if got := k.eval(`['camera', 'microphone', 'picture-in-picture', 'fullscreen'].filter(p => document.featurePolicy.allowsFeature(p)).join()`); got != "" {
		t.Errorf("the policy of the app page allows %s", got)
	}
	if got := k.eval(`typeof documentPictureInPicture`); got != "undefined" {
		t.Errorf("the window of a document above the others is a %s", got)
	}
	if got := k.eval(`document.fullscreenElement === null`); got != "true" {
		t.Error("the app page has the whole screen")
	}
}

func TestAnotherWindowOfTheBrowserIsClosed(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	var made target
	k.call("", "Target.createTarget", map[string]any{"url": "about:blank"}, &made)
	k.until("the end of the other window", func() bool {
		var all struct {
			Targets []target `json:"targetInfos"`
		}
		k.call("", "Target.getTargets", nil, &all)
		for _, t := range all.Targets {
			if t.ID == made.ID {
				return false
			}
		}
		return true
	})
	k.onApp()
}

func TestTheEndOfTheWindowIsANo(t *testing.T) {
	t.Parallel()
	installed(t)
	for name, act := range map[string]func(*kit){
		"the person closes the window": func(k *kit) {
			_ = k.client.Call(k.t.Context(), "", "Target.closeTarget", map[string]any{"targetId": k.Window.page}, nil)
		},
		"the browser is killed": func(k *kit) {
			if err := syscall.Kill(k.browser.PID(), syscall.SIGKILL); err != nil {
				k.t.Error(err)
			}
		},
		"the page dies": func(k *kit) {
			ctx, cancel := context.WithTimeout(k.t.Context(), time.Second)
			defer cancel()
			_ = k.client.Call(ctx, k.session, "Page.crash", nil, nil)
		},
		"the channel is cut": func(k *kit) { k.client.Close() },
		"the program closes": func(k *kit) { _ = k.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			k := newKit(t)
			end := k.ask(pinQuestion)
			k.settled("The PIN")
			k.write("12")
			before, err := k.browser.Processes()
			if err != nil {
				t.Fatal(err)
			}
			act(k)
			if got := take(t, end); !errors.Is(got.err, question.ErrClosed) || !errors.Is(got.err, question.ErrNo) || got.text != "" {
				t.Errorf("the question ended with %q, %v", got.text, got.err)
			}
			take(t, k.Done())
			for _, p := range before {
				line, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", p.PID))
				if err == nil && strings.Contains(string(line), "ritueel-window-") {
					t.Errorf("process %d of the browser still runs", p.PID)
				}
			}
			if left := k.browser.Folder(); left != "" {
				if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("the folder of the browser is still there: %v", err)
				}
			}
			if err := k.Confirm(t.Context(), testPlan()); !errors.Is(err, question.ErrClosed) {
				t.Errorf("a question after the end gave %v", err)
			}
		})
	}
}

func TestTheWindowEndsWithItsContext(t *testing.T) {
	t.Parallel()
	binary := installed(t)
	ctx, cancel := context.WithCancel(t.Context())
	w, err := played(ctx, t, binary)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	take(t, w.Done())
	if err := w.Close(); err != nil {
		t.Error(err)
	}
}

// Open itself takes only a browser that was tested, and only a kernel that writes no core dump. Which of the two answers
// comes depends on this computer.
func TestOpenGivesAWindowOrSaysWhyNot(t *testing.T) {
	t.Parallel()
	installed(t)
	w, err := Open(t.Context(), Options{App: testApp, Getenv: os.Getenv, Headless: true})
	defer func() {
		if err := w.Close(); err != nil { // Also for the nil window of a refusal.
			t.Error(err)
		}
	}()
	var refusal *browser.Refusal
	switch {
	case errors.As(err, &refusal):
		t.Logf("this computer gets no window: %v", err)
	case err != nil:
		t.Error(err)
	}
	if (w == nil) != (err != nil) {
		t.Errorf("the window is %v and the error is %v", w, err)
	}
}

// The log of this test tells when newestBrowser can be raised: the other tests ran with the installed browser.
func TestTheInstalledBrowserIsNotNewerThanTheTestedOne(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	var version struct{ Product string }
	k.call("", "Browser.getVersion", nil, &version)
	major, err := majorOf(version.Product)
	if err != nil {
		t.Fatal(err)
	}
	if major > newestBrowser {
		t.Logf("RAISE newestBrowser in check.go from %d to %d when all tests of the window pass: the installed browser is %s", newestBrowser, major, version.Product)
	}
}

func TestNoFieldForASecretWhenTheMemoryIsNotSafe(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	unsafe := errors.New("this computer has swap, and a part of the browser may use it")
	k.protect = func(context.Context) error { return unsafe }
	got := take(t, k.ask(pinQuestion))
	if !errors.Is(got.err, question.ErrUnsafe) || !errors.Is(got.err, unsafe) {
		t.Fatalf("the question gave %v", got.err)
	}
	k.settled("cannot ask for a secret")
	if text := k.eval(`document.body.innerText`); !strings.Contains(text, unsafe.Error()) || !strings.Contains(text, "command line") {
		t.Errorf("the page says %q", text)
	}
	if k.eval(`document.querySelectorAll('input').length`) != "0" {
		t.Error("the page has a field")
	}
	k.click("leave", 1)
	k.onApp()
}

func TestTheFieldGoesWhenTheMemoryStopsBeingSafe(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	lost := make(chan struct{})
	k.protect = func(context.Context) error {
		select {
		case <-lost:
			return errors.New("swap appeared")
		default:
			return nil
		}
	}
	end := k.ask(pinQuestion)
	k.settled("The PIN")
	k.write("12")
	close(lost)
	if got := take(t, end); !errors.Is(got.err, question.ErrUnsafe) || got.text != "" {
		t.Errorf("the question ended with %q, %v", got.text, got.err)
	}
	k.settled("cannot ask for a secret")
	if k.eval(`document.querySelectorAll('input').length`) != "0" {
		t.Error("the field is still there")
	}
}

func TestAnotherProcessCannotOpenTheChannel(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	// A pipe shows that the attack works where it can.
	r, pipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = r.Close(), pipe.Close() }()
	files := []string{fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), pipe.Fd())}
	want := []string{"opened"}
	for _, fd := range []int{3, 4} {
		files = append(files, fmt.Sprintf("/proc/%d/fd/%d", k.browser.PID(), fd))
		want = append(want, "refused")
	}
	for _, name := range files[1:] {
		if to, err := os.Readlink(name); err != nil || !strings.HasPrefix(to, "socket:") {
			t.Errorf("%s is %q, %v", name, to, err)
		}
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = []string{strangerEnv + "=" + strings.Join(files, ",")}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(string(out)); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("the second process: %v, want %v", got, want)
	}

	// Nothing that another program can read helps it: the arguments name no secret, and the environment is small.
	line, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", k.browser.PID()))
	if err != nil || strings.Contains(string(line), "debugging-port") {
		t.Errorf("the arguments are %q, %v", line, err)
	}
	environment, err := os.Open(fmt.Sprintf("/proc/%d/environ", k.browser.PID()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = environment.Close() }()
	text, _ := io.ReadAll(environment)
	for _, v := range strings.Split(strings.Trim(string(text), "\x00"), "\x00") {
		name, _, _ := strings.Cut(v, "=")
		switch name {
		case "HOME", "TMPDIR", "PATH", "LANG", "LANGUAGE", "LC_ALL", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS":
		case "INVOCATION_ID": // systemd-run sets it on a computer with swap: a random number of the run.
		default:
			t.Errorf("the browser got the variable %s", name)
		}
	}
}
