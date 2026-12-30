package window

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/window/question"
)

// sends is a script that sends a message as the app does, and gives the status and the text of the answer.
func sends(path, body string) string {
	how := `headers: {'Content-Type': 'application/json'}`
	if !strings.HasPrefix(path, viewPath) {
		how += `, method: 'POST', body: ` + quote(body)
	}
	return `fetch(` + quote(path) + `, {` + how + `}).then(async r => r.status + ' ' + (await r.text()).trim())`
}

// starts lets a page send a message and does not wait. The answer stands in the variable then.
func (k *kit) starts(variable, path, body string) {
	k.t.Helper()
	k.eval(`window.` + variable + ` = ''; ` + sends(path, body) + `.then(a => { window.` + variable + ` = a; }, e => { window.` + variable + ` = 'failed'; }); 1`)
}

func (k *kit) waits(calls int32) {
	k.t.Helper()
	k.until("a wait of the page", func() bool { return k.board.waiting.Load() == 1 && k.board.calls.Load() == calls })
}

func TestThePageSeesEachNewState(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	if got := k.eval(sends("/view?after=0", "")); got != `200 {"number":1,"view":{"text":"home"}}` {
		t.Fatalf("the first state is %s", got)
	}
	k.starts("next", "/view?after=1", "")
	k.waits(2)

	// The window goes on while the page waits: files, messages, and letters of every kind.
	if got := k.eval(`fetch('/app.js', {cache: 'reload'}).then(r => r.status)`); got != "200" {
		t.Errorf("a file beside a wait gave %s", got)
	}
	if got := k.eval(sends("/preview", `{"do":"start","for":"Zoë 😀 \"x\""}`)); got != `200 {"will":"start Zoë 😀 \"x\""}` {
		t.Errorf("the preview is %s", got)
	}
	time.Sleep(2 * time.Second) // Longer than the browser waits for anything else here.
	if got := k.eval(`window.next`); got != "" {
		t.Errorf("the wait ended with %s", got)
	}
	k.board.set("two")
	k.page("the new state", `window.next === '200 {"number":2,"view":{"text":"two"}}'`)
}

func TestAHostilePageGetsNothingByOtherWays(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	json := `headers: {'Content-Type': 'application/json'}`
	for what, c := range map[string][2]string{
		"no kind":            {`fetch('/act', {method: 'POST', body: '{"do":"start"}'}).then(r => r.status)`, "403"},
		"a beacon":           {`navigator.sendBeacon('/act', '{"do":"start"}'); new Promise(r => setTimeout(() => r('sent'), 200))`, "sent"},
		"an unknown member":  {sends("/act", `{"do":"start","yes":true}`), "400 this message is not known"},
		"a member twice":     {sends("/act", `{"do":"start","do":"stop"}`), "400 this message is not known"},
		"a large act":        {sends("/act", `{"do":"`+strings.Repeat("é", maxMessage/2)+`"}`), "413 this message is too large"},
		"a very large act":   {`fetch('/act', {method: 'POST', ` + json + `, body: 'x'.repeat(2000000)}).then(r => r.status)`, "413"},
		"a file as the body": {`fetch('/act', {method: 'POST', ` + json + `, body: new File(['{"do":"start","yes":1}'], 'x')}).then(r => r.status)`, "400"},
		"another method":     {`fetch('/act', {method: 'PUT', ` + json + `, body: '{"do":"start"}'}).then(r => r.status)`, "405"},
		"the question page":  {`fetch('` + question.Origin + `/view?after=0', {` + json + `}).then(r => 'reached', () => 'refused')`, "refused"},
		"a script":           {`new Promise(r => { const s = document.createElement('script'); s.src = '/view?after=0'; s.onload = () => r('reached'); s.onerror = () => r('refused'); document.body.append(s); })`, "refused"},
		"a frame": {`new Promise(r => { const f = document.createElement('iframe'); f.src = '/view?after=0'; f.onload = () => { let text = 'refused'; try { text = f.contentDocument?.body?.innerText.includes('home') ? 'reached' : 'refused'; } catch {} r(text); };
			document.body.append(f); setTimeout(() => r('refused'), 1000); })`, "refused"},
		// A page in a sandbox has an origin of its own. It is not ritueel's page, although ritueel's page made it.
		"a page in a sandbox": {`new Promise(r => { addEventListener('message', e => r(e.data)); const f = document.createElement('iframe'); f.sandbox = 'allow-scripts';
			f.srcdoc = "<script src='/app.js'></scr" + "ipt><script>fetch('` + AppOrigin + `/view?after=0', {` + json + `}).then(() => parent.postMessage('reached', '*'), () => parent.postMessage('refused', '*'))</scr" + "ipt>";
			document.body.append(f); setTimeout(() => r('refused'), 1000); })`, "refused"},
	} {
		if got := k.eval(c[0]); got != c[1] {
			t.Errorf("%s gave %s, want %s", what, got, c[1])
		}
	}
	if got := k.board.taken(); got != "" {
		t.Errorf("the program took %q", got)
	}
	if got := k.board.calls.Load(); got != 0 {
		t.Errorf("the program gave its state %d times", got)
	}
	k.onApp()
}

func TestManyWaitsOfAPageLeaveOne(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	k.eval(`window.all = []; for (let i = 0; i < 500; i++) ` + sends("/view?after=1", "") + `.then(a => all.push(a)); 1`)
	k.page("the end of the older waits", `window.all.length >= 499`)
	// The refusals come from the window and from the lane. One wait may be left, and a new one works.
	k.starts("next", "/view?after=1", "")
	k.until("the last wait", func() bool { return k.board.waiting.Load() == 1 })
	k.page("no other wait", `window.all.length === 500`)
	k.board.set("two")
	k.page("the new state", `window.next.startsWith('200')`)
	if got := k.eval(`window.all.filter(a => !a.startsWith('409')).length`); got != "0" {
		t.Errorf("%s of the older waits got a state", got)
	}
	if most := k.board.most.Load(); most != 1 {
		t.Errorf("%d waits ran at one time", most)
	}
}

func TestAPageThatIsLoadedAnewEndsItsWait(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	k.starts("next", "/view?after=1", "")
	k.waits(1)
	k.call(k.session, "Page.reload", nil, nil)
	if err := take(t, k.board.ended); !errors.Is(err, context.Canceled) {
		t.Errorf("the program heard %v", err)
	}
	k.page("the new page", `location.origin === '`+AppOrigin+`' && document.readyState === 'complete' && window.next === undefined`)
	if got := k.eval(sends("/view?after=0", "")); !strings.HasPrefix(got, "200 ") {
		t.Errorf("the new page got %s", got)
	}
}

func TestAQuestionEndsTheWaitOfThePage(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	k.starts("next", "/view?after=1", "")
	k.waits(1)
	end := k.ask(pinQuestion)
	if err := take(t, k.board.ended); !errors.Is(err, context.Canceled) {
		t.Errorf("the program heard %v", err)
	}
	k.settled("The PIN")
	calls := k.board.calls.Load()
	// The page of the question itself cannot speak to the program.
	for path, body := range map[string]string{"/view?after=0": "", "/act": `{"do":"start"}`} {
		if got := k.eval(strings.Replace(sends(path, body), quote(path), quote(AppOrigin+path), 1) + `.catch(() => 'refused')`); got != "refused" {
			t.Errorf("%s of the question page gave %s", path, got)
		}
	}
	k.board.set("two")
	k.write("1234")
	k.press("Enter")
	if got := take(t, end); got.err != nil || got.text != "1234" {
		t.Errorf("the secret is %q, %v", got.text, got.err)
	}
	if k.board.calls.Load() != calls || k.board.taken() != "" {
		t.Error("the program heard of a message while a question was open")
	}
	k.onApp()
	if got := k.eval(sends("/view?after=1", "")); got != `200 {"number":2,"view":{"text":"two"}}` {
		t.Errorf("the state after the question is %s", got)
	}
}

// The program may ask its question from the call itself: the window goes on in the meantime.
func TestAnActMayAskAQuestion(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	secrets := make(chan string, 1)
	k.board.mu.Lock()
	k.board.onAct = func(ctx context.Context) error {
		secret, err := k.Secret(ctx, pinQuestion)
		secrets <- fmt.Sprint(string(secret), err)
		return err
	}
	k.board.mu.Unlock()
	k.starts("act", "/act", `{"do":"start"}`)
	k.settled("The PIN")
	k.write("1234")
	k.press("Enter")
	if got := take(t, secrets); got != "1234<nil>" {
		t.Errorf("the secret is %s", got)
	}
	k.onApp()
}

func TestTheEndOfTheWindowEndsTheWaitOfThePage(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	k.starts("next", "/view?after=1", "")
	k.waits(1)
	_ = k.client.Call(t.Context(), "", "Target.closeTarget", map[string]any{"targetId": k.Window.page}, nil)
	if err := take(t, k.board.ended); !errors.Is(err, context.Canceled) {
		t.Errorf("the program heard %v", err)
	}
	take(t, k.Done())
}

func TestAWindowNeedsAProgram(t *testing.T) {
	if w, err := open(t.Context(), Options{App: testApp}, "/nowhere", trial{}); w != nil || err == nil || !strings.Contains(err.Error(), "no program") {
		t.Errorf("a window without a program: %v, %v", w, err)
	}
}
