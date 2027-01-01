package window

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/window/question"
)

// Every form fits a wide and a narrow window, by day and at night, and breaks no rule of its policy. With
// RITUEEL_PICTURES=<folder> the test also writes a picture of each one there.
func TestEveryFormFitsItsWindow(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	k.call(k.session, "Page.addScriptToEvaluateOnNewDocument", map[string]any{
		"source": `window.broken = []; addEventListener('securitypolicyviolation', (e) => broken.push(e.violatedDirective), true);`,
	}, nil)

	size := `innerWidth + 'x' + innerHeight`
	whole := k.eval(size)
	looks := []struct {
		name, scheme string
		width        int
	}{{"1280-light", "light", 1280}, {"390-dark", "dark", 390}}
	look := func(form string) {
		t.Helper()
		for _, l := range looks {
			k.call(k.session, "Emulation.setDeviceMetricsOverride", map[string]any{"width": l.width, "height": 800, "deviceScaleFactor": 1, "mobile": false}, nil)
			k.call(k.session, "Emulation.setEmulatedMedia", map[string]any{"features": []map[string]string{{"name": "prefers-color-scheme", "value": l.scheme}}}, nil)
			// The window is wider than its content by the scroll bar.
			if got := k.eval(`(({ scrollWidth, clientWidth }) => (scrollWidth > clientWidth ? 'too wide ' : '') + broken.join())(document.documentElement)`); got != "" {
				t.Errorf("%s at %s: %s", form, l.name, got)
			}
			if folder := os.Getenv("RITUEEL_PICTURES"); folder != "" {
				var picture struct{ Data string }
				// In a window that is high enough the whole page is on the picture, and no scroll bar covers it.
				k.call(k.session, "Emulation.setDeviceMetricsOverride", map[string]any{"width": l.width, "height": 1000, "deviceScaleFactor": 1, "mobile": false}, nil)
				k.page("the higher window", `innerHeight === 1000 && document.documentElement.scrollHeight <= 1000`)
				k.call(k.session, "Page.captureScreenshot", nil, &picture)
				bytes, err := base64.StdEncoding.DecodeString(picture.Data)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(folder, form+"-"+l.name+".png"), bytes, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		k.call(k.session, "Emulation.clearDeviceMetricsOverride", nil, nil)
		// The window takes its own size back a moment later. A click before that would miss its button.
		k.page("the size of the window", size+` === '`+whole+`'`)
		k.eval(`new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => done(''))))`)
	}
	no := func(end <-chan secretEnd) {
		t.Helper()
		if got := clickUntil(k, "no", end); !errors.Is(got.err, question.ErrNo) {
			t.Errorf("the no gave %v", got.err)
		}
	}

	end := k.choose(t.Context(), question.Choice{
		What: question.RootCardPIN, Card: "root-a", Title: "Choose the PIN of root-a.", Button: "Make root-a ready",
		Lines: []string{"ritueel sets this PIN on root-a, in place of the one from the factory."},
	})
	k.settled("Choose the PIN of root-a.")
	look("1-new-root-pin")
	no(end)

	end = k.choose(t.Context(), newPIN)
	k.settled("Choose the GPG PIN")
	look("2-new-gpg-pin")
	k.write("1234")
	k.press("Enter")
	look("3-too-short")
	k.write("56")
	k.press("Enter")
	k.write("123457")
	k.press("Enter")
	k.problem("field-2", "The two are not the same. Type both again.")
	look("4-not-the-same")
	no(end)

	end = k.choose(t.Context(), question.Choice{
		What: question.Passphrase, Title: "Choose the passphrase of the copy.", Lines: []string{"It locks the copy of your keys. Nobody can open the copy without it."},
	})
	k.settled("Choose the passphrase")
	k.write("six random words")
	look("5-new-passphrase")
	no(end)

	end = k.pins(twoPINs())
	k.settled("Make the keys of day-a.")
	k.write("123456")
	look("6-two-pins")
	no(end)

	wrong := twoPINs()
	wrong.PINs[0].Tries, wrong.PINs[0].Wrong = 1, true
	end = k.pins(wrong)
	k.settled("Make the keys of day-a.")
	look("7-wrong-pin")
	no(end)

	plan := testPlan()
	plan.Name, plan.Signatures = "Zoe Example", 4
	plan.Words = []string{"root-a signs the new main key of Zoe Example.", "The main key signs three keys for day-a.", "ritueel writes the public key to a file."}
	yes := k.confirm(plan)
	k.settled("Say yes to this plan.")
	look("8-yes-by-name")
	k.write("Zoe")
	k.press("Enter")
	k.settled("Say yes to this plan.")
	k.page("the reason at the name", `!document.getElementById('field-problem').hidden`)
	look("9-wrong-name")
	if err := clickUntil(k, "no", yes); !errors.Is(err, question.ErrNo) {
		t.Errorf("the no gave %v", err)
	}

	plan.Name, plan.Email = "Zoé Example", "zoe@example.org"
	yes = k.confirm(plan)
	k.settled("Say yes to this plan.")
	look("10-yes-by-email")
	if err := clickUntil(k, "no", yes); !errors.Is(err, question.ErrNo) {
		t.Errorf("the no gave %v", err)
	}

	step := k.begin(testStep())
	k.settled("Make root-a ready.")
	look("11-step")
	if err := clickUntil(k, "no", step); !errors.Is(err, question.ErrNo) {
		t.Errorf("the no gave %v", err)
	}

	release, err := k.Hold(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	k.quiet()
	look("12-nothing-asked")

	k.protect = func(context.Context) error {
		return errors.New("this computer has swap, and a part of the browser may use it")
	}
	if got := take(t, k.choose(t.Context(), newPIN)); !errors.Is(got.err, question.ErrUnsafe) {
		t.Errorf("a computer with swap gave %v", got.err)
	}
	k.page("the page that asks for no secret", `document.readyState === 'complete' && !!document.getElementById('leave')`)
	look("13-no-field")
}

// clickUntil clicks a button until its question ends. Right after a window takes its size back, the browser may still
// send a click to the place that the button had before, and the click is lost.
func clickUntil[T any](k *kit, id string, from <-chan T) T {
	k.t.Helper()
	for range 4 {
		k.click(id, 1)
		select {
		case v := <-from:
			return v
		case <-time.After(3 * time.Second):
		}
	}
	k.click(id, 1)
	return take(k.t, from)
}
