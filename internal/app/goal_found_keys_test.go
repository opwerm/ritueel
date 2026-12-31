package app

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/window"
)

const foundWish = `{"goal":"found-keys","key":"owner-1/main"}`

// foundPage is a rig whose Publish page has looked for older copies, with one day-to-day key that only a server has, and the
// place of that key in the list.
func foundPage(t *testing.T) (*rig, *severaltest.Bundle, int, FoundKey) {
	t.Helper()
	var other []byte
	r, b := published(t, func(b *severaltest.Bundle) {
		b.Birth()                                      // main keys on cards, and B is the published one
		b.AddSubkey("B", severaltest.Adopted.Add(1e9)) // in the memory of the bundle, and in no file of it
		other = b.Certificate("B")
	})
	r.world.At(ubuntu).Put(other)
	r.start()
	r.must(openPage)
	r.until(looked)
	if err := r.do(`{"do":"change","want":` + foundWish + `}`); !errors.Is(err, window.ErrNotNow) {
		t.Errorf("a change before anything was looked for: %v", err)
	}
	r.must(`{"do":"publish-older","id":"owner-1/main"}`)
	p := r.until(func(p PublishFacts) bool { return p.Older != nil && p.Older.Found != nil })
	i := slices.IndexFunc(p.Older.Found.Keys, func(k FoundKey) bool { return !k.Own })
	if i < 0 {
		t.Fatalf("the key that only the server has is not found: %s", asJSON(t, p.Older))
	}
	return r, b, i, p.Older.Found.Keys[i]
}

// looked is a page whose servers have all answered.
func looked(p PublishFacts) bool {
	return len(p.Servers) == 2 && !slices.ContainsFunc(p.Servers, func(s PublishServer) bool { return s.Which == hasLooking })
}

func (r *rig) sayMade(key string, made bool) {
	r.t.Helper()
	answer := "false"
	if made {
		answer = "true"
	}
	r.must(`{"do":"publish-made","id":"owner-1/main","key":"` + key + `","made":` + answer + `}`)
	r.until(func(p PublishFacts) bool {
		return slices.ContainsFunc(p.Older.Found.Keys, func(k FoundKey) bool { return k.Key == key && k.Made != nil && *k.Made == made })
	})
}

// subkeysOf are the fingerprints of the day-to-day keys in the folder.
func subkeysOf(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	for _, k := range stateOf(t, dir).MainKeys {
		for _, s := range k.Subkeys {
			out = append(out, s.Fingerprint)
		}
	}
	return out
}

func TestAKeyThatThePersonMadeIsAddedAfterTheTypedName(t *testing.T) {
	t.Parallel()
	r, b, _, key := foundPage(t)
	r.sayMade(key.Key, true)

	p := r.preview(foundWish)
	if !p.CanStart || len(p.Rows) != 2 || p.Rows[0].Title != "Add keys to your public key" || !strings.Contains(p.Rows[0].Does, "No card and no touch.") {
		t.Fatalf("the plan is %s", asJSON(t, p))
	}
	had := len(subkeysOf(t, b.Dir))
	from := len(r.states)
	r.wish(foundWish)
	r.walk(r.over())
	r.clean()
	// the made-up folder has no wanted files, so its calendar cannot say when the next renewal is
	if slices.ContainsFunc(r.faults, func(f error) bool { return !strings.Contains(f.Error(), "the calendar:") }) {
		t.Errorf("faults: %v", r.faults)
	}
	if got := subkeysOf(t, b.Dir); len(got) != had+1 || !slices.Contains(got, key.Key) {
		t.Errorf("the keys of the folder are %v, %d before", got, had)
	}
	// a click is never the yes: the window asked for the name, once
	if len(r.person.asked) != 1 {
		t.Errorf("the questions of the window: %q", r.person.asked)
	}
	// what was found was about the public key as it was, so the page is asked anew
	var sawPublish bool
	for _, v := range r.states[from:] {
		if v.Goal != nil && v.Goal.Steps[v.Goal.At].base().Kind == "publish" {
			sawPublish = true
		}
	}
	if !sawPublish {
		t.Error("the way back to Publish is missing")
	}
	if len(r.world.Sent()) != 0 {
		t.Errorf("sent without a yes: %v", r.world.Sent())
	}
}

func TestNoPlanForAKeyThatThePersonDidNotMake(t *testing.T) {
	t.Parallel()
	r, _, _, key := foundPage(t)
	if err := r.do(`{"do":"change","want":` + foundWish + `}`); !errors.Is(err, window.ErrNotNow) {
		t.Errorf("a change without an answer: %v", err)
	}
	r.sayMade(key.Key, false)
	if err := r.do(`{"do":"change","want":` + foundWish + `}`); !errors.Is(err, window.ErrNotNow) {
		t.Errorf("a change with a main key that somebody else can use: %v", err)
	}
}

func TestNoChangeWithNoMainKeyOnACard(t *testing.T) {
	t.Parallel()
	var other []byte
	r, _ := published(t, func(b *severaltest.Bundle) {
		b.AddSubkey("A", severaltest.Adopted.Add(1e9))
		other = b.Certificate("A")
	})
	r.world.At(ubuntu).Put(other)
	r.start()
	r.must(openPage)
	r.until(looked)
	r.must(`{"do":"publish-older","id":"owner-1/main"}`)
	p := r.until(func(p PublishFacts) bool { return p.Older != nil && p.Older.Found != nil })
	i := slices.IndexFunc(p.Older.Found.Keys, func(k FoundKey) bool { return !k.Own })
	if i < 0 {
		t.Fatalf("the key that only the server has is not found: %s", asJSON(t, p.Older))
	}
	r.sayMade(p.Older.Found.Keys[i].Key, true)
	if got := r.preview(foundWish); got.CanStart || got.Why != noKeyOnCard {
		t.Errorf("the plan is %s", asJSON(t, got))
	}
}

// A key that ritueel made is found as a server would show it, and the person says that they do not use it any more. The
// keys here are test keys, which are never sent, so the finding is put on the page by hand.
func TestAKeyEndsOnTheRootCardAfterTheTypedName(t *testing.T) {
	t.Parallel()
	r := made(t)
	dir := r.keeper.book.Owners[0].Bundles[0]
	label, fp := dailyKey(t, dir)
	wish := r.foundToEnd(label, fp)
	plan := r.preview(wish)
	if !plan.CanStart || plan.Rows[0].Title != "End keys" || !strings.Contains(plan.Rows[0].Does, "PIN") {
		t.Fatalf("the plan is %s", asJSON(t, plan))
	}
	from := len(r.states)
	r.wish(wish)
	r.walk(r.over())
	r.clean()
	if len(r.faults) > 0 || len(r.person.said) > 0 {
		t.Errorf("a straight run said %q, with the faults %v", r.person.said, r.faults)
	}
	if ended := endedKeys(t, dir); !slices.Equal(ended, []string{fp}) {
		t.Errorf("ended %v, wanted %s", ended, fp)
	}
	var yes *Ask
	var sure []string
	for _, v := range r.states[from:] {
		if v.Goal != nil && v.Goal.Now.Ask != nil {
			yes = v.Goal.Now.Ask
			if step, ok := v.Goal.Steps[v.Goal.At].(*TouchStep); ok {
				sure = step.Sure
			}
		}
	}
	// a click is never the yes for an end: the question takes the name
	if yes == nil || yes.Kind != AskEnd || yes.Name == "" {
		t.Errorf("the yes was %s", asJSON(t, yes))
	}
	if len(sure) == 0 || !strings.Contains(sure[0], fp) || strings.Contains(strings.ToLower(strings.Join(sure, " ")), "remove") {
		t.Errorf("the sentences before the name: %q", sure)
	}
}

// foundToEnd opens the Publish page, puts one found key on it that the person does not use any more, and gives the wish.
func (r *rig) foundToEnd(label, fp string) string {
	r.t.Helper()
	id := r.keyOf()
	r.must(`{"do":"publish-open","id":"` + id + `"}`)
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(10 * time.Millisecond) {
		r.s.mu.Lock()
		if p := r.s.pages[id]; p != nil {
			p.found = &olderFound{keys: []publish.Found{{Fingerprint: fp, Main: &publish.Key{Label: label}, Own: true, Group: publish.PlaceUnknown}}}
			p.why[fp] = publish.SayUnused
			r.s.mu.Unlock()
			return `{"goal":"found-keys","key":"` + id + `"}`
		}
		r.s.mu.Unlock()
		if time.Now().After(deadline) {
			r.t.Fatal("no Publish page")
		}
	}
}

// dailyKey is one day-to-day key to sign of the published main key in the folder.
func dailyKey(t *testing.T, dir string) (label, fingerprint string) {
	t.Helper()
	st := stateOf(t, dir)
	main := st.Published()
	for _, s := range main.Subkeys {
		if !s.Revoked {
			return main.Label, s.Fingerprint
		}
	}
	t.Fatal("the folder has no day-to-day key")
	return "", ""
}

func endedKeys(t *testing.T, dir string) (out []string) {
	t.Helper()
	for _, k := range stateOf(t, dir).MainKeys {
		for _, s := range k.Subkeys {
			if s.Revoked {
				out = append(out, s.Fingerprint)
			}
		}
	}
	return out
}

func stateOf(t *testing.T, dir string) *personalstate.State {
	t.Helper()
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	st, err := personalstate.Read(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// The old key has no root card, and this window does not open its file.
func TestEndingAKeyOfTheOldKeyIsRefused(t *testing.T) {
	t.Parallel()
	r := made(t)
	dir := r.keeper.book.Owners[0].Bundles[0]
	var label, fp string
	for _, k := range stateOf(t, dir).MainKeys {
		for _, s := range k.Subkeys {
			if k.Role == personalstate.RoleAdopted && !s.Revoked {
				label, fp = k.Label, s.Fingerprint
			}
		}
	}
	if fp == "" {
		t.Fatal("the old key has no day-to-day key")
	}
	p := r.preview(r.foundToEnd(label, fp))
	if p.CanStart || p.Why != oldKeyNoEnd {
		t.Errorf("the plan is %s", asJSON(t, p))
	}
}
