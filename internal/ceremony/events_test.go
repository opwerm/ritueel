package ceremony_test

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The events of the ceremonies: a whole run tells the list of its plan, and a run that is stopped at a touch says at which line. The names start with ev.

// evWatch hears the events of the runs of a world, and has the person miss one touch.
type evWatch struct {
	t      *testing.T
	events []ceremony.Event
	// waits counts the touches that the plan counts. At the number missAt, miss has nobody touch the card.
	waits, missAt int
	miss          func(card string)
}

func evOn(t *testing.T, w *cgW) *evWatch {
	e := &evWatch{t: t}
	w.events = e.hear
	return e
}

func (e *evWatch) hear(ev ceremony.Event) {
	e.events = append(e.events, ev)
	if ev.Kind != ceremony.EventTouchWaits || ev.Maybe {
		return
	}
	if e.waits++; e.waits == e.missAt {
		e.miss(e.events[0].Lines[ev.Line-1].Card)
	}
}

// evWant are the events of a whole run of the lines. The lines with a place in untouched end without a touch.
func evWant(lines []ceremony.Line, untouched ...int) []ceremony.Event {
	out := []ceremony.Event{{Kind: ceremony.EventList, Lines: lines}}
	for i, l := range lines {
		at := i + 1
		out = append(out, ceremony.Event{Kind: ceremony.EventLineBegins, Line: at})
		for n := int64(1); n <= l.Touches && !slices.Contains(untouched, at); n++ {
			out = append(out, ceremony.Event{Kind: ceremony.EventTouchWaits, Line: at, Touch: n}, ceremony.Event{Kind: ceremony.EventTouchDone, Line: at, Touch: n})
		}
		out = append(out, ceremony.Event{Kind: ceremony.EventLineDone, Line: at})
	}
	return out
}

// evStop are the events of a run that is stopped at the touch n of all.
func evStop(lines []ceremony.Line, n int) []ceremony.Event {
	all := evWant(lines)
	for i, ev := range all {
		if ev.Kind != ceremony.EventTouchWaits {
			continue
		}
		if n--; n == 0 {
			return append(slices.Clone(all[:i+1]), ceremony.Event{Kind: ceremony.EventStopped, Line: ev.Line, Touch: ev.Touch})
		}
	}
	return nil
}

func evTexts(events []ceremony.Event) string {
	var b strings.Builder
	for _, ev := range events {
		fmt.Fprintf(&b, "%s line %d touch %d maybe %t", ev.Kind, ev.Line, ev.Touch, ev.Maybe)
		if ev.Kind == ceremony.EventList {
			b.WriteString(": " + strings.Join(evLines(ev.Lines), "; "))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// evLines is each line as one text: code, card, key, subject, signatures and touches.
func evLines(lines []ceremony.Line) (out []string) {
	for _, l := range lines {
		out = append(out, fmt.Sprintf("%s|%s|%s|%s|%d-%d|%d", l.Code, l.Card, l.Key, l.Subject, l.First, l.Last, l.Touches))
	}
	return out
}

// evCounted is events without the waits that the plan does not count.
func evCounted(events []ceremony.Event) []ceremony.Event {
	return slices.DeleteFunc(slices.Clone(events), func(ev ceremony.Event) bool {
		return ev.Maybe && (ev.Kind == ceremony.EventTouchWaits || ev.Kind == ceremony.EventTouchDone)
	})
}

func (e *evWatch) are(what string, want []ceremony.Event) {
	e.t.Helper()
	if got := evCounted(e.events); !reflect.DeepEqual(got, want) {
		e.t.Errorf("%s: the events are\n%swant\n%s", what, evTexts(got), evTexts(want))
	}
	e.onlyNames()
}

// evName is what a name in an event looks like: a label, or the name of a card file or of a delegation.
var evName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,30}$`)

// onlyNames holds the events to codes and names: no serial number, fingerprint, path or sentence.
func (e *evWatch) onlyNames() {
	e.t.Helper()
	for _, ev := range e.events {
		for _, l := range ev.Lines {
			for _, s := range []string{string(l.Code), l.Card, l.Key, l.Subject} {
				if s != "" && !evName.MatchString(s) {
					e.t.Errorf("%q in the line %+v is not a code or a name", s, l)
				}
			}
			if l.Code == "" {
				e.t.Errorf("a line has no code: %+v", l)
			}
		}
	}
}

func evTouches(lines []ceremony.Line, is func(ceremony.Line) bool) (n int64) {
	for _, l := range lines {
		if is(l) {
			n += l.Touches
		}
	}
	return n
}

func evAny(ceremony.Line) bool { return true }

// evIs holds the list of a plan to the lines and the sum of its touches to what the plan counts.
func evIs(t *testing.T, p *ceremony.PlanOut, touches int64, want ...string) {
	t.Helper()
	if got := evLines(p.Lines()); !slices.Equal(got, want) {
		t.Errorf("the list is\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if n := evTouches(p.Lines(), evAny); n != touches {
		t.Errorf("the list has %d touches, the plan counts %d", n, touches)
	}
}

// evWorld is a bundle with something due: the kit of it, its run, and how nobody touches a card.
type evWorld struct {
	w    *cgW
	run  func() (*ceremony.PlanOut, error)
	miss func(card string)
}

// evStopsAtEachTouch stops a run at each touch of its plan, or at those of only, in a new world each time.
func evStopsAtEachTouch(t *testing.T, touches int, world func(t *testing.T) evWorld, only ...int) {
	t.Helper()
	for n := 1; n <= touches; n++ {
		if len(only) > 0 && !slices.Contains(only, n) {
			continue
		}
		t.Run(fmt.Sprintf("touch %d", n), func(t *testing.T) {
			x := world(t)
			e := evOn(t, x.w)
			e.missAt, e.miss = n, x.miss
			p, err := x.run()
			if err == nil {
				t.Fatalf("the run went on without the touch %d", n)
			}
			if got := evTouches(p.Lines(), evAny); got != int64(touches) {
				t.Fatalf("the list has %d touches, want %d", got, touches)
			}
			e.are("stopped", evStop(p.Lines(), n))
		})
	}
}

func evBirth(t *testing.T) evWorld { return evBirthOf(mrNew(t, 1)) }

func evBirthOf(m *mrW) evWorld {
	return evWorld{w: m.cgW, run: func() (*ceremony.PlanOut, error) { p, _, err := m.birth(); return p, err },
		miss: func(card string) { m.cards[map[string]int{"root-a": 0, "root-b": 1}[card]].NoTouch() }}
}

func TestTheEventsOfABirthOfBothMainKeys(t *testing.T) {
	x := evBirth(t)
	e := evOn(t, x.w)
	p, err := x.run()
	if err != nil {
		t.Fatalf("%v\n%s", err, x.w.console)
	}
	evIs(t, p, p.Plan.Touches,
		"check-management-key|root-a|B||0-0|1", "check-management-key|root-b|C||0-0|1",
		"write-placeholder|root-a|B||0-0|1", "make-key|root-a|B||0-0|1", "write-placeholder|root-b|C||0-0|1", "make-key|root-b|C||0-0|1",
		"sign-own-names|root-a|B||1-1|1", "sign-end-notices|root-a|B||2-3|2", "sign-own-names|root-b|C||4-4|1", "sign-end-notices|root-b|C||5-6|2",
		"certify-key|root-a|B|C|7-7|1", "certify-key||A|B|8-8|0", "certify-key||A|C|9-9|0")
	e.are("a whole run", evWant(p.Lines()))
}

// Two user IDs are two signatures of one line.
func TestTheEventsOfABirthWithTwoUserIDs(t *testing.T) {
	m := mrNew(t, 2)
	e := evOn(t, m.cgW)
	p, _, err := m.birth()
	if err != nil {
		t.Fatalf("%v\n%s", err, m.console)
	}
	if got := evTouches(p.Lines(), evAny); got != p.Plan.Touches || len(p.Lines()) != 13 {
		t.Errorf("%d lines with %d touches, the plan counts %d", len(p.Lines()), got, p.Plan.Touches)
	}
	e.are("a whole run", evWant(p.Lines()))
}

func TestTheEventsOfABirthOfBothMainKeysThatStopsAtEachTouch(t *testing.T) {
	evStopsAtEachTouch(t, 13, evBirth)
}

// The lines of a card that has a part of the work done are begun and done, with no touch.
func TestTheEventsOfABirthAfterAStoppedOne(t *testing.T) {
	for name, c := range map[string]struct {
		arm func(m *mrW)
		// skipped are the lines without a touch.
		skipped []ceremony.LineCode
		deletes int
	}{
		"both slots are empty, and one placeholder stands": {arm: func(m *mrW) { m.cards[0].PullBefore(rootcardtest.Point{Command: rootcardtest.GenerateKey}) }},
		"both cards hold a key":                            {arm: func(m *mrW) { m.cards[1].PullAfter(rootcardtest.Point{Command: rootcardtest.GenerateKey}) }, deletes: 2},
	} {
		t.Run(name, func(t *testing.T) {
			m := mrNew(t, 1)
			m.mdStopped(c.arm)
			m.console.Reset()
			e := evOn(t, m.cgW)
			p := m.mdPasses(c.deletes)
			lines := p.Lines()
			if n := evTouches(lines, evAny); n != p.Plan.Touches || lines[2].Code != ceremony.LineDeleteHalfBorn || lines[3].Code != ceremony.LineDeleteHalfBorn {
				t.Errorf("%d touches, the plan counts %d: %v", n, p.Plan.Touches, evLines(lines))
			}
			// the text says which touches were asked for
			var untouched []int
			said := m.console.String()
			for i, l := range lines {
				words := map[ceremony.LineCode]string{ceremony.LineDeleteHalfBorn: "to delete the key", ceremony.LineWritePlaceholder: "to write the certificate"}[l.Code]
				if words != "" && !regexp.MustCompile("touch the card "+l.Card+", .*"+words).MatchString(said) {
					untouched = append(untouched, i+1)
				}
			}
			if c.deletes == 0 && !slices.Equal(untouched, []int{3, 4, 5}) {
				t.Errorf("the lines %v had no touch", untouched)
			}
			e.are("a whole run", evWant(lines, untouched...))
			if e.waits != strings.Count(said, "touch the card ") {
				t.Errorf("%d touches told, %d said", e.waits, strings.Count(said, "touch the card "))
			}
		})
	}
	// the two deletes
	evStopsAtEachTouch(t, 15, func(t *testing.T) evWorld {
		m := mrNew(t, 1)
		m.mdStopped(func(m *mrW) { m.cards[1].PullAfter(rootcardtest.Point{Command: rootcardtest.GenerateKey}) })
		return evBirthOf(m)
	}, 3, 4)
}

func evStandby(revoked string) func(t *testing.T) evWorld {
	return func(t *testing.T) evWorld {
		s := msrNew(t, revoked)
		return evWorld{w: s.cgW, run: func() (*ceremony.PlanOut, error) { p, _, err := s.bear(); return p, err },
			miss: func(card string) {
				s.cards[map[string]uint32{"root-a": 101, "root-b": 202, "root-c": 303}[card]].NoTouch()
			}}
	}
}

func TestTheEventsOfABirthOfANewStandby(t *testing.T) {
	for revoked, c := range map[string]struct{ card, key string }{"B": {"root-b", "C"}, "C": {"root-a", "B"}} {
		t.Run("after "+revoked, func(t *testing.T) {
			x := evStandby(revoked)(t)
			e := evOn(t, x.w)
			p, err := x.run()
			if err != nil {
				t.Fatalf("%v\n%s", err, x.w.console)
			}
			evIs(t, p, p.Plan.Touches,
				"check-management-key|root-c|D||0-0|1", "write-placeholder|root-c|D||0-0|1", "make-key|root-c|D||0-0|1",
				"sign-own-names|root-c|D||1-1|1", "sign-end-notices|root-c|D||2-3|2",
				"certify-key|"+c.card+"|"+c.key+"|D|4-4|1", "certify-key||A|D|5-5|0")
			e.are("a whole run", evWant(p.Lines()))
		})
	}
}

func TestTheEventsOfABirthOfANewStandbyThatStopsAtEachTouch(t *testing.T) {
	evStopsAtEachTouch(t, 7, evStandby("C"))
}

func evAdoption(t *testing.T) evWorld {
	w := rrNew(t, rootcardtest.Options{})
	return evWorld{w: w.cgW, run: func() (*ceremony.PlanOut, error) { p, _, err := w.adopt(rrSomeone()); return p, err },
		miss: func(string) { w.card.NoTouch() }}
}

func TestTheEventsOfAnAdoptionOfARootCard(t *testing.T) {
	x := evAdoption(t)
	e := evOn(t, x.w)
	p, err := x.run()
	if err != nil {
		t.Fatalf("%v\n%s", err, x.w.console)
	}
	// the plan counts no touches; its words name the one
	evIs(t, p, 1, "seal-card-secrets|root-a|||0-0|0", "set-puk|root-a|||0-0|0", "set-management-key|root-a|||0-0|0",
		"check-management-key|root-a|||0-0|1", "otp-off|root-a|||0-0|0")
	e.are("a whole run", evWant(p.Lines()))
	// a card may ask for a touch of its present management key
	want := []ceremony.Event{{Kind: ceremony.EventTouchWaits, Line: 3, Maybe: true}, {Kind: ceremony.EventTouchDone, Line: 3, Maybe: true}}
	got := slices.DeleteFunc(slices.Clone(e.events), func(ev ceremony.Event) bool { return !ev.Maybe })
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the waits that are not counted:\n%s", evTexts(got))
	}
}

func TestTheEventsOfAnAdoptionOfARootCardThatStops(t *testing.T) {
	evStopsAtEachTouch(t, 1, evAdoption)
	t.Run("at the touch that is not counted", func(t *testing.T) {
		w := rrNew(t, rootcardtest.Options{ManagementKey: rrKey(rrOwnMK), ManagementKeyTouch: true})
		w.card.NoTouch()
		e := evOn(t, w.cgW)
		if _, _, err := w.adopt(&rrPerson{pass: rrPass, key: rrOwnMK}); err == nil {
			t.Fatal("the run went on without a touch")
		}
		if last := e.events[len(e.events)-1]; !reflect.DeepEqual(last, ceremony.Event{Kind: ceremony.EventStopped, Line: 3, Maybe: true}) {
			t.Errorf("the events:\n%s", evTexts(e.events))
		}
	})
	t.Run("at a line without a touch", func(t *testing.T) {
		w := rrNew(t, rootcardtest.Options{})
		w.otp.lost = true
		e := evOn(t, w.cgW)
		p, _, err := w.adopt(rrSomeone())
		if err == nil {
			t.Fatal("the run went on")
		}
		want := evWant(p.Lines())
		want[len(want)-1] = ceremony.Event{Kind: ceremony.EventStopped, Line: 5}
		e.are("stopped", want)
	})
}

// An adoption that finishes a stopped one seals nothing. When the card has the new key already, its check has no touch of its own.
func TestTheEventsOfAnAdoptionThatFinishesAStoppedOne(t *testing.T) {
	for name, c := range map[string]struct {
		stop      func(w *rrW)
		untouched []int
	}{
		"the card has the new secrets": {func(w *rrW) { w.card.NoTouch() }, []int{3}},
		"the card has the old secrets": {func(w *rrW) { w.card.PullBefore(rootcardtest.Point{Command: rootcardtest.ChangeReference, N: 1}) }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			w := rrNew(t, rootcardtest.Options{})
			c.stop(w)
			p, _, err := w.adopt(rrSomeone())
			if err == nil {
				t.Fatal("the run went on")
			}
			w.card.Insert()
			w.card.Touch()
			e := evOn(t, w.cgW)
			w.finish(name, p.Name, rrSomeone())
			lines := e.events[0].Lines
			want := []string{"set-puk|root-a|||0-0|0", "set-management-key|root-a|||0-0|0", "check-management-key|root-a|||0-0|1", "otp-off|root-a|||0-0|0"}
			if got := evLines(lines); !slices.Equal(got, want) {
				t.Errorf("the list is %v", got)
			}
			e.are("a whole run", evWant(lines, c.untouched...))
		})
	}
}

func TestTheEventsOfARunThatIsNotConfirmed(t *testing.T) {
	m := mrNew(t, 1)
	m.typed = "00000000"
	e := evOn(t, m.cgW)
	if _, _, err := m.birth(); !errors.Is(err, ceremony.ErrNotConfirmed) {
		t.Fatalf("%v", err)
	}
	if len(e.events) != 0 {
		t.Errorf("a run that nobody confirmed told\n%s", evTexts(e.events))
	}
}

// A stop at a question to the person is at no line.
func TestTheEventsOfAStopBetweenTwoLines(t *testing.T) {
	m := mrNew(t, 1)
	m.answer = "no"
	e := evOn(t, m.cgW)
	p, _, err := m.birth()
	if err == nil {
		t.Fatal("the run went on after no")
	}
	want := evWant(p.Lines())
	at := slices.IndexFunc(want, func(ev ceremony.Event) bool { return ev.Kind == ceremony.EventLineBegins && ev.Line == 7 })
	e.are("stopped", append(want[:at:at], ceremony.Event{Kind: ceremony.EventStopped}))
}

// A panic in the run tells the stop too, and goes on.
func TestTheEventsOfARunThatPanics(t *testing.T) {
	m := mrNew(t, 1)
	m.onYes = func() { panic("test") }
	e := evOn(t, m.cgW)
	func() {
		defer func() { _ = recover() }()
		_, _, _ = m.birth()
	}()
	if n := len(e.events); n == 0 || e.events[n-1].Kind != ceremony.EventStopped {
		t.Errorf("the events:\n%s", evTexts(e.events))
	}
}

// evSame is a text without what differs between two runs with new keys.
func evSame(text string) string {
	return regexp.MustCompile(`[0-9A-Fa-f]{8,}`).ReplaceAllString(text, "#")
}

// The listener changes nothing: the words and the transcript of a run are the same without one, and with one that panics or writes into the list.
func TestTheEventsChangeNothingInTheRun(t *testing.T) {
	texts := map[string][2]string{}
	for name, hear := range map[string]func(ceremony.Event){
		"nobody":      nil,
		"a panic":     func(ceremony.Event) { panic("test") },
		"a new value": func(ev ceremony.Event) { clear(ev.Lines) },
	} {
		w := rrNew(t, rootcardtest.Options{})
		w.events = hear
		p, done, err := w.adopt(rrSomeone())
		w.adopted(name, done, err)
		texts[name] = [2]string{evSame(w.console.String()), evSame(string(w.read("history/" + p.Name + "/" + files.TranscriptFile)))}
	}
	for name, got := range texts {
		if got != texts["nobody"] {
			t.Errorf("%s: the texts differ:\n%s\nwant\n%s", name, got, texts["nobody"])
		}
	}
	t.Run("and in a birth", func(t *testing.T) {
		var texts []string
		for _, listens := range []bool{false, true} {
			x := evBirth(t)
			if listens {
				evOn(t, x.w)
			}
			if _, err := x.run(); err != nil {
				t.Fatal(err)
			}
			texts = append(texts, strings.ReplaceAll(evSame(x.w.console.String()), x.w.root, ""))
		}
		if texts[0] != texts[1] {
			t.Errorf("the words differ:\n%s\nwant\n%s", texts[1], texts[0])
		}
	})
}
