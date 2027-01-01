package ceremony_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The tests of the wait for the root cards of a birth and of the proof of their management keys, before the attempt. The names have MainKeyCards.

// calledTimes is how often the line was called on a card.
func (m *mrW) calledTimes(line string) (n int) {
	for _, l := range m.calls.log {
		if l == line {
			n++
		}
	}
	return n
}

// saysAll holds the words of the console to every string of want.
func (m *mrW) saysAll(want ...string) {
	m.t.Helper()
	for _, s := range want {
		if !strings.Contains(m.console.String(), s) {
			m.t.Errorf("the words miss %q:\n%s", s, m.console)
		}
	}
}

// transcriptHas holds the transcript of the ceremony to every string of want.
func (m *mrW) transcriptHas(p *ceremony.PlanOut, want ...string) {
	m.t.Helper()
	transcript := string(m.read("history/" + p.Name + "/transcript.txt"))
	for _, s := range want {
		if !strings.Contains(transcript, s) {
			m.t.Errorf("the transcript misses %q:\n%s", s, transcript)
		}
	}
}

// goesOn runs a birth that is due from its plan to its record.
func (m *mrW) goesOn() *ceremony.PlanOut {
	m.t.Helper()
	m.console.Reset()
	m.asked, m.changes, m.calls.log = nil, nil, nil
	m.now = m.now.Add(time.Minute)
	p, _, err := m.birth()
	if err != nil {
		m.t.Fatalf("the next run: %v\n%s", err, m.console)
	}
	m.clean("after the birth")
	return p
}

func TestTheMainKeyCardsAreProvenBeforeTheAttempt(t *testing.T) {
	m := mrNew(t, 1)
	// the PIN of a card is asked right after the proof of its management key
	var early []string
	m.onPIN = func() {
		early = append(early, fmt.Sprintf("%d %d %t", m.calledTimes("B:prove"), m.calledTimes("C:prove"), m.exists("history/20261127T150000Z-apply/attempt.json")))
	}
	p, _, err := m.birth()
	if err != nil {
		t.Fatalf("%v\n%s", err, m.console)
	}
	if p.Name != "20261127T150000Z-apply" || !slices.Equal(early, []string{"1 0 false", "1 1 false"}) {
		t.Errorf("%s: the proofs and the attempt at each PIN: %v", p.Name, early)
	}
	// one proof of each card in the whole run, and each is a touch of the plan
	if m.calledTimes("B:prove") != 1 || m.calledTimes("C:prove") != 1 || len(m.changes) != 0 {
		t.Errorf("proofs %d and %d, %d changes of the cards", m.calledTimes("B:prove"), m.calledTimes("C:prove"), len(m.changes))
	}
	if n := strings.Count(m.console.String(), fmt.Sprintf(" of %d:", p.Touches)); int64(n) != p.Touches {
		t.Errorf("%d touches asked, the plan has %d", n, p.Touches)
	}
	m.transcriptHas(p, "touch 1 of ", "touch 2 of ", "no attempt is open yet: a touch that is missed now ends the run, with no card changed and nothing to close")
	words := strings.Join(p.Words(), "\n")
	for _, s := range []string{"touches 1 and 2 prove the management keys of the two cards before an attempt is opened: one that is missed ends the run, changes no card and leaves nothing to close",
		"a touch that is missed after them stops the birth"} {
		if !strings.Contains(words, s) {
			t.Errorf("the plan misses %q", s)
		}
	}
	for _, s := range []string{"test touch", "free"} {
		if strings.Contains(words+m.console.String(), s) {
			t.Errorf("the words hold %q", s)
		}
	}
}

func TestTheMainKeyCardsAMissedProofLeavesNothing(t *testing.T) {
	for i, name := range []string{"root-a", "root-b"} {
		t.Run(name, func(t *testing.T) {
			m := mrNew(t, 1)
			m.cards[i].NoTouch()
			p, found := m.mkyPlan()
			m.refused(p, found, "the root card "+name+" was not touched in time", "no attempt was opened, so there is nothing to close", "no card was changed")
			if out := m.console.String(); !strings.Contains(out, fmt.Sprintf("touch %d of ", i+1)) || strings.Contains(out, fmt.Sprintf("touch %d of ", i+2)) {
				t.Errorf("the run did not end at touch %d:\n%s", i+1, out)
			}
			// the touch is asked for once
			if n := m.calledTimes([]string{"B", "C"}[i] + ":prove"); n != 1 {
				t.Errorf("%d proofs", n)
			}
			if m.exists("history/" + p.Name) {
				t.Error("a folder of the ceremony stands")
			}
			m.clean("after the missed touch")
			m.cards[i].Touch()
			m.goesOn()
		})
	}
}

// Another key than that of the sealed file is not taken for a missed touch.
func TestTheMainKeyCardsAWrongManagementKey(t *testing.T) {
	m := mrNew(t, 1)
	m.cards[1] = rootcardtest.New(t, rootcardtest.Options{Serial: 202, PIN: string(mmkPINs[1]), PUK: "87654321", ManagementKey: mmkKeys[0]})
	p, found := m.mkyPlan()
	m.refused(p, found, "the root card root-b does not have the management key of its sealed file", "nothing to close")
}

// mrCards is what is wrong with the connected cards, and what the person does.
type mrCards struct {
	set  func(m *mrW) // before the run
	mend func(m *mrW) // what the person does when asked
	says []string     // the words of the wait, on the console
	ask  func(ask ceremony.MainKeyCards) bool
	kind string // the reason of the refusal when the person gives up
}

func mrCardCases() map[string]mrCards {
	missing := func(serials ...string) func(ask ceremony.MainKeyCards) bool {
		return func(ask ceremony.MainKeyCards) bool {
			var got []string
			for _, c := range ask.Missing {
				got = append(got, c.Serial)
			}
			return slices.Equal(got, serials) && ask.Connected == 0
		}
	}
	return map[string]mrCards{
		"no card": {
			set:  func(m *mrW) { m.usb.cards = nil },
			mend: func(m *mrW) { m.usb.cards = []string{"101", "202"} },
			says: []string{"the root card root-a, serial 101, and the root card root-b, serial 202, are wanted: no card is connected"},
			ask:  missing("101", "202"), kind: "card-unknown",
		},
		"a missing card": {
			set:  func(m *mrW) { m.usb.unplug("202") },
			mend: func(m *mrW) { m.usb.plug("202") },
			says: []string{"the root card root-b, serial 202, is wanted: the root card root-a, serial 101, is there"},
			ask:  missing("202"), kind: "card-unknown",
		},
		"a wrong card": {
			set:  func(m *mrW) { m.usb.cards = []string{"101", "987654"} },
			mend: func(m *mrW) { m.usb.cards = []string{"101", "202"} },
			says: []string{"the root card root-b, serial 202, is wanted: the root card root-a, serial 101, is there; a card that no card file of this bundle names is there and takes no part"},
			ask: func(ask ceremony.MainKeyCards) bool {
				return missing("202")(ask) && ask.Unknown && len(ask.TakeOut) == 0
			}, kind: "card-unknown",
		},
		"a third card": {
			set:  func(m *mrW) { m.usb.plug("987654") },
			mend: func(m *mrW) { m.usb.unplug("987654") },
			says: []string{"3 cards are connected, at USB ports 3-1, 3-2, 3-3, and only the root cards root-a and root-b take part: take out every other card, " +
				"because a YubiKey can type characters when it is touched, and they would go into a question that has one try, such as the one for a PIN"},
			ask: func(ask ceremony.MainKeyCards) bool {
				return ask.Connected == 3 && len(ask.Missing) == 0 && len(ask.All) == 2 && ask.All[0].Card == "root-a" && ask.All[1].Card == "root-b"
			}, kind: "card-unknown",
		},
		"a card held by another program": {
			set:  func(m *mrW) { m.usb.held = []string{"202"} },
			mend: func(m *mrW) { m.usb.held = nil },
			says: []string{"the root card root-b, serial 202, is wanted: the root card root-a, serial 101, is there; not every port could be read. " +
				"USB port 3-2: another program may hold the card there"},
			ask: func(ask ceremony.MainKeyCards) bool {
				return missing("202")(ask) && !ask.Unknown && strings.Contains(ask.Unread, "USB port 3-2")
			}, kind: "card-held",
		},
	}
}

func TestTheMainKeyCardsWaitForThePerson(t *testing.T) {
	for name, c := range mrCardCases() {
		t.Run(name, func(t *testing.T) {
			m := mrNew(t, 1)
			m.usb = &mrUSB{cards: []string{"101", "202"}}
			c.set(m)
			// the second time the change is done
			m.onCards = func(n int) error {
				if n == 2 {
					c.mend(m)
				}
				return nil
			}
			p, _, err := m.birth()
			if err != nil {
				t.Fatalf("%v\n%s", err, m.console)
			}
			if len(m.changes) != 2 || !c.ask(m.changes[0]) || !slices.Equal(m.asked[:3], []string{"cards", "cards", "sealed"}) {
				t.Errorf("asked %v, changes %+v", m.asked, m.changes)
			}
			m.saysAll(c.says...)
			m.transcriptHas(p, c.says...)
			m.clean("after the birth")
			if strings.Contains(m.console.String(), "987654") {
				t.Errorf("the serial number of a foreign card is shown:\n%s", m.console)
			}
		})
	}
}

func TestTheMainKeyCardsThePersonGivesUp(t *testing.T) {
	for name, c := range mrCardCases() {
		t.Run(name, func(t *testing.T) {
			m := mrNew(t, 1)
			m.usb = &mrUSB{cards: []string{"101", "202"}}
			c.set(m)
			p, found := m.mkyPlan()
			before, writes := m.tree(), m.writes()
			_, err := m.run(p, found)
			var refused *ceremony.RefusedError
			var backend *ceremony.BackendError
			var reasons []string
			switch {
			case errors.As(err, &refused):
				reasons = refused.Reasons
			case errors.As(err, &backend):
				reasons = backend.Reasons
			}
			if !slices.Equal(reasons, []string{c.kind}) || !strings.Contains(err.Error(), "no card was changed") || strings.Contains(err.Error(), "987654") {
				t.Errorf("reasons %v: %v", reasons, err)
			}
			// as many questions as at the birth of a company, and nothing else is asked
			if !slices.Equal(m.asked, []string{"cards", "cards", "cards"}) || m.births != 0 || m.signs != 0 || m.writes() != writes || len(m.tree()) != len(before) {
				t.Errorf("asked %v, %d and %d openings", m.asked, m.births, m.signs)
			}
			m.noSecret(err)
			c.mend(m)
			m.goesOn()
		})
	}
}

// A connected card that takes no part is named by its card file.
func TestTheMainKeyCardsNameAWrongCardByItsFile(t *testing.T) {
	s := msrNew(t, "B")
	s.usb = &mrUSB{cards: []string{"202", "101"}}
	s.onCards = func(int) error { s.usb.cards = []string{"202", "303"}; return nil }
	p, done, err := s.bear()
	if err != nil {
		t.Fatalf("%v\n%s", err, s.console)
	}
	if len(s.changes) != 1 || !slices.Equal(s.changes[0].TakeOut, []string{"root-a"}) || s.changes[0].Unknown ||
		!slices.Equal(s.changes[0].Missing, []ceremony.MainKeyCardName{{Card: "root-c", Serial: "303"}}) {
		t.Errorf("%+v", s.changes)
	}
	s.transcriptHas(p, "the root card root-c, serial 303, is wanted: the root card root-b, serial 202, is there; the card root-a is there and takes no part")
	if len(done.Roots) != 1 {
		t.Errorf("roots %+v", done.Roots)
	}
}

// A card that goes after its proof is waited for before the attempt. The PIN that was typed is sent once the card is back.
func TestTheMainKeyCardsTakenOutAfterTheProof(t *testing.T) {
	start := func(t *testing.T) *mrW {
		m := mrNew(t, 1)
		m.usb = &mrUSB{cards: []string{"101", "202"}}
		pins := 0
		m.onPIN = func() {
			if pins++; pins == 2 {
				m.usb.unplug("101")
			}
		}
		return m
	}
	t.Run("and put back", func(t *testing.T) {
		m := start(t)
		m.onCards = func(int) error { m.usb.plug("101"); return nil }
		p, _, err := m.birth()
		if err != nil {
			t.Fatalf("%v\n%s", err, m.console)
		}
		if want := []string{"sealed", "sealed", "pin root-a", "pin root-b", "cards", "yes"}; !slices.Equal(m.asked, want) {
			t.Errorf("asked %v", m.asked)
		}
		if m.calledTimes("B:prove") != 1 || m.calledTimes("C:prove") != 1 {
			t.Error("a management key was proven again")
		}
		m.transcriptHas(p, "the root card root-a, serial 101, is wanted: the root card root-b, serial 202, is there")
	})
	t.Run("and not put back", func(t *testing.T) {
		m := start(t)
		p, found := m.mkyPlan()
		m.refused(p, found, "the root card root-a, serial 101, was not found: the root card root-b, serial 202, is there")
		if m.calledTimes("C:unlock") != 0 {
			t.Error("the PIN was sent while a card was missing")
		}
		m.onPIN, m.usb = nil, nil
		m.goesOn()
	})
	t.Run("and the card has another key in the slot", func(t *testing.T) {
		m := start(t)
		m.onCards = func(int) error {
			m.usb.plug("101")
			m.calls.look = func(label string, st *rootcard.State) {
				for i := range st.Slots {
					if label == "B" && st.Slots[i].Slot == "83" {
						st.Slots[i].Key = rootcard.Yes
					}
				}
			}
			return nil
		}
		p, found := m.mkyPlan()
		m.refused(p, found, "slot 83 of the root card root-a, serial 101, is not as it was before the plan was shown: run apply again")
	})
}

func TestTheMainKeyCardsTheQuestionFails(t *testing.T) {
	broken := errors.New("test: the terminal is gone")
	for name, c := range map[string]struct {
		does func() error
		says string
	}{
		"an error":  {func() error { return broken }, "the change of the connected cards"},
		"a panic":   {func() error { panic("test") }, "nothing was written"},
		"cancelled": {func() error { return context.Canceled }, context.Canceled.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			m := mrNew(t, 1)
			m.usb = &mrUSB{cards: []string{"101"}}
			m.onCards = func(int) error { return c.does() }
			p, found := m.mkyPlan()
			m.refused(p, found, c.says)
			if len(m.changes) != 1 {
				t.Errorf("%d questions", len(m.changes))
			}
		})
	}
}

// The birth of one new standby waits for the same two cards. Its first touch is that of the new card, and the card that only signs is touched for its
// signature alone.
func TestTheMainKeyCardsOfAStandby(t *testing.T) {
	t.Run("the touch that is missed", func(t *testing.T) {
		s := msrNew(t, "B")
		s.cards[303].NoTouch()
		p, found := s.mkyPlan()
		s.refused(p, found, "the root card root-c was not touched in time", "no attempt was opened, so there is nothing to close")
		if !slices.Equal(s.asked, []string{"sealed"}) || strings.Contains(s.console.String(), "touch 2 of") {
			t.Errorf("asked %v\n%s", s.asked, s.console)
		}
		s.cards[303].Touch()
		s.calls.log = nil
		s.now = s.now.Add(time.Minute)
		before := writesTo(s.cards[s.published])
		p, done, err := s.bear()
		if err != nil {
			t.Fatalf("the next run: %v\n%s", err, s.console)
		}
		s.held(p, done, before)
		if s.calledTimes("D:prove") != 1 || s.calledTimes("C:prove") != 0 || s.calledTimes("C:sign") != 1 {
			t.Errorf("the calls: %v", s.calls.log)
		}
		if words := strings.Join(p.Words(), "\n"); !strings.Contains(words, "touch 1 proves the management key of the root card root-c before an attempt is opened: "+
			"when it is missed, the run ends, changes no card and leaves nothing to close") {
			t.Errorf("the plan:\n%s", words)
		}
	})
	t.Run("the card of the published key goes while its PIN is typed", func(t *testing.T) {
		for _, back := range []bool{true, false} {
			s := msrNew(t, "B")
			s.usb = &mrUSB{cards: []string{"202", "303"}}
			s.onPIN = func() {
				s.onPIN = nil // only at the first PIN
				s.usb.unplug("202")
			}
			if back {
				s.onCards = func(int) error { s.usb.plug("202"); return nil }
				if _, _, err := s.bear(); err != nil {
					t.Fatalf("%v\n%s", err, s.console)
				}
				if want := []string{"sealed", "pin root-b", "cards", "pin root-c", "yes"}; !slices.Equal(s.asked, want) {
					t.Errorf("asked %v", s.asked)
				}
				continue
			}
			p, found := s.mkyPlan()
			s.refused(p, found, "the root card root-b, serial 202, was not found: the root card root-c, serial 303, is there")
			if s.calledTimes("C:unlock") != 0 {
				t.Error("the PIN was sent while its card was missing")
			}
		}
	})
	t.Run("the card of the published key is missing", func(t *testing.T) {
		s := msrNew(t, "B")
		s.usb = &mrUSB{cards: []string{"303"}}
		p, found := s.mkyPlan()
		s.refused(p, found, "the root card root-b, serial 202, was not found: the root card root-c, serial 303, is there")
		if len(s.changes) != 3 {
			t.Errorf("%d questions", len(s.changes))
		}
	})
}
