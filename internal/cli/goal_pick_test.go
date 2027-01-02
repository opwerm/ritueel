//go:build linux

package cli

import (
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The list of new cards at a terminal, with a person who reads first and then types.

// mgReader is a person who waits until nothing more is written and then answers the last question. The person of the other
// tests answers at once, which hides two questions that wait for the same line.
type mgReader struct {
	*mgPerson
	// answer gives the line for what was written since the last one. io.EOF as the line is the end of the input.
	answer func(news string) string
	seen   int
	line   []byte
	typed  []string
	ended  bool
	over   <-chan struct{}
}

const mgEnd = "\x04"

func (s *mgReader) Read(b []byte) (int, error) {
	for len(s.line) == 0 && !s.ended {
		select {
		case <-s.over:
			return 0, io.EOF
		case <-time.After(150 * time.Millisecond):
		}
		s.mu.Lock()
		all := s.all.String()
		s.mu.Unlock()
		if len(all) == s.seen || !mgWaits(all) {
			continue
		}
		time.Sleep(150 * time.Millisecond)
		s.mu.Lock()
		still := s.all.Len() == len(all)
		s.mu.Unlock()
		if !still {
			continue
		}
		line := s.answer(all[s.seen:])
		s.seen, s.typed = len(all), append(s.typed, line)
		s.line, s.ended = []byte(line+"\n"), line == mgEnd
	}
	if s.ended {
		return 0, io.EOF
	}
	n := copy(b, s.line[:1])
	s.line = s.line[n:]
	return n, nil
}

// mgAsks are the last lines that ask for a line.
var mgAsks = regexp.MustCompile(`(?i)(press Enter|yes or no|type stop|first 8 characters|\?) ?[^\n]*$`)

func mgWaits(all string) bool { return mgAsks.MatchString(strings.TrimRight(all, "\n")) }

const (
	mgListEnds = "Type a number and press Enter, or type stop."
	mgNotUsed  = "ritueel does not use this card"
)

// mgPickRefused is a goal at the list of two cards, of which the first one is not new. The person picks that one, and after
// that says what answer gives. It returns everything that was written.
func mgPickRefused(t *testing.T, after func(news string) string) (string, []string, result) {
	t.Helper()
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	m.firmware = map[uint32][3]byte{mgSerials["root-a"]: {5, 7, 4}, mgSerials["root-b"]: {5, 8, 0}}
	m.roots[mgSerials["root-a"]] = rootcardtest.New(t, rootcardtest.Options{Serial: mgSerials["root-a"], PIN: "hq4tz9"})
	p := &mgPerson{t: t, m: m}
	over := make(chan struct{})
	s := &mgReader{mgPerson: p, over: over}
	picked := false
	usedUp := regexp.MustCompile(`(?m)^  (\d)\. firmware 5\.7\.4$`)
	s.answer = func(news string) string {
		if !picked {
			if strings.HasSuffix(strings.TrimSpace(news), mgListEnds) {
				if found := usedUp.FindStringSubmatch(news); found != nil {
					picked = true
					return found[1]
				}
			}
			return p.answer(news)
		}
		return after(news)
	}
	m.plug(mgSerials["root-a"], true)
	m.plug(mgSerials["root-b"], true)
	done := make(chan result, 1)
	go func() { done <- mgRun(t, m, s, &mgTerm{p: p}, []string{"keys", "make", "gpg", "--place", "cards"}) }()
	var r result
	select {
	case r = <-done:
	case <-time.After(40 * time.Second):
		p.mu.Lock()
		t.Errorf("the terminal hangs after %q: %s", s.typed, p.all.String()[max(0, p.all.Len()-1500):])
		p.mu.Unlock()
		close(over)
		select {
		case r = <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("and it does not end with the end of the input")
		}
	}
	return p.all.String(), s.typed, r
}

// After a pick that is refused the list comes back once, and the next line goes to it.
func TestARefusedPickAtTheTerminalLeadsBackToTheList(t *testing.T) {
	t.Parallel()
	other := regexp.MustCompile(`(?m)^  (\d)\. firmware 5\.8\.0$`)
	reached := false
	all, typed, _ := mgPickRefused(t, func(news string) string {
		switch last := strings.TrimSpace(news); {
		case strings.HasSuffix(last, "Press Enter to go on, or type stop."):
			return ""
		case strings.HasSuffix(last, mgListEnds):
			if found := other.FindStringSubmatch(news); found != nil {
				return found[1]
			}
		case strings.HasSuffix(last, "press Enter to skip."):
			return ""
		case strings.Contains(last, "The new card is in: firmware 5.8.0. Next you choose its PIN."):
			reached = true
		}
		return "stop"
	})
	if !reached {
		t.Errorf("the other card was not reached; typed %q:\n%s", typed, all)
	}
	// one list before the pick, and one after the refusal
	_, rest, _ := strings.Cut(all, "Which card becomes root-a?")
	before, after, found := strings.Cut(rest, mgNotUsed)
	if !found || strings.Contains(before, "Which card becomes") || strings.Count(after, "Which card becomes") != 1 {
		t.Errorf("the list is not said once: %s", rest)
	}
}

// At the words about the refused card, and at the list after them, "stop" and the end of the input end the goal.
func TestStopAndTheEndOfTheInputWorkAfterARefusedPick(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		line   string
		atList bool
	}{
		"stop at the words":             {"stop", false},
		"stop at the list":              {"stop", true},
		"end of the input at the words": {mgEnd, false},
		"end of the input at the list":  {mgEnd, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			said := false
			all, typed, r := mgPickRefused(t, func(news string) string {
				if tc.atList && !said && strings.Contains(news, mgNotUsed) {
					said = true
					return ""
				}
				return tc.line
			})
			if r.code == ExitOK || len(typed) == 0 || typed[len(typed)-1] != tc.line {
				t.Errorf("(%d) typed %q:\n%s", int(r.code), typed, all)
			}
		})
	}
}
