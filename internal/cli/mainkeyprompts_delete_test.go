//go:build linux

package cli

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/wanted"
)

// The delete of the keys of a stopped birth through the command, on two simulated root cards and a scripted terminal. The names hold
// MainKeyBirthThroughTheCommand.

// mkbStopped runs the saved plan with the lines, which must stop it, closes the ceremony and makes the plan of the next birth.
func mkbStopped(t *testing.T, m *mkbRig, lines ...string) {
	t.Helper()
	if r := m.run(crTerm(lines...), nil, m.flags()...); r.code == ExitOK {
		t.Fatalf("the run did not stop: %q", r.stderr)
	}
	m.k.close(m.path, m.digest)
	m.k.c.now = m.k.c.now.Add(time.Second)
	m.path, m.digest = m.k.plan()
}

// slotHolds reports whether the slot of the birth of the card holds a key.
func (m *mkbRig) slotHolds(serial uint32) bool {
	m.k.c.t.Helper()
	state, err := m.cards[serial].Open(rootcard.JobSign).Look(m.k.c.t.Context())
	if err != nil {
		m.k.c.t.Fatal(err)
	}
	for _, s := range state.Slots {
		if s.Slot == "83" {
			return s.Key == rootcard.Yes
		}
	}
	m.k.c.t.Fatal("the card has no slot 83")
	return false
}

// deletes counts the delete commands that both cards received.
func (m *mkbRig) deletes() int {
	return m.cards[101].Received(rootcardtest.DeleteKey) + m.cards[202].Received(rootcardtest.DeleteKey)
}

func TestAMainKeyBirthThroughTheCommandDeletesTheKeysOfAStoppedBirth(t *testing.T) {
	m := mkbNew(t)
	// the second card is pulled right after it made its key, so the stopped birth wrote down one key of the two
	m.cards[202].PullAfter(rootcardtest.Point{Command: rootcardtest.GenerateKey})
	mkbStopped(t, m, adNewPass, rcaPass, rcaPass, rcaPIN, mkbPIN, "yes")
	m.cards[202].Insert()
	if !m.slotHolds(101) || !m.slotHolds(202) || m.deletes() != 0 {
		t.Fatal("the stopped birth did not leave a key on each card")
	}

	// only the whole answer deletes, and the word alone is not it when a key was not written down: both cards stay as they are
	before := m.writes()
	entries := []string{adNewPass, rcaPass, rcaPass, rcaPIN, mkbPIN}
	var said string
	for _, no := range []struct {
		name string
		last []string
	}{{"an empty line", []string{""}}, {"yes", []string{"yes"}}, {"other characters", []string{"delete 00000000"}},
		{"the end of input", nil}, {"the word alone", []string{"delete"}}} {
		t.Run(no.name, func(t *testing.T) {
			term := crTerm(append(slices.Clone(entries), no.last...)...)
			r := m.run(term, nil, m.flags()...)
			if r.code == ExitOK || term.asked != 6 || !strings.Contains(term.written, "To go on, type the word delete.") {
				t.Errorf("(%d, %q), %d entries, %q", int(r.code), r.stderr, term.asked, term.written)
			}
			if m.writes() != before || m.deletes() != 0 || !m.slotHolds(101) || !m.slotHolds(202) {
				t.Error("a card was changed")
			}
			said = r.stderr
			m.noSecret(r, term)
		})
	}

	// the answer is made from the digest of the one key that was not written down, as a person reads it
	found := regexp.MustCompile(`serial 202, slot 83, public key SHA-256 ([0-9a-f]{64}),`).FindStringSubmatch(said)
	if found == nil {
		t.Fatalf("no digest in %q", said)
	}
	term := crTerm(append(slices.Clone(entries), "delete "+found[1][:8], "yes")...)
	r := m.run(term, nil, m.flags()...)
	if r.code != ExitOK || term.asked != 7 || !strings.Contains(r.stderr, "is recorded") {
		t.Fatalf("the run: (%d, %q), %d entries", int(r.code), r.stderr, term.asked)
	}
	m.noSecret(r, term)
	_, question, asked := strings.Cut(term.written, "To be deleted")
	question, _, ended := strings.Cut(question, "(it is not shown)")
	if !asked || !ended {
		t.Fatalf("no question for the delete: %q", term.written)
	}
	for _, want := range []string{
		"key B, on the root card root-a, serial 101, slot 83, public key SHA-256:\n",
		"key C, on the root card root-b, serial 202, slot 83, public key SHA-256:\n",
		"The delete cannot be undone.", "Anything else stops and no card is changed",
	} {
		if !strings.Contains(question, want) {
			t.Errorf("the question does not say %q: %q", want, question)
		}
	}
	// only the second key was not written down: the question warns there, names the stopped birth and does not say the answer
	warn := regexp.MustCompile(`The stopped birth history/\S+-apply did not write this key down\.\n` +
		`.*cannot tell this key from a finished key of another bundle, or of a newer copy of this bundle\.\n` +
		`.*If any birth ended well on this card since that stopped ceremony, stop here\.\n`)
	if at := warn.FindAllStringIndex(question, -1); len(at) != 1 || at[0][0] < strings.Index(question, "key C,") {
		t.Errorf("the warning: %v in %q", at, question)
	}
	if strings.Contains(question, "attestation") || strings.Contains(question, "delete "+found[1][:8]) {
		t.Errorf("the question reassures or says the whole answer: %q", question)
	}
	// each digest of the run stands in the question in groups
	digests := regexp.MustCompile(`public key SHA-256 ([0-9a-f]{64}),`).FindAllStringSubmatch(r.stderr, -1)
	joined := strings.NewReplacer(" ", "", "\n", "").Replace(question)
	grouped := regexp.MustCompile(`\n(    (?:[0-9a-f]{4} ){7}[0-9a-f]{4}\n){2}`).FindAllString(question, -1)
	if len(digests) != 2 || len(grouped) != 2 || !strings.Contains(joined, digests[0][1]) || !strings.Contains(joined, digests[1][1]) {
		t.Errorf("the digests %v in %q", digests, question)
	}
	if m.cards[101].Received(rootcardtest.DeleteKey) != 1 || m.cards[202].Received(rootcardtest.DeleteKey) != 1 {
		t.Errorf("%d deletes", m.deletes())
	}
	if h := m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}

func TestAMainKeyBirthThroughTheCommandDeletesRecordedKeysWithTheWordAlone(t *testing.T) {
	m := mkbNew(t)
	mkbStopped(t, m, adNewPass, rcaPass, rcaPass, rcaPIN, mkbPIN, "no")
	term := crTerm(adNewPass, rcaPass, rcaPass, rcaPIN, mkbPIN, "delete", "yes")
	r := m.run(term, nil, m.flags()...)
	if r.code != ExitOK || term.asked != 7 || m.deletes() != 2 {
		t.Fatalf("the run: (%d, %q), %d entries, %d deletes", int(r.code), r.stderr, term.asked, m.deletes())
	}
	if !strings.Contains(term.written, "Type the word delete to go on.") || strings.Contains(term.written, "did not write") ||
		strings.Contains(term.written, "first 8 characters") {
		t.Errorf("the question: %q", term.written)
	}
}

func TestAMainKeyBirthThroughTheCommandAsksNoDeleteOfEmptySlots(t *testing.T) {
	m := mkbNew(t)
	// the first card is pulled before it makes its key, so neither card holds one
	m.cards[101].PullBefore(rootcardtest.Point{Command: rootcardtest.GenerateKey})
	mkbStopped(t, m, adNewPass, rcaPass, rcaPass, rcaPIN, mkbPIN, "yes")
	m.cards[101].Insert()
	term := m.straight()
	r := m.run(term, nil, m.flags()...)
	if r.code != ExitOK || term.asked != 6 || strings.Contains(term.written, "delete") {
		t.Fatalf("the run: (%d, %q), %d entries, %q", int(r.code), r.stderr, term.asked, term.written)
	}
	if !strings.Contains(r.stderr, "there is nothing to delete there") || m.deletes() != 0 {
		t.Errorf("the plan held no key of the stopped birth, or one was deleted: %q", r.stderr)
	}
}

func TestAMainKeyBirthThroughTheCommandDeletesNothingWithTheSwitchOff(t *testing.T) {
	m := mkbNew(t)
	mkbStopped(t, m, adNewPass, rcaPass, rcaPass, rcaPIN, mkbPIN, "no")
	before := m.writes()
	t.Cleanup(wanted.SetCardBornKeys(false))
	term := crTerm()
	r := m.run(term, nil, "apply", m.path, "--confirm", m.digest, "--key-dir", m.k.c.keys)
	if r.code == ExitOK || term.asked != 0 || term.written != "" || m.writes() != before || m.deletes() != 0 {
		t.Errorf("(%d, %q), %d entries", int(r.code), r.stderr, term.asked)
	}
}
