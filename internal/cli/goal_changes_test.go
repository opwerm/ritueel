//go:build linux

package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// `ritueel cards lost` and `ritueel keys add` from start to end, on keys that `ritueel keys make gpg` made, and then the
// commands of "Same as" on a copy of the folder as it was before. The helpers start with mg, as those of the first goal.

// mgMade is a computer with keys on two root cards and the card day-a, and a new card day-b.
func mgMade(t *testing.T) *mgComputer {
	t.Helper()
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	if r, _, _ := mgMake(t, m, nil); r.code != ExitOK {
		t.Fatalf("keys make gpg: (%d)\n%s\n%s", int(r.code), r.stdout, r.stderr)
	}
	m.second = mgDayB(t, m, "123456")
	return m
}

func mgDayB(t *testing.T, m *mgComputer, userPIN string) *crCard {
	t.Helper()
	serial := mgSerials["day-b"]
	m.mg[serial] = mgNewWithPINs(t, []byte("not read")).mg[mgSerials["day-a"]]
	card := crNewCard(t, m.now, openpgpcardtest.Options{Serial: fmt.Sprint(serial), UserPIN: userPIN, AdminPIN: stFactory})
	card.number = int64(serial)
	return card
}

// mgGoal runs a goal command with the person.
func mgGoal(t *testing.T, m *mgComputer, say func(string) (string, bool), args ...string) (result, *mgTerm) {
	t.Helper()
	p := &mgPerson{t: t, m: m, say: say}
	term := &mgTerm{p: p}
	r := adRun(t, func(e *Env) {
		e.Goals, e.Home, e.Terminal, e.Stdin, e.StdinIsTerminal, e.Now = m.computer(), m.home, term, p, true, m.clock
		e.Stderr = io.MultiWriter(e.Stderr, p)
	}, args...)
	return r, term
}

// mgChange runs a goal command that changes the keys, and then its commands of "Same as" on a copy of the folder as it was
// before, and compares the plans and the records.
func mgChange(t *testing.T, m *mgComputer, args ...string) {
	t.Helper()
	bundle := m.bundle()
	copied := filepath.Join(t.TempDir(), "copy")
	mgCopy(t, bundle, copied)
	old := len(mgHistory(t, bundle))

	r, term := mgGoal(t, m, nil, args...)
	t.Logf("standard error:\n%s\nstandard output:\n%s", r.stderr, r.stdout)
	if r.code != ExitOK {
		t.Fatalf("%q: (%d)", args, int(r.code))
	}
	mgNoSecret(t, r, term)
	same := mgSameLines(r.stdout)
	before := mgHistory(t, bundle)[old:]
	if len(same) == 0 || len(same) != len(before) {
		t.Fatalf("%d commands and %d ceremonies", len(same), len(before))
	}

	// the wanted files as the goal left them
	if err := os.RemoveAll(filepath.Join(copied, "want")); err != nil {
		t.Fatal(err)
	}
	mgCopy(t, filepath.Join(bundle, "want"), filepath.Join(copied, "want"))
	// the new card again, with the PIN that no command sets
	m.second = mgDayB(t, m, mgDayPIN)
	p := &mgPerson{t: t, m: m}
	for i, line := range same {
		args := strings.Fields(strings.ReplaceAll(line, bundle, copied))[1:]
		var day uint32
		cards := 0
		// the plan of a renewal names its card by the card file alone
		bySerial := false
		for _, serial := range mgSerials {
			bySerial = bySerial || strings.Contains(before[i].plan, fmt.Sprint(serial))
		}
		for name, serial := range mgSerials {
			// the revocation names the lost card, and does not need it
			in := strings.Contains(before[i].plan, fmt.Sprint(serial)) && (args[2] != "revoke" || name != args[4])
			if !bySerial {
				in = strings.Contains(before[i].plan, "want/cards/"+name+".yaml")
			}
			m.plug(serial, in)
			if in {
				cards++
				if strings.HasPrefix(name, "day-") {
					day = serial
				}
			}
		}
		if cards > 1 && day != 0 {
			args = append(args, "--card-port", mgPort(day))
		}
		term := &mgTerm{p: p}
		p.lines = 0
		r := mgApply(t, m, p, term, args)
		if r.code != ExitOK {
			t.Fatalf("%q: (%d)\n%s\n%s", line, int(r.code), r.stdout, r.stderr)
		}
		mgNoSecret(t, r, term)
	}
	after := mgHistory(t, copied)[old:]
	if len(after) != len(before) {
		t.Fatalf("%d ceremonies by the commands, %d by the goal", len(after), len(before))
	}
	for i := range before {
		if a, b := mgPlan(t, before[i].plan), mgPlan(t, after[i].plan); a != b {
			t.Errorf("plan %d differs:\n%s\n%s", i+1, a, b)
		}
		if a, b := mgRecord(t, before[i].record), mgRecord(t, after[i].record); a != b {
			t.Errorf("record %d differs:\n%s\n%s", i+1, a, b)
		}
	}
}

func TestCardsLostFromStartToEnd(t *testing.T) {
	m := mgMade(t)
	m.plug(mgSerials["day-a"], false) // it is lost
	mgChange(t, m, "cards", "lost", "day-a")
}

// A lost root card of a certificate root: its key is taken off the list with the other card, and the new root key that
// ritueel cannot make yet is said.
func TestCardsLostRootFromStartToEnd(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	if made, _, _ := mgMakeRoot(t, m, nil); made.code != ExitOK {
		t.Fatalf("keys make root: (%d)\n%s", int(made.code), made.stderr)
	}
	// the record of a revocation has no plan beside it, so the folders are counted
	records := func() int {
		dirs, err := os.ReadDir(filepath.Join(m.bundle(), "history"))
		if err != nil {
			t.Fatal(err)
		}
		return len(dirs)
	}
	old := records()
	m.plug(mgSerials["root-a"], false) // it is lost
	spare := mgSerials["root-c"]
	m.mg[spare] = mgmtcardtest.New(mgmtcardtest.Options{Serial: spare})
	m.roots[spare] = rootcardtest.New(t, rootcardtest.Options{Serial: spare})
	r, term := mgGoal(t, m, mgRoot, "cards", "lost", "root-a")
	t.Logf("standard error:\n%s\nstandard output:\n%s", r.stderr, r.stdout)
	if r.code != ExitOK {
		t.Fatalf("(%d)", int(r.code))
	}
	mgNoSecret(t, r, term)
	for _, words := range []string{"root-c", "Publish the new files now"} {
		if !strings.Contains(r.stderr, words) {
			t.Errorf("not said: %q", words)
		}
	}
	if strings.Contains(r.stderr, "keys publish") {
		t.Error("a certificate root has no public key to publish")
	}
	// the end of the lost key, the new card and its root key
	if n := records() - old; n != 3 {
		t.Errorf("%d ceremonies", n)
	}
}

// The end of a root key stopped between its new files and its record, and the files do not say why the key ends. `ritueel keys end` asks
// that, says what each answer means, and finishes the end without a card.
func TestKeysEndFinishesAnEndThatStoppedHalfWay(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	if made, _, _ := mgMakeRoot(t, m, nil); made.code != ExitOK {
		t.Fatalf("keys make root: (%d)\n%s", int(made.code), made.stderr)
	}
	bundle, before := m.bundle(), filepath.Join(t.TempDir(), "before")
	mgCopy(t, bundle, before)
	m.plug(mgSerials["root-a"], false)
	spare := mgSerials["root-c"]
	m.mg[spare] = mgmtcardtest.New(mgmtcardtest.Options{Serial: spare})
	m.roots[spare] = rootcardtest.New(t, rootcardtest.Options{Serial: spare})
	if r, _ := mgGoal(t, m, mgRoot, "cards", "lost", "root-a"); r.code != ExitOK {
		t.Fatalf("cards lost: (%d)\n%s", int(r.code), r.stderr)
	}
	// the folder as it was, with the files of that end alone: no record lists them
	sets, err := filepath.Glob(filepath.Join(bundle, "trust", "2-*"))
	if err != nil || len(sets) != 1 {
		t.Fatalf("the new files of the end: %q, %v", sets, err)
	}
	mgCopy(t, sets[0], filepath.Join(before, "trust", filepath.Base(sets[0])))
	if err := os.RemoveAll(bundle); err != nil {
		t.Fatal(err)
	}
	mgCopy(t, before, bundle)
	for _, name := range []string{"root-a", "root-b", "root-c"} {
		m.plug(mgSerials[name], false)
	}

	r, term := mgGoal(t, m, func(news string) (string, bool) {
		if strings.Contains(news, "Why does it end?") {
			return "2", true
		}
		return "1", strings.Contains(news, "Which key do you want to end?")
	}, "keys", "end")
	t.Logf("standard error:\n%s\nstandard output:\n%s", r.stderr, r.stdout)
	if r.code != ExitOK {
		t.Fatalf("(%d)", int(r.code))
	}
	mgNoSecret(t, r, term)
	for _, words := range []string{"its files do not say why it ends", "it is lost or stolen", "it was only replaced", "Nothing is signed.", "If another copy of this folder is newer", "Publish the new files now"} {
		if !strings.Contains(r.stderr, words) {
			t.Errorf("not said: %q", words)
		}
	}
	if strings.Contains(term.written.String(), "PIN") {
		t.Error("a PIN was asked for")
	}
	records, err := filepath.Glob(filepath.Join(bundle, "history", "*-revoke", "record.json"))
	if err != nil || len(records) != 1 {
		t.Fatalf("the records: %q, %v", records, err)
	}
	if data, err := os.ReadFile(records[0]); err != nil || !strings.Contains(string(data), "superseded") || strings.Contains(string(data), "compromised") {
		t.Errorf("the record: %v\n%s", err, data)
	}
}

func TestKeysAddFromStartToEnd(t *testing.T) {
	m := mgMade(t)
	mgChange(t, m, "keys", "add")
}

func TestTheGoalCommandsOfACardRefuse(t *testing.T) {
	m := mgMade(t)
	for _, c := range []struct {
		args []string
		code ExitCode
		want string
	}{
		{[]string{"cards", "lost", "nobody"}, ExitUsage, "No card of yours"},
		{[]string{"cards", "lost", "a", "b"}, ExitUsage, "one card at most"},
		{[]string{"keys", "add", "x"}, ExitUsage, "takes no argument"},
		{[]string{"--dir", m.bundle(), "keys", "add"}, ExitUsage, "takes no --dir"},
		{[]string{"--output", "json", "cards", "lost", "day-a"}, ExitUsage, "no JSON output"},
	} {
		r, term := mgGoal(t, m, nil, c.args...)
		mgNoSecret(t, r, term)
		if r.code != c.code || !strings.Contains(r.stdout+r.stderr, c.want) {
			t.Errorf("%q: (%d)\n%s\n%s", c.args, int(r.code), r.stdout, r.stderr)
		}
	}
	// a person who does not press Enter starts nothing
	old := len(mgHistory(t, m.bundle()))
	r, _ := mgGoal(t, m, func(news string) (string, bool) { return "no", strings.Contains(news, "Press Enter to start") }, "cards", "lost", "day-a")
	if r.code != ExitNotConfirmed || len(mgHistory(t, m.bundle())) != old {
		t.Errorf("(%d)\n%s", int(r.code), r.stderr)
	}
}
