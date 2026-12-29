//go:build linux

package cli

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// A whole target in want/ from the start: two new main keys on root cards, new day-to-day cards with their keys and an encryption key. A person runs
// ritueel apply until it says that there is nothing to apply, and changes no file. On simulated cards. The names start with wt.

// wtNames and wtSerials are the day-to-day cards, in the order of the names.
var (
	wtNames   = []string{"alpha", "bravo", "charlie"}
	wtSerials = []string{"12345671", "12345672", "12345673"}
)

var wtMakes = regexp.MustCompile(`a new key that the card ([a-z]+) makes`)

// wtCard writes the card file and the two delegations of the i-th day card, with touch or without it.
func wtCard(c *acCase, i int, touch bool) {
	c.t.Helper()
	name := wtNames[i]
	c.put("want/cards/"+name+".yaml", "version: 1\nserial: \""+wtSerials[i]+"\"\nkind: day-to-day\napplications: [openpgp]\n")
	for _, capability := range []string{"sign", "authenticate"} {
		toDelegation(c, capability+"-"+name, capability, name)
		if !touch {
			toReplace(c, "want/delegations/"+capability+"-"+name+".yaml", "touch: on\n", "")
		}
	}
}

// wtCards are the first n simulated day cards.
func wtCards(t *testing.T, now time.Time, n int) map[string]*crCard {
	t.Helper()
	cards := map[string]*crCard{}
	for i, name := range wtNames[:n] {
		cards[name] = crNewCard(t, now, openpgpcardtest.Options{Serial: wtSerials[i], AdminPIN: stFactory})
		cards[name].number = int64(12345671 + i)
	}
	return cards
}

// wtWalk runs ritueel apply until it says that there is nothing to apply, and returns the steps.
func (l *leRig) wtWalk(cards map[string]*crCard) []string {
	t := l.c.t
	t.Helper()
	var steps []string
	for range 30 {
		l.c.now = l.c.now.Add(time.Second)
		r := l.m.k.do(nil, nil, "apply", "--plan-only")
		step := strings.Join(leSteps.FindAllString(r.stdout+r.stderr, -1), ", ")
		if r.code != ExitOK {
			t.Fatalf("after %q: (%d, %q)", steps, int(r.code), r.stderr)
		}
		if step == "nothing to apply" {
			if h := l.m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
				t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
			}
			return steps
		}
		word := step[strings.LastIndex(step, " ")+1:]
		switch {
		case step == "makes two new main keys":
			l.c.now = l.c.now.Add(time.Second)
			l.m.path, l.m.digest = l.m.k.plan()
			if r := l.m.run(l.m.straight(), nil, l.m.flags()...); r.code != ExitOK {
				t.Fatalf("the birth: (%d, %q)", int(r.code), r.stderr)
			}
		case strings.HasPrefix(step, "sets up the card "):
			l.day = cards[word]
			l.run(true, stPass, stPass, "")
		case strings.HasPrefix(step, "adds 2 subkeys to the published key B"):
			m := wtMakes.FindStringSubmatch(r.stderr)
			if m == nil {
				t.Fatalf("the plan names no card: %s", r.stderr)
			}
			l.day = cards[m[1]]
			l.day.maker = useMadeUpMaker(t, l.c.now)
			l.run(true, rcaPIN, stPass, crUserPIN)
			step += " on " + m[1]
		case strings.HasPrefix(step, "makes the encryption key of generation "):
			l.run(false, rcaPIN, ekPass, ekPass)
		case strings.HasPrefix(step, "loads the encryption key on the card "):
			l.day = cards[word]
			l.run(true, ekPass, stPass)
		default:
			t.Fatalf("after %q: no step of the walk: %q\n%s%s", steps, step, r.stdout, r.stderr)
		}
		steps = append(steps, step)
	}
	t.Fatalf("no end: %q", steps)
	return nil
}

// wtSteps are the steps after the adoption of the root cards for the first n day cards.
func wtSteps(n int) []string {
	steps := []string{"makes two new main keys"}
	for _, name := range wtNames[:n] {
		steps = append(steps, "sets up the card "+name, "adds 2 subkeys to the published key B on "+name)
	}
	steps = append(steps, "makes the encryption key of generation 1")
	for _, name := range wtNames[:n] {
		steps = append(steps, "loads the encryption key on the card "+name)
	}
	return steps
}

// wtState says what the bundle holds in words that two bundles share when their keys have the same places and roles.
func wtState(t *testing.T, c *acCase) string {
	t.Helper()
	st := toState(t, c.bundle)
	labels := map[string]string{}
	var out []string
	for _, k := range st.MainKeys {
		labels[k.Fingerprint] = k.Label
		var subkeys []string
		for _, s := range k.Subkeys {
			subkeys = append(subkeys, strings.Join(s.Capabilities, "+"))
		}
		slices.Sort(subkeys)
		bound := slices.Sorted(slices.Values(k.Delegations))
		out = append(out, fmt.Sprintf("key %s %s on %q row %d: %v, bound %v", k.Label, k.Role, k.CardSerial, k.Row, subkeys, bound))
	}
	e := st.Facts.Encryption
	out = append(out, fmt.Sprintf("encryption key %d under %s, %d replaced, %d stopped", e.Current.Generation, labels[e.Current.Under], len(e.Replaced), len(e.Candidates)))
	var cards []string
	for id, s := range st.Facts.Cards {
		loaded, ok := st.Facts.LoadedOf(id.Name, id.Serial)
		cards = append(cards, fmt.Sprintf("card %s %s: set up %d, loaded %t with %d", id.Name, id.Serial, s.Current.Generation, ok, loaded.Key.Generation))
	}
	slices.Sort(cards)
	return strings.Join(append(append(out, cards...), fmt.Sprint("old cards ", st.OldCards), strings.SplitN(st.SetDir, "-", 2)[0]), "\n")
}

// wtEncryption makes the root file ask for an encryption key.
func wtEncryption(c *acCase) {
	c.t.Helper()
	toReplace(c, leRoot, "encryption: false", "encryption: true\nencryption_generation: 1")
}

// wtWhole is an adopted bundle with the whole target for n day cards in want/, and both root cards adopted: [mkbOn] fails when a plan before the birth
// is anything else than the adoption of the next root card.
func wtWhole(t *testing.T, n int) *leRig {
	t.Helper()
	c := acNew(t, acAdopt(t, exporttest.P384))
	wtEncryption(c)
	for i := range n {
		wtCard(c, i, true)
	}
	m := mkbOn(t, rcaOn(t, c, rootcardtest.Options{}))
	return &leRig{m: m, c: m.k.c, pub: 101}
}

// wtGuide is the same target in the order of docs/guides/main-keys-on-cards.md, with the files changed between the steps.
func wtGuide(t *testing.T, n int) (*leRig, []string) {
	t.Helper()
	l := leNew(t)
	cards := wtCards(t, l.c.now, n)
	steps := l.wtWalk(cards)
	for i := range n {
		wtCard(l.c, i, true)
		steps = append(steps, l.wtWalk(cards)...)
	}
	wtEncryption(l.c)
	return l, append(steps, l.wtWalk(cards)...)
}

func TestAWholeTargetIsAppliedWithNoFileChangedBetweenTheSteps(t *testing.T) {
	for _, n := range []int{1, 3} {
		t.Run(fmt.Sprintf("%d day cards", n), func(t *testing.T) {
			l := wtWhole(t, n)
			l.c.now = l.c.now.Add(time.Second)
			r := l.m.k.do(nil, nil, "apply", "--plan-only")
			for _, want := range []string{
				"leaves out delegations/sign-alpha: it is for the new main key B, which is not born yet: run apply again after the birth of that key",
				"leaves out openpgp/encryption: it is for the new main key B, which is not born yet: run apply again after the birth of that key",
				"the set-up of the card alpha waits: it is for the new main key B, which is not born yet",
			} {
				if !strings.Contains(r.stderr, want) {
					t.Errorf("the plan of the birth does not say %q:\n%s", want, r.stderr)
				}
			}
			if steps := l.wtWalk(wtCards(t, l.c.now, n)); !slices.Equal(steps, wtSteps(n)) {
				t.Errorf("the steps %q, want %q", steps, wtSteps(n))
			}
			guide, steps := wtGuide(t, n)
			if !slices.Equal(steps, wtSteps(n)) {
				t.Errorf("the steps of the guide %q", steps)
			}
			if whole, today := wtState(t, l.c), wtState(t, guide.c); whole != today {
				t.Errorf("the whole target ends in:\n%s\nand the guide in:\n%s", whole, today)
			}
		})
	}
}

// A person who is in the middle of the guide and then writes the rest at once goes on.
func TestAWholeTargetWrittenInTheMiddleOfTheGuideGoesOn(t *testing.T) {
	l := leNew(t)
	cards := wtCards(t, l.c.now, 3)
	steps := l.wtWalk(cards)
	// the files as the guide asks for several cards: touch for one card at a time
	wtCard(l.c, 1, true)
	wtCard(l.c, 0, false)
	wtCard(l.c, 2, false)
	l.day = cards["bravo"]
	l.after("the files of three cards", "sign auth enc", "sets up the card bravo")
	l.run(true, stPass, stPass, "")
	for i := range wtNames {
		wtCard(l.c, i, true)
	}
	wtEncryption(l.c)
	steps = append(steps, l.wtWalk(cards)...)
	want := []string{
		"makes two new main keys", "sets up the card alpha", "adds 2 subkeys to the published key B on alpha", "adds 2 subkeys to the published key B on bravo",
		"sets up the card charlie", "adds 2 subkeys to the published key B on charlie", "makes the encryption key of generation 1",
		"loads the encryption key on the card alpha", "loads the encryption key on the card bravo", "loads the encryption key on the card charlie",
	}
	if !slices.Equal(steps, want) {
		t.Errorf("the steps %q, want %q", steps, want)
	}
}

// The order of version 0.2.0 with a whole target: the day card was set up and an encryption key was made under the adopted key before any root card was
// adopted. The card holds no key yet, so it stays a card for the new main key, and it does not get the encryption key of the adopted one.
func TestAWholeTargetAfterTheOldOrderGoesOn(t *testing.T) {
	c := acNew(t, acAdopt(t, exporttest.P384))
	wtEncryption(c)
	c.put("want/cards/alpha.yaml", "version: 1\nserial: \""+wtSerials[0]+"\"\nkind: day-to-day\napplications: [openpgp]\n")
	cards := wtCards(t, c.now, 1)
	toRun(c, cards["alpha"], nil, true, stPass, stPass, "")
	ekMake(c, cards["alpha"])
	wtCard(c, 0, true)
	m := mkbOn(t, rcaOn(t, c, rootcardtest.Options{}))
	l := &leRig{m: m, c: m.k.c, pub: 101}
	l.c.now = l.c.now.Add(time.Second)
	r := m.k.do(nil, nil, "apply", "--plan-only")
	for _, want := range []string{
		"makes two new main keys", "the card alpha gets no encryption key yet: it is for the new main key B",
		"the encryption key of generation 1 is of the adopted key, and the new main key B needs one of its own: write encryption_generation: 2 in want/roots/openpgp.yaml",
	} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("the plan of the birth does not say %q:\n%s", want, r.stderr)
		}
	}
	toReplace(c, leRoot, "encryption_generation: 1", "encryption_generation: 2")
	want := []string{"makes two new main keys", "adds 2 subkeys to the published key B on alpha", "makes the encryption key of generation 2",
		"loads the encryption key on the card alpha"}
	if steps := l.wtWalk(cards); !slices.Equal(steps, want) {
		t.Errorf("the steps %q, want %q", steps, want)
	}
	if sealed, err := filepath.Glob(filepath.Join(c.bundle, "sealed", "encryption", "*.age")); err != nil || len(sealed) != 2 {
		t.Errorf("the backups: %v, %v", sealed, err)
	}
}
