package ceremony_test

import (
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The tests of what waits for a published main key that is wanted and not born. The names start with cm.

const (
	cmReason = "it is for the new main key B, which is not born yet: run apply again after the birth of that key"
	cmSetUp  = "the set-up of the card day waits: " + cmReason
)

// cmRoots asks in the root file for the two new main keys, as [rcNew] does.
func (w *cgW) cmRoots() {
	w.t.Helper()
	w.write("ritueel.yaml", strings.Replace(string(w.read("ritueel.yaml")), "software]", "software, piv]", 1))
	text := string(w.read("want/roots/openpgp.yaml"))
	at := strings.Index(text, "  - {label: A,")
	if at < 0 {
		w.t.Fatalf("the root file: %s", text)
	}
	w.write("want/roots/openpgp.yaml", text[:at]+
		"  - {label: B, role: published, card: root-a, replaces: A, overlap_until: \"2027-05-26\", user_ids: [quokka@example.org]}\n"+
		"  - {label: C, role: standby, card: root-b, user_ids: [quokka@example.org]}\n"+text[at:])
	w.rcCard("root-a", "101", "")
	w.rcCard("root-b", "202", "")
}

// cmBefore does what do does while the root file asks for the adopted key only, as before a person asks for new main keys.
func (w *cgW) cmBefore(do func()) {
	w.t.Helper()
	const adopted = "  - {label: A,"
	var keep, asked string
	for line := range strings.Lines(string(w.read("want/roots/openpgp.yaml"))) {
		if strings.HasPrefix(line, "  - {label: ") && !strings.HasPrefix(line, adopted) {
			asked += line
		} else {
			keep += line
		}
	}
	if asked == "" {
		w.t.Fatalf("the root file asks for no new main key: %s", keep)
	}
	w.write("want/roots/openpgp.yaml", keep)
	do()
	w.write("want/roots/openpgp.yaml", strings.Replace(string(w.read("want/roots/openpgp.yaml")), adopted, asked+adopted, 1))
}

// cmRead fails the test unless the plan is read back as it was made.
func cmRead(t *testing.T, p *ceremony.PlanOut) {
	t.Helper()
	if again, err := ceremony.ReadPlanOut(p.JSON); err != nil || again.SHA256 != p.SHA256 {
		t.Errorf("the plan read back: %v", err)
	}
}

func TestWhatIsForANewMainKeyWaitsForItsBirth(t *testing.T) {
	w := cgNew(t)
	w.asNew = true
	w.mkWant(1)
	w.cbWant("daily", "sign", "on", "day", cbSerial)
	w.cbWant("ssh", "authenticate", "on", "day", cbSerial)
	// with no new main key wanted the card is set up, under the adopted key
	suApplies(t, w.suFind(), "day")
	w.cmRoots()
	waits := func(what string, found *ceremony.Found) {
		t.Helper()
		for _, object := range []string{"delegations/daily", "delegations/ssh", mkObject} {
			if got := suLeft(found, object); got != cmReason {
				t.Errorf("%s: %s is left out with %q", what, object, got)
			}
		}
		if !slices.Contains(found.Notes, cmSetUp) {
			t.Errorf("%s: the notes %q", what, found.Notes)
		}
	}
	p, found := w.rcPlan()
	rcApplies(t, found, "root-a")
	waits("the first root card", found)
	cmRead(t, p)
	w.rcRecord("root-a", "101", 1, false)
	p, found = w.rcPlan()
	rcApplies(t, found, "root-b")
	waits("the second root card", found)
	cmRead(t, p)
	w.rcRecord("root-b", "202", 1, false)
	p, found = w.mkyPlan()
	if !found.BearsMainKeys() {
		t.Fatalf("applies %v", found.Applies)
	}
	waits("the birth", found)
	cmRead(t, p)
	// a card that is set up and holds no key waits as well
	w.suRecord("day", cbSerial, 1, false)
	if found := w.suFind(); !found.BearsMainKeys() || suLeft(found, "delegations/daily") != cmReason || slices.Contains(found.Notes, cmSetUp) {
		t.Errorf("a card that is set up: applies %v, leaves out %v, notes %q", found.Applies, found.LeavesOut, found.Notes)
	}
	// a birth that is not due holds what waits for it, and the notes say why
	w.mkyRoot("  - {label: C, role: standby, card: root-b, user_ids: [quokka@example.org]}\n", "")
	found = w.suFind()
	if !found.Nothing() || suLeft(found, "delegations/daily") != cmReason || !strings.Contains(strings.Join(found.Notes, "\n"), "lists no key of the role standby") {
		t.Errorf("no standby: applies %v, leaves out %v, notes %q", found.Applies, found.LeavesOut, found.Notes)
	}
}

// A request names the adopted key, and the published key will write nothing to a card that such a key used: that work is done before the birth.
func TestTheWorkOfTheAdoptedKeyGoesOnBeforeTheBirth(t *testing.T) {
	w := cgNew(t)
	w.asNew = true
	w.mkWant(1)
	w.request("laptop", "sign")
	card := string(w.read("want/cards/day-laptop.yaml"))
	w.write("want/delegations/phone.yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: authenticate\ncard: day-laptop\ntouch: on\n")
	w.cbWant("daily", "sign", "on", "day", cbSerial)
	w.cmRoots()
	// the key of phone is made on the card of the request, so that card is set up; the new card and the encryption key wait
	p, found := w.suPlan()
	suApplies(t, found, "day-laptop")
	if suLeft(found, "delegations/daily") != cmReason || suLeft(found, mkObject) != cmReason ||
		suLeft(found, "delegations/phone") != "set up the card day-laptop first, then run apply again" {
		t.Errorf("leaves out %v", found.LeavesOut)
	}
	if notes := strings.Join(found.Notes, "\n"); !strings.Contains(notes, cmSetUp) || !strings.Contains(notes, "the root card root-a waits for its adoption") {
		t.Errorf("notes %q", found.Notes)
	}
	cmRead(t, p)
	w.suRecord("day-laptop", cbCardSerialOf(t, w, "day-laptop"), 1, false)
	p, found = w.mustPlan()
	if !slices.Equal(found.Applies, []ceremony.Change{{Change: "bind-subkey", Object: "delegations/laptop"}, {Change: "bind-subkey", Object: "delegations/phone"}}) {
		t.Errorf("applies %v", found.Applies)
	}
	cmRead(t, p)
	if string(w.read("want/cards/day-laptop.yaml")) != card {
		t.Error("the card file changed")
	}
}

// The cards that hold a key of the adopted key are known from the history when no request stands any more.
func TestACardOfTheAdoptedKeyIsKnownFromTheHistory(t *testing.T) {
	w := cgNew(t)
	w.request("laptop", "sign")
	w.mustRun()
	w.now = w.now.Add(3600e9)
	w.write("want/delegations/phone.yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: authenticate\ncard: day-laptop\ntouch: on\n")
	w.cbWant("daily", "sign", "on", "day", cbSerial)
	w.cmRoots()
	p, found := w.mustPlan()
	if !slices.Equal(found.Applies, []ceremony.Change{{Change: "bind-subkey", Object: "delegations/phone"}}) || suLeft(found, "delegations/daily") != cmReason {
		t.Errorf("applies %v, leaves out %v", found.Applies, found.LeavesOut)
	}
	cmRead(t, p)
}

func TestTheEncryptionKeyOfTheAdoptedKeyBeforeTheBirth(t *testing.T) {
	t.Run("a stopped make is finished, since no other key can finish it", func(t *testing.T) {
		w := mkNew(t)
		base, _ := w.mkPlan()
		w.mkStopped(base, "a sealed backup\n")
		w.cmRoots()
		_, found := w.mkPlan()
		mkApplies(t, found)
		// a new generation is for the new main key
		w.mkWant(2)
		found = w.suFind()
		rcApplies(t, found, "root-a")
		if suLeft(found, mkObject) != cmReason {
			t.Errorf("leaves out %v", found.LeavesOut)
		}
	})
	t.Run("a card of the adopted key is loaded and a new card is not", func(t *testing.T) {
		w := mkNew(t)
		w.request("laptop", "sign")
		w.mustRun()
		w.now = w.now.Add(3600e9)
		w.ldMake(mkPerson())
		w.suCard(suCardFile, suSerial, "")
		h := suNewCard(openpgpcardtest.Options{})
		if _, _, err := w.suRun(h, suPerson()); err != nil {
			t.Fatalf("the set-up: %v", err)
		}
		w.cmRoots()
		low := "the encryption key of generation 1 is of the adopted key, and the new main key B needs one of its own: write encryption_generation: 2 in want/roots/openpgp.yaml"
		if found := w.suFind(); !slices.Contains(found.Notes, low) {
			t.Errorf("notes %q", found.Notes)
		}
		w.mkWant(2)
		p, found := w.ldPlan()
		if !slices.Equal(found.Applies, []ceremony.Change{{Change: "load-encryption-key", Object: "cards/day-laptop"}}) || suLeft(found, mkObject) != cmReason ||
			suLeft(found, "cards/"+suCardFile) != "" {
			t.Errorf("applies %v, leaves out %v", found.Applies, found.LeavesOut)
		}
		if notes := strings.Join(found.Notes, "\n"); strings.Contains(notes, "write encryption_generation") ||
			!strings.Contains(notes, "the card "+suCardFile+" gets no encryption key yet: "+cmReason) {
			t.Errorf("notes %q", found.Notes)
		}
		cmRead(t, p)
	})
}

// A plan is read with the reason of a main key that is not born only when it names one label.
func TestThePlanOfABirthIsReadWithTheReasonOfAWaitingKeyOnly(t *testing.T) {
	w, _, _ := mkyNew(t)
	w.mkWant(1)
	p, _ := w.mkyPlan()
	cmRead(t, p)
	for _, label := range []string{"", "b", "BB", "B, or C"} {
		forged := strings.Replace(string(p.JSON), "the new main key B,", "the new main key "+label+",", 1)
		if forged == string(p.JSON) {
			t.Fatalf("the plan holds no reason: %s", p.JSON)
		}
		if _, err := ceremony.ReadPlanOut([]byte(forged)); err == nil || !strings.Contains(err.Error(), "leaves_out[1]") {
			t.Errorf("the label %q: %v", label, err)
		}
	}
}
