package ceremony_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The tests of a card that no main key of this bundle is on, and that a company asks the secrets of: its third root card,
// after it lost one. The names have CardAnswer.

// caAdopts is a bundle that has adopted root-a and has no key on it, with a new card of the serial number 303 at hand.
func caAdopts(t *testing.T) *rrW {
	t.Helper()
	return &rrW{cgW: caNew(t), card: rootcardtest.New(t, rootcardtest.Options{Serial: 303, PIN: "246813"}), otp: &rrOTP{serial: 303}}
}

func TestCardAnswerAdoptsTheCardThatIsAskedForFirst(t *testing.T) {
	w := caAdopts(t)
	w.rcCard("root-c", "303", "")
	if found := w.suFind(); found.AdoptsCard() || !found.Nothing() {
		t.Fatalf("a card file alone, without a key and without a request, is adopted: %v", found.Applies)
	}
	w.caAsk("303")
	found := w.suFind()
	rcApplies(t, found, "root-c")
	if notes := strings.Join(found.Notes, "\n"); !strings.Contains(notes, "is not answered") || !strings.Contains(notes, "its adoption comes first, from want/cards/root-c.yaml; run apply again after it") {
		t.Errorf("the notes: %s", notes)
	}
	plan, done, err := w.adopt(rrSomeone())
	if err != nil || plan.CardAdoption.Card != "root-c" || plan.CardAdoption.Serial != "303" || plan.CardAdoption.Row != 2 {
		t.Fatalf("the adoption: %v", err)
	}
	w.clean("after the adoption")
	puk, key := w.secrets(done.Artifacts[0].Path)

	// then the answer, and nothing after it
	if _, _, err := w.caRun(caSomeone()); err != nil {
		t.Fatal(err)
	}
	w.clean("after the answer")
	w.suNoSecret(nil, rrPass, caHand, puk, key)
	if found := w.suFind(); !found.Nothing() {
		t.Errorf("after the answer: applies %v", found.Applies)
	}
	if out := w.cli("", "status"); out.code != cli.ExitOK {
		t.Errorf("status: %d %s %s", out.code, out.stdout, out.stderr)
	}
}

// An adoption that stopped is finished by the next apply while the request stands.
func TestCardAnswerFinishesAStoppedAdoption(t *testing.T) {
	w := caNew(t)
	w.rcCard("root-c", "303", "")
	w.rcRecord("root-c", "303", 1, true)
	w.caAsk("303")
	rcApplies(t, w.suFind(), "root-c")
}

// The request alone moves nobody: without a card file of this bundle, or with one that does not fit, it is refused and says
// why, and another request is still answered.
func TestCardAnswerAdoptsNoCardThatItsFileDoesNotFit(t *testing.T) {
	for name, c := range map[string]struct {
		file func(w *cgW)
		says []string
	}{
		"no card file": {func(*cgW) {}, []string{"adopted no root card of that serial", "write its card file in want/cards here, without other_rows"}},
		"the card of another bundle": {func(w *cgW) { w.rcCard("root-c", "303", "other_rows: [2]\n") },
			[]string{"want/cards/root-c.yaml", "another bundle adopted it"}},
		"a rehearsal card": {func(w *cgW) {
			w.write("want/cards/root-c.yaml", "version: 1\nserial: \"303\"\nkind: rehearsal\napplications: [piv]\n")
		}, []string{"it is of the kind rehearsal, and this bundle adopts cards of the kind root for another bundle"}},
		"a card without piv": {func(w *cgW) {
			w.write("want/cards/root-c.yaml", "version: 1\nserial: \"303\"\nkind: root\napplications: [fido2]\n")
		}, []string{"add piv to applications"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := caNew(t)
			c.file(w)
			w.caAsk("303")
			w.rcRefused(name, nil, append(c.says, "asks for the root card of serial 303")...)
			if _, err := w.find(); !ceremonyHas(err, ceremony.ReasonCardUnknown) {
				t.Errorf("the code: %v", err)
			}
		})
	}
}

func ceremonyHas(err error, code string) bool {
	reasons := rrReasons(err)
	return len(reasons) == 1 && reasons[0] == code
}
