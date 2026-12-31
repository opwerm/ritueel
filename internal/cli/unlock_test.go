//go:build linux

package cli

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// ritueel cards unlock, on the simulated card of an adoption through the command and a scripted terminal. No device is
// listed or opened. The names hold CardsUnlock.

const (
	unlPIN   = "zq7xw4"
	unlOther = "nv3km8"
)

// unlock runs the command for the card with the lines that the person types.
func (k *rcaRig) unlock(card string, term *rcTerm, args ...string) result {
	k.c.t.Helper()
	return k.do(term, func(e *Env) {
		e.PINUnlockOpener = func(ctx context.Context, serial uint32, row int) (ceremony.PINUnlockCard, error) {
			if serial != 101 {
				return nil, rootcard.ErrNoCard
			}
			o := k.card.Options(rootcard.JobUnblockPIN)
			o.Serial, o.Row = serial, row
			c, err := rootcard.Open(ctx, o)
			if err != nil {
				return nil, err
			}
			return c, nil
		}
	}, append(slices.Clone(args), "cards", "unlock", card)...)
}

// reasonOfUnlock wants a refusal with the one reason in the JSON output of the command.
func (k *rcaRig) reasonOfUnlock(card, reason string) {
	k.c.t.Helper()
	r := k.unlock(card, crTerm(rcaPass, unlPIN, unlPIN, card), "--output", "json")
	if got := agReasons(apObject(k.c.t, r.stdout)); !slices.Equal(got, []string{reason}) {
		k.c.t.Errorf("reasons %q, want %s", got, reason)
	}
}

// unlAdopted is a card that the command adopted, and the PUK in its locked file.
func unlAdopted(t *testing.T) (*rcaRig, string) {
	t.Helper()
	k := rcaNew(t, rootcardtest.Options{})
	path, digest := k.plan()
	term := crTerm(rcaPass, rcaPass, "", "")
	k.adopted(k.do(term, nil, "apply", path, "--confirm", digest), term)
	data, err := os.ReadFile(filepath.Join(k.c.bundle, stSealed(k.c)[0]))
	if err != nil {
		t.Fatal(err)
	}
	content, err := software.OpenPIVCardSecrets([]byte(rcaPass), data, func(*software.CardSecrets) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer content.Wipe()
	puk, _ := content.Secret("piv", "puk")
	return k, string(puk)
}

func TestCardsUnlockGivesALockedCardANewPIN(t *testing.T) {
	k, puk := unlAdopted(t)
	quiet := func(r result, term *rcTerm) {
		t.Helper()
		for _, s := range []string{unlPIN, unlOther, rcaPass, puk} {
			if strings.Contains(r.stdout+r.stderr+term.written, s) {
				t.Error("a secret is shown")
			}
		}
	}

	// a card that is not locked is asked nothing
	term := crTerm(rcaPass, unlPIN, unlPIN, "root-a")
	r := k.unlock("root-a", term)
	if r.code != ExitRefused || term.asked != 0 || !strings.Contains(r.stderr, "is not locked") {
		t.Errorf("(%d, %q), %d entries", int(r.code), r.stderr, term.asked)
	}
	k.reasonOfUnlock("root-a", ceremony.ReasonPINNotLocked)

	k.card.SpendPIN(0)
	term = crTerm(rcaPass, unlPIN, unlPIN, "yes")
	r = k.unlock("root-a", term)
	quiet(r, term)
	if r.code != ExitNotConfirmed || k.card.Received(rootcardtest.ResetRetryCounter) != 0 {
		t.Errorf("a yes that does not name the card: (%d, %q)", int(r.code), r.stderr)
	}

	term = crTerm("not the passphrase", rcaPass, unlPIN, unlOther, unlPIN, unlPIN, "root-a")
	r = k.unlock("root-a", term)
	quiet(r, term)
	if r.code != ExitOK || !k.card.PINIs([]byte(unlPIN)) || !k.card.PUKIs([]byte(puk)) || term.asked != 7 {
		t.Fatalf("(%d, %q), %d entries", int(r.code), r.stderr, term.asked)
	}
	for _, want := range []string{"root-a is unlocked", "Nothing was signed, and nothing was written"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("no %q in: %s", want, r.stdout)
		}
	}
	at := -1
	for _, want := range []string{"root-a is locked", "What is unchanged: your keys are still on root-a", "The passphrase of the locked file", "did not open the file",
		"The new PIN of root-a", "The two entries were not the same", "Type the name of the card, root-a"} {
		i := strings.Index(term.written, want)
		if i <= at {
			t.Errorf("%q is not in its place in: %s", want, term.written)
		}
		at = i
	}
	if h := k.c.do("check", "history"); h.code != ExitOK {
		t.Errorf("check history: %s", h.stderr)
	}
}

func TestCardsUnlockRefusals(t *testing.T) {
	k, _ := unlAdopted(t)
	k.card.SpendPIN(0)
	k.c.put("want/cards/day-a.yaml", "version: 1\nserial: \"303\"\nkind: day-to-day\napplications: [openpgp]\n")
	k.c.put("want/cards/box-a.yaml", "version: 1\nserial: \"404\"\nkind: server\napplications: [openpgp]\n")
	for name, tc := range map[string]struct {
		card  string
		code  ExitCode
		words []string
	}{
		"a day-to-day card":                 {"day-a", ExitUsage, []string{"day-a is a day-to-day card", "ykman openpgp access unblock-pin", "keys are still on it"}},
		"the card of a server":              {"box-a", ExitUsage, []string{"card of a server"}},
		"no card of that name":              {"nobody", ExitUsage, []string{"no root card has the name"}},
		"a root card without a locked file": {"root-b", ExitRefused, []string{"did not set up the root card root-b", "--dir"}},
	} {
		term := crTerm(rcaPass, unlPIN, unlPIN, tc.card)
		r := k.unlock(tc.card, term)
		if r.code != tc.code || term.asked != 0 {
			t.Errorf("%s: (%d, %q), %d entries", name, int(r.code), r.stderr, term.asked)
		}
		for _, w := range tc.words {
			if !strings.Contains(r.stderr, w) {
				t.Errorf("%s: no %q in: %s", name, w, r.stderr)
			}
		}
	}
	k.reasonOfUnlock("root-b", ceremony.ReasonCardOfOtherKeys)
	if err := os.Remove(filepath.Join(k.c.bundle, stSealed(k.c)[0])); err != nil {
		t.Fatal(err)
	}
	term := crTerm(rcaPass)
	if r := k.unlock("root-a", term); r.code != ExitRefused || term.asked != 0 || !strings.Contains(r.stderr, "backup") {
		t.Errorf("the locked file is gone: (%d, %q)", int(r.code), r.stderr)
	}
	k.reasonOfUnlock("root-a", ceremony.ReasonSealedMissing)
	if k.card.Received(rootcardtest.ResetRetryCounter) != 0 {
		t.Error("the PUK was sent")
	}
}

func TestCardsUnlockUsage(t *testing.T) {
	for _, args := range [][]string{{"cards", "unlock"}, {"cards", "unlock", "root-a", "root-b"}} {
		if r := adRun(t, func(*Env) {}, args...); r.code != ExitUsage {
			t.Errorf("%q: %d", args, int(r.code))
		}
	}
	if r := adRun(t, func(e *Env) { e.Stdin = strings.NewReader("") }, "cards", "unlock", "root-a"); r.code != ExitUsage || !strings.Contains(r.stderr, "terminal") {
		t.Errorf("(%d, %q)", int(r.code), r.stderr)
	}
}
