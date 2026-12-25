package ceremony_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/wanted"
)

// The tests of the make step of the birth of main keys (mainmake.go). The names have MainKeyMake.

func TestMainKeyMakeWithOneAndTwoUserIDs(t *testing.T) {
	for ids, want := range map[int]struct{ signatures, touches int }{1: {9, 13}, 2: {14, 16}} {
		t.Run(fmt.Sprint(ids), func(t *testing.T) {
			b := mmkNew(t, ids)
			r := b.run(t)
			made, err := r.make()
			if err != nil {
				t.Fatalf("%v (%q)", err, r.log)
			}
			plan := b.plan.MainKeySignatures
			if len(plan) != want.signatures || len(made.Signatures) != want.signatures || int(b.plan.Touches) != want.touches ||
				len(r.touches) != want.touches || len(r.sigs.lines) != want.signatures || len(r.births.lines) != 2 {
				t.Fatalf("%d planned, %d made, %d and %d touches, %d and %d lines", len(plan), len(made.Signatures), b.plan.Touches,
					len(r.touches), len(r.sigs.lines), len(r.births.lines))
			}
			for i, s := range made.Signatures {
				if s.N != plan[i].N || s.Kind != plan[i].Kind || s.Subject != plan[i].Subject || !strings.Contains(string(r.sigs.lines[i]), s.SignatureSHA256) {
					t.Errorf("signature %d: %+v, the plan %+v", i, s, plan[i])
				}
			}
			// what each card was asked, in order
			for _, k := range b.plan.MainKeyBirth.Keys {
				var asked []string
				signs := 0
				for _, line := range r.log {
					if v, ok := strings.CutPrefix(line, k.Label+":"); ok {
						if v == "sign" {
							signs++
						}
						if !strings.HasPrefix(v, "touch") && v != "sign" {
							asked = append(asked, v)
						}
					}
				}
				if got := strings.Join(asked, " "); got != "look prove placeholder make look open unlock signer" {
					t.Errorf("the card of %s: %s", k.Label, got)
				}
				n := 0
				for _, s := range plan {
					if s.Key == k.Label {
						n++
					}
				}
				if signs != n {
					t.Errorf("the card of %s signed %d times, the plan %d", k.Label, signs, n)
				}
			}
			for i, c := range r.cards {
				if n := c.Received(rootcardtest.GenerateKey); n != 1 {
					t.Errorf("card %d: %d keys made", i, n)
				}
			}
			// both management keys are proven before the first key is made
			if proven, first := slices.Index(r.log, "C:prove"), slices.Index(r.log, "B:make"); proven < 0 || proven > first {
				t.Errorf("C was proven after B was made: %q", r.log)
			}
			mmkResult(t, b, made)
		})
	}
}

func TestMainKeyMakeWithAnAdoptedKeyOfEachAlgorithm(t *testing.T) {
	b := mmkNew(t, 2)
	for name, algorithm := range map[string]exporttest.Algorithm{"Ed25519": exporttest.Ed25519, "RSA-4096": exporttest.RSA4096} {
		t.Run(name, func(t *testing.T) {
			other := b.with(mmkAdopted(t, exporttest.Spec{Algorithm: algorithm}))
			r := other.run(t)
			made, err := r.make()
			if err != nil {
				t.Fatalf("%v (%q)", err, r.log)
			}
			if len(made.Signatures) != 14 {
				t.Errorf("%d signatures", len(made.Signatures))
			}
			mmkResult(t, other, made)
		})
	}
}

// mmkResult holds the result of a straight run to the plan.
func mmkResult(t *testing.T, b *mmkBase, made *ceremony.MainKeyMade) {
	t.Helper()
	var paths []string
	for _, f := range made.Files {
		paths = append(paths, f.Path)
	}
	if len(paths) != len(b.plan.MainKeyBirth.Writes) || !slices.IsSorted(paths) || !strings.HasPrefix(made.SetDir, "trust/2-") {
		t.Errorf("the files %v in %s", paths, made.SetDir)
	}
	if len(made.RevocationFiles) != 4 || len(made.Revocations) != 4 || len(made.Keys) != 2 || made.Unknown != "" {
		t.Errorf("%d revocation files, %d entries, %d keys, unknown %q", len(made.RevocationFiles), len(made.Revocations), len(made.Keys), made.Unknown)
	}
	for _, k := range made.Keys {
		if made.Evidence[k.Label]["slot"] != "83" || made.Evidence[k.Label]["touch"] != "always" || k.Fingerprint == "" || len(k.SPKI) == 0 {
			t.Errorf("the key %+v, evidence %v", k, made.Evidence[k.Label])
		}
	}
	for _, f := range made.Files {
		if strings.HasSuffix(f.Path, "root.json") {
			root, err := files.ReadRootJSON(f.Data)
			if err != nil || root.Store != files.StorePIV || root.Test || len(root.Revocations) != 2 {
				t.Errorf("%s: %+v %v", f.Path, root, err)
			}
		}
	}
}

func TestMainKeyMakeWithAMissedTouch(t *testing.T) {
	b := mmkNew(t, 2)
	for i := range 16 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			r := b.run(t)
			r.onTouch = func(n int, c *rootcardtest.Card) {
				if n == i {
					c.NoTouch()
				}
				if n > i {
					t.Errorf("touch %d was asked after the touch %d that nobody gave", n, i)
				}
			}
			made, err := r.make()
			r.stopped(made, err, mmkStepOfTouch(r.touches[len(r.touches)-1]))
			if len(r.touches) != i+1 {
				t.Errorf("%d touches", len(r.touches))
			}
		})
	}
}

func mmkStepOfTouch(m ceremony.MainKeyTouch) string {
	if m.Step == "sign" {
		return ceremony.StepMainKeySign
	}
	return ceremony.StepMainKeyBirth
}

func TestMainKeyMakeWithACardPulled(t *testing.T) {
	b := mmkNew(t, 2)
	// at each touch: the card is pulled before the command that waits for it
	for i := range 16 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			r := b.run(t)
			r.onTouch = func(n int, c *rootcardtest.Card) {
				if n == i {
					c.PullBefore(rootcardtest.Point{Command: rootcardtest.AnyCommand, N: 1})
				}
			}
			made, err := r.make()
			r.stopped(made, err, mmkStepOfTouch(r.touches[len(r.touches)-1]))
			if m := r.touches[len(r.touches)-1]; m.Step == "sign" && (made.Unknown == "" || len(made.Keys) != 2) {
				t.Errorf("a signature that may exist: unknown %q, %d keys", made.Unknown, len(made.Keys))
			}
		})
	}
	other := map[string]struct {
		card int
		at   rootcardtest.Command
		step string
		keys int
	}{
		"after the key of B is made": {0, rootcardtest.GenerateKey, ceremony.StepMainKeyBirth, 1},
		"after the key of C is made": {1, rootcardtest.GenerateKey, ceremony.StepMainKeyBirth, 2},
		"before the PIN of B":        {0, rootcardtest.Verify, ceremony.StepMainKeyUnlock, 2},
		"before the PIN of C":        {1, rootcardtest.Verify, ceremony.StepMainKeyUnlock, 2},
	}
	for name, c := range other {
		t.Run(name, func(t *testing.T) {
			r := b.run(t)
			p := rootcardtest.Point{Command: c.at, N: 1}
			if c.at == rootcardtest.GenerateKey {
				r.cards[c.card].PullAfter(p)
			} else {
				r.unlock = func(label string) {
					if label == r.in.Plan.MainKeyBirth.Keys[c.card].Label {
						r.cards[c.card].PullBefore(p)
					}
				}
			}
			made, err := r.make()
			r.stopped(made, err, c.step)
			if len(made.Keys) != c.keys || len(made.Signatures) != 0 {
				t.Errorf("%d keys, %d signatures, unknown %q", len(made.Keys), len(made.Signatures), made.Unknown)
			}
			if c.at == rootcardtest.GenerateKey && made.Unknown == "" && made.Keys[c.card].SPKI == nil {
				t.Errorf("a key that was not read, and nothing says so")
			}
		})
	}
}

func TestMainKeyMakeRefusesBeforeAnyChange(t *testing.T) {
	b := mmkNew(t, 2)
	refused := func(t *testing.T, r *mmkRun, step, says string) {
		t.Helper()
		made, err := r.make()
		var stop *ceremony.MainKeyStopError
		if !errors.As(err, &stop) || stop.Step != step || made != nil || !strings.Contains(err.Error(), says) {
			t.Errorf("made %v, err %v", made != nil, err)
		}
		for _, line := range r.log {
			if !strings.HasSuffix(line, ":look") {
				t.Errorf("a card was asked more than to be read: %q", r.log)
				break
			}
		}
	}
	t.Run("the two cards swapped", func(t *testing.T) {
		r := b.run(t)
		r.in.Cards[0], r.in.Cards[1] = r.in.Cards[1], r.in.Cards[0]
		refused(t, r, ceremony.StepMainKeyCards, "is not the card of the plan")
	})
	t.Run("the standby card has two PIN tries", func(t *testing.T) {
		r := b.run(t)
		r.look = func(label string, s *rootcard.State) {
			if label == "C" {
				s.PIN.TriesLeft = 2
			}
		}
		refused(t, r, ceremony.StepMainKeyCards, "needs a PIN of your own")
	})
	t.Run("the factory management key", func(t *testing.T) {
		r := b.run(t)
		r.look = func(_ string, s *rootcard.State) { s.ManagementKeyFactory = rootcard.Yes }
		refused(t, r, ceremony.StepMainKeyCards, "the management key")
	})
	t.Run("a key in the slot", func(t *testing.T) {
		r := b.run(t)
		r.look = func(label string, s *rootcard.State) {
			for i := range s.Slots {
				if label == "C" {
					s.Slots[i].Key = rootcard.Yes
				}
			}
		}
		refused(t, r, ceremony.StepMainKeyCards, "is not empty")
	})
	t.Run("another adopted key", func(t *testing.T) {
		_, other := mmkAdopted(t, exporttest.Spec{Variant: 1})
		r := b.run(t)
		r.in.Adopted = other
		refused(t, r, ceremony.StepMainKeyInput, "are not one key")
	})
	t.Run("a signature of the plan changed", func(t *testing.T) {
		r := b.run(t)
		p := *b.plan
		p.MainKeySignatures = slices.Clone(p.MainKeySignatures)
		p.MainKeySignatures[13].Key = "B"
		r.in.Plan = &p
		refused(t, r, ceremony.StepMainKeyInput, "are not those of a birth")
	})
	t.Run("no journal", func(t *testing.T) {
		r := b.run(t)
		r.in.Trace = nil
		refused(t, r, ceremony.StepMainKeyInput, "not whole")
	})
	t.Run("the switch off", func(t *testing.T) {
		r := b.run(t)
		t.Cleanup(wanted.SetCardBornKeys(false))
		if made, err := r.make(); made != nil || !errors.Is(err, ceremony.ErrNotBuilt) || len(r.log) != 0 {
			t.Errorf("%v", err)
		}
	})
}

func TestMainKeyMakeRefusesAnAttestation(t *testing.T) {
	b := mmkNew(t, 2)
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	born := map[string]func(*rootcard.Born){
		"of another slot": func(x *rootcard.Born) { x.Evidence.Details["slot"] = "87" },
		"of another card": func(x *rootcard.Born) { x.Evidence.Serial = "999" },
		"of another key":  func(x *rootcard.Born) { x.Evidence.Key = &other.PublicKey },
		"touch cached":    func(x *rootcard.Born) { x.Evidence.TouchPolicy = "cached" },
		"PIN once":        func(x *rootcard.Born) { x.Evidence.PINPolicy = "once" },
		"old firmware":    func(x *rootcard.Born) { x.Evidence.Firmware = "5.4.3" },
		"no evidence":     func(x *rootcard.Born) { x.Evidence = nil },
	}
	judge := func(t *testing.T, r *mmkRun) {
		t.Helper()
		made, err := r.make()
		r.stopped(made, err, ceremony.StepMainKeyBirth)
		if len(made.Keys) != 1 || len(r.births.lines) != 1 || len(made.Signatures) != 0 || r.cards[1].Received(rootcardtest.GenerateKey) != 0 {
			t.Errorf("%d keys, %d lines, %q", len(made.Keys), len(r.births.lines), r.log)
		}
	}
	for name, edit := range born {
		t.Run(name, func(t *testing.T) {
			r := b.run(t)
			r.born = func(_ string, x *rootcard.Born) { edit(x) }
			judge(t, r)
		})
	}
	slot := map[string]func(*rootcard.SlotState){
		"not made on the card": func(x *rootcard.SlotState) { x.Origin = "imported" },
		"slot without touch":   func(x *rootcard.SlotState) { x.TouchPolicy = "never" },
	}
	for name, edit := range slot {
		t.Run(name, func(t *testing.T) {
			r := b.run(t)
			r.look = func(_ string, s *rootcard.State) {
				for i := range s.Slots {
					if s.Slots[i].Key == rootcard.Yes {
						edit(&s.Slots[i])
					}
				}
			}
			judge(t, r)
		})
	}
}

// mmkWrong signs with the card and gives a signature of another key from the signature number from on.
type mmkWrong struct {
	crypto.Signer
	n     *int
	from  int
	other *ecdsa.PrivateKey
}

func (s mmkWrong) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	sig, err := s.Signer.Sign(random, digest, opts)
	*s.n++
	if err != nil || *s.n < s.from {
		return sig, err
	}
	return s.other.Sign(rand.Reader, digest, opts)
}

func TestMainKeyMakeRefusesAWrongSignature(t *testing.T) {
	b := mmkNew(t, 2)
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The cards sign the signatures 1 to 10: a self-signature, a revocation and a certification are wrong in turn.
	for _, from := range []int{1, 3, 9} {
		t.Run(fmt.Sprint(from), func(t *testing.T) {
			r := b.run(t)
			n := 0
			r.signer = func(_ string, s crypto.Signer) crypto.Signer { return mmkWrong{s, &n, from, other} }
			made, err := r.make()
			var stop *ceremony.MainKeyStopError
			if !errors.As(err, &stop) || stop.Step != ceremony.StepMainKeySign {
				t.Fatalf("%v", err)
			}
			if n != from || len(made.Signatures) != from-1 || len(r.sigs.lines) != from-1 || made.Files != nil || made.Unknown == "" {
				t.Errorf("%d asked, %d counted, unknown %q", n, len(made.Signatures), made.Unknown)
			}
		})
	}
}

func TestMainKeyMakeStopsWhenThePersonOrAJournalSaysNo(t *testing.T) {
	b := mmkNew(t, 2)
	no := errors.New("no")
	t.Run("the fingerprints", func(t *testing.T) {
		r := b.run(t)
		var shown []ceremony.MainKeyShown
		r.in.Show = func(s []ceremony.MainKeyShown) error {
			shown = s
			r.note(no, "show")
			return no
		}
		made, err := r.make()
		r.stopped(made, err, ceremony.StepMainKeyShow)
		if len(shown) != 2 || shown[0].Fingerprint != made.Keys[0].Fingerprint || shown[1].Fingerprint == shown[0].Fingerprint ||
			len(made.Signatures) != 0 || slices.ContainsFunc(r.log, func(l string) bool { return strings.HasSuffix(l, ":open") || strings.HasSuffix(l, ":unlock") }) {
			t.Errorf("%+v %q", shown, r.log)
		}
	})
	t.Run("the plan lists another signature than the next one", func(t *testing.T) {
		r := b.run(t)
		p := *b.plan
		p.MainKeySignatures = slices.Clone(p.MainKeySignatures)
		r.in.Plan = &p
		// changed after the plan was judged: the fifth signature, the first of the standby
		r.in.Show = func([]ceremony.MainKeyShown) error { p.MainKeySignatures[4].Subject = "C/user-id-2"; return nil }
		made, err := r.make()
		r.stopped(made, err, ceremony.StepMainKeySign)
		if len(made.Signatures) != 4 || r.cards[1].Received(rootcardtest.GenerateKey) != 1 || slices.Contains(r.log, "C:sign") {
			t.Errorf("%d signatures: %q", len(made.Signatures), r.log)
		}
	})
	// 2 births and 14 signatures
	for i := range 16 {
		t.Run(fmt.Sprintf("about %d", i), func(t *testing.T) {
			r := b.run(t)
			n := 0
			r.in.About = func(a ceremony.MainKeyAct) error {
				if n++; n <= i {
					r.note(nil, "about %s %d", a.Label, a.N)
					return nil
				}
				r.note(no, "about %s %d", a.Label, a.N)
				return no
			}
			made, err := r.make()
			step := ceremony.StepMainKeySign
			if i < 2 {
				step = ceremony.StepMainKeyBirth
			}
			r.stopped(made, err, step)
			if len(made.Signatures) != max(0, i-2) || made.Unknown != "" {
				t.Errorf("%d signatures, unknown %q", len(made.Signatures), made.Unknown)
			}
		})
	}
	journal := map[string]struct {
		births, sigs int
		keys, made   int
		step         string
	}{
		"the first birth":      {1, 0, 1, 0, ceremony.StepMainKeyBirth},
		"the second birth":     {2, 0, 2, 0, ceremony.StepMainKeyBirth},
		"the first signature":  {0, 1, 2, 1, ceremony.StepMainKeySign},
		"the second signature": {0, 2, 2, 2, ceremony.StepMainKeySign},
		"a revocation":         {0, 3, 2, 3, ceremony.StepMainKeySign},
		"a certification":      {0, 9, 2, 9, ceremony.StepMainKeySign},
		"the last signature":   {0, 14, 2, 14, ceremony.StepMainKeySign},
	}
	for name, c := range journal {
		t.Run("the line of "+name, func(t *testing.T) {
			r := b.run(t)
			r.births.failAt, r.sigs.failAt = c.births, c.sigs
			made, err := r.make()
			var stop *ceremony.MainKeyStopError
			if !errors.As(err, &stop) || stop.Step != c.step || !strings.Contains(err.Error(), "was not written") {
				t.Fatalf("%v", err)
			}
			signs := 0
			for _, line := range r.log {
				if strings.HasSuffix(line, ":sign") || line == "about A 0" {
					signs++
				}
			}
			// every certification of A is the last of its kind, so a card signs no more than the first ten
			if len(made.Keys) != c.keys || len(made.Signatures) != c.made || signs != min(c.made, 10) || made.Files != nil || made.Unknown != "" {
				t.Errorf("%d keys, %d signatures, %d asked of a card, unknown %q", len(made.Keys), len(made.Signatures), signs, made.Unknown)
			}
		})
	}
}
