//go:build linux || darwin

package ceremony_test

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The tests of single refusals and words of the making of the keys of a company's birth.

// ckFileTrace is the trace of a ceremony folder, and the path of its journal of births.
func ckFileTrace(t *testing.T) (ceremony.Trace, string) {
	t.Helper()
	dir := t.TempDir()
	f, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	wr := &fsx.Writer{FS: f}
	t.Cleanup(func() { _ = wr.Close(); _ = f.Close() })
	births, err := wr.CreateJournal("births.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := wr.CreateJournal("signatures.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	return ceremony.NewFileTrace(births, sigs), filepath.Join(dir, "births.jsonl")
}

// A birth that stopped after its second or third key of a card leaves that many keys under one label.
func TestCompanyKeysDeleteSeveralKeysOfOneCardInTheRealJournal(t *testing.T) {
	for name, slots := range map[string][]string{"after the second key": {"86", "87"}, "after the third key": {"86", "87", "89"}} {
		t.Run(name, func(t *testing.T) {
			o := ckOptions{halfBorn: map[string][]string{"202": slots}}
			w := ckNew(t, o)
			in := w.keysIn()
			in.Doomed = w.confirm(o)
			trace, path := ckFileTrace(t)
			in.Trace = trace
			made, err := w.p.MakeKeys(in)
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(made.Deleted) != len(slots) || strings.Count(string(data), files.PurposeHalfBornDeleted) != len(slots) ||
				strings.Count(string(data), "\n") != len(slots)+len(ckPlanned) {
				t.Errorf("%d deleted, journal:\n%s", len(made.Deleted), data)
			}
			// one place is noted once
			first, _, _ := strings.Cut(string(data), "\n")
			if err := trace.Births().Append([]byte(first)); err == nil || !strings.Contains(err.Error(), "noted twice") {
				t.Errorf("a second line of a delete: %v", err)
			}
		})
	}
}

func TestCompanyKeysAskAboutBeforeEachKey(t *testing.T) {
	w := ckNew(t, ckOptions{})
	in := w.keysIn()
	var acts []ceremony.MainKeyAct
	in.About = func(a ceremony.MainKeyAct) error {
		acts = append(acts, a)
		w.calls = append(w.calls, "about "+a.Purpose)
		return nil
	}
	made, err := w.p.MakeKeys(in)
	if err != nil {
		t.Fatal(err)
	}
	for n, c := range w.calls {
		if strings.HasSuffix(c, " make") && !slices.ContainsFunc(w.calls[max(0, n-1):n], func(s string) bool { return strings.HasPrefix(s, "about ") }) {
			t.Errorf("no question before %q: %q", c, w.calls)
		}
	}
	for n, a := range acts {
		if n >= len(made.Keys) || a.Label != made.Keys[n].Label || a.Purpose != made.Keys[n].Purpose || a.N != 0 {
			t.Errorf("act %d: %+v", n, a)
		}
	}
	for _, k := range made.Keys {
		if k.Evidence == nil || k.Evidence.Serial != k.Serial {
			t.Errorf("no evidence: %+v", k)
		}
	}
	for stop := 1; stop <= 6; stop++ {
		w := ckNew(t, ckOptions{})
		in := w.keysIn()
		n, no := 0, errors.New("the test says no")
		in.About = func(ceremony.MainKeyAct) error {
			if n++; n == stop {
				return no
			}
			return nil
		}
		made, err := w.p.MakeKeys(in)
		if !errors.Is(err, no) || len(w.held()) != stop-1 || made.Keys[len(made.Keys)-1].Stands != ceremony.CompanyPlaceholder {
			t.Errorf("about %d: %v, held %q", stop, err, w.held())
		}
	}
}

func TestCompanyKeysRefuseOneKeyTwice(t *testing.T) {
	w := ckNew(t, ckOptions{})
	var spki []byte
	var key *ecdsa.PublicKey
	w.born = func(at string, b *rootcard.Born) {
		switch at {
		case "202/86 make":
			spki, key = slices.Clone(b.SPKI), b.Evidence.Key
		case "101/86 make":
			b.SPKI, b.Evidence.Key = slices.Clone(spki), key
		}
	}
	made := false
	w.after = func(c string) { made = made || c == "101/86 make" }
	w.state = func(at string, s *rootcard.State) {
		if made && strings.HasPrefix(at, "101/") {
			s.Slots[slices.IndexFunc(s.Slots, func(x rootcard.SlotState) bool { return x.Slot == "86" })].SPKI = spki
		}
	}
	_, err := w.p.MakeKeys(w.keysIn())
	if err == nil || !strings.Contains(err.Error(), "one key twice") || w.shown != nil {
		t.Fatalf("%v", err)
	}
}

func TestCompanyKeysRefuseAnEmptiedSlotThatHoldsAKey(t *testing.T) {
	o := ckOptions{noRecovery: true, halfBorn: map[string][]string{"101": {"89"}}}
	w := ckNew(t, o)
	in := w.keysIn()
	in.Doomed = w.confirm(o)
	made := false
	w.after = func(c string) { made = made || c == "101/87 make" }
	w.state = func(at string, s *rootcard.State) {
		if made && strings.HasPrefix(at, "101/") {
			s.Slots[slices.IndexFunc(s.Slots, func(x rootcard.SlotState) bool { return x.Slot == "89" })].Key = rootcard.Yes
		}
	}
	if _, err := w.p.MakeKeys(in); err == nil || !strings.Contains(err.Error(), "holds a key after its delete") {
		t.Fatalf("%v", err)
	}
}

func TestCompanyKeysHoldEachNewSlotToItsKeyAtTheLastLook(t *testing.T) {
	for name, change := range map[string]func(x *rootcard.SlotState){
		"no key":              func(x *rootcard.SlotState) { x.Key = rootcard.No },
		"another key":         func(x *rootcard.SlotState) { x.SPKI = []byte("other") },
		"another certificate": func(x *rootcard.SlotState) { x.Certificate = rootcard.OtherCertificate },
	} {
		t.Run(name, func(t *testing.T) {
			w := ckNew(t, ckOptions{})
			made := false
			w.after = func(c string) { made = made || c == "202/87 make" }
			w.state = func(at string, s *rootcard.State) {
				if made && strings.HasPrefix(at, "202/") {
					change(&s.Slots[slices.IndexFunc(s.Slots, func(x rootcard.SlotState) bool { return x.Slot == "86" })])
				}
			}
			if _, err := w.p.MakeKeys(w.keysIn()); err == nil || !strings.Contains(err.Error(), "does not hold the key that was made") {
				t.Fatalf("%v", err)
			}
		})
	}
}

// What a stop says of a change follows what the card said of it.
func TestCompanyKeysSayWhatMayHaveHappened(t *testing.T) {
	for name, c := range map[string]struct {
		at           string
		point        rootcardtest.Command
		n            int
		after        bool
		stands, says string
		unknown      bool
	}{
		// the certificate is sent in parts, and the second is the last
		"the placeholder, sent": {"202/86 placeholder", rootcardtest.PutData, 2, true, ceremony.CompanyPlaceholder, "may have been written", true},
		"the key, sent":         {"202/87 make", rootcardtest.GenerateKey, 1, true, ceremony.CompanyKeyMayExist, "may have been made", true},
		"the key, not sent":     {"202/87 make", 0, 0, false, ceremony.CompanyPlaceholder, "was not made", false},
		"the delete, sent":      {"101/86 delete", rootcardtest.DeleteKey, 1, true, "", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			o := ckOptions{}
			if c.stands == "" {
				o = ckHalfBorn
			}
			w := ckNew(t, o)
			in := w.keysIn()
			in.Doomed = w.confirm(o)
			serial := c.at[:3]
			w.before = func(call string) error {
				if call == c.at {
					if c.after {
						w.cards[serial].PullAfter(rootcardtest.Point{Command: c.point, N: c.n})
					} else {
						w.cards[serial].NoTouch()
					}
				}
				return nil
			}
			made, err := w.p.MakeKeys(in)
			if err == nil || !strings.Contains(err.Error(), c.says) || strings.Contains(err.Error(), `\x20`) {
				t.Fatalf("%v", err)
			}
			if (made.Unknown != "") != c.unknown || strings.Contains(made.Unknown, `\x20`) {
				t.Errorf("unknown %q", made.Unknown)
			}
			if c.stands == "" {
				if made.DeleteUnknown == nil || !made.DeleteAsked {
					t.Errorf("no unknown delete: %+v", made)
				}
			} else if got := made.Keys[len(made.Keys)-1].Stands; got != c.stands {
				t.Errorf("stands %q", got)
			}
		})
	}
}

func TestCompanyKeysSayNotCheckedAfterTheContextEnded(t *testing.T) {
	w := ckNew(t, ckOptions{})
	w.after = func(c string) {
		if c == "202/87 make" {
			w.cancel()
		}
	}
	_, err := w.p.MakeKeys(w.keysIn())
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "was not checked") || strings.Contains(err.Error(), "accepted") {
		t.Fatalf("%v", err)
	}
}

func TestCompanyKeysLeaveOutARecoveryKeyThatIsNotProven(t *testing.T) {
	w := ckNew(t, ckOptions{})
	w.before = func(c string) error {
		if c == "202/89 agree" {
			return errors.New("the test fails here")
		}
		return nil
	}
	made, err := w.p.MakeKeys(w.keysIn())
	if err == nil {
		t.Fatal("no stop")
	}
	got := made.Attested()
	if _, ok := got[ceremony.CompanyKey{Label: made.Keys[2].Label, Purpose: port.PurposeBackupRecovery}]; ok || len(got) != 2 || !made.Keys[2].Checked {
		t.Errorf("attested %d: %+v", len(got), made.Keys)
	}
}

func TestCompanyKeysRefuseAKeyThatACompletedCeremonyNames(t *testing.T) {
	w := ckNew(t, ckHalfBorn)
	before := w.held()
	spki := []byte(w.old["101/86"])
	for name, c := range map[string]struct {
		named   [][]byte
		digests map[string]bool
	}{
		"by key":    {[][]byte{spki}, map[string]bool{}},
		"by digest": {[][]byte{}, map[string]bool{files.Digest(spki): true}},
	} {
		if _, err := w.p.ConfirmDeletes(c.named, c.digests, w); err == nil || !strings.Contains(err.Error(), "a completed ceremony") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := w.held(); !slices.Equal(got, before) {
		t.Errorf("held %q", got)
	}
}

func TestCompanyKeysSayNothingWasDeletedBeforeTheAttempt(t *testing.T) {
	w := ckNew(t, ckHalfBorn)
	w.p.SetBirth(func(context.Context, uint32, int, string) (ceremony.CompanyBirthCard, error) {
		return nil, errors.New("busy")
	})
	_, err := w.p.ConfirmDeletes([][]byte{}, map[string]bool{}, w)
	if err == nil || !strings.Contains(err.Error(), "could not be opened") || !strings.Contains(err.Error(), "no key was made or deleted") {
		t.Fatalf("%v", err)
	}
}

func TestCompanyKeysSayAPanicOfTheSwapQuestion(t *testing.T) {
	w := ckNew(t, ckOptions{})
	w.swapDoes = func(ceremony.CompanySwap) error { panic("test") }
	_, err := w.p.MakeKeys(w.keysIn())
	if err == nil || !strings.Contains(err.Error(), "panicked") || strings.Contains(err.Error(), "nothing was written") {
		t.Fatalf("%v", err)
	}
}

func TestCompanyKeysRefuseASealedFileThatDoesNotStand(t *testing.T) {
	for name, misnamed := range map[string]bool{"not written": false, "misnamed": true} {
		w := ckNew(t, ckOptions{})
		w.p.Unsealed(1, misnamed)
		if made, err := w.p.MakeKeys(w.keysIn()); err == nil || made != nil || !strings.Contains(err.Error(), "proven and sealed") || len(w.calls) != 0 {
			t.Errorf("%s: %v, %q", name, err, w.calls)
		}
	}
}

func TestCompanyKeysWipeTheAnswersAfterTheSealing(t *testing.T) {
	w := ckNew(t, ckOptions{})
	secrets := w.p.Secrets()
	n := 0
	for _, s := range secrets {
		// all but the management keys and PINs of the proofs, which the births use
		if strings.Trim(string(s), "\x00") != "" {
			n++
		}
	}
	if n != 4 {
		t.Errorf("%d secrets are left, not the two of each proof", n)
	}
}

func TestCompanyKeysStopWhenALineCannotBeShown(t *testing.T) {
	w := ckNew(t, ckOptions{})
	w.p.BreakConsole()
	_, err := w.p.MakeKeys(w.keysIn())
	if err == nil || !strings.Contains(err.Error(), "could not be shown") || slices.ContainsFunc(w.calls, func(c string) bool { return !strings.HasSuffix(c, " look") }) {
		t.Fatalf("%v, %q", err, w.calls)
	}
}

func TestCompanyKeysCountNoTouchForASlotWithNoKeyToDelete(t *testing.T) {
	o := ckOptions{gone: map[string][]string{"202": {"86", "87"}}}
	w := ckNew(t, o)
	in := w.keysIn()
	d, err := w.p.ConfirmDeletes([][]byte{}, map[string]bool{}, w)
	if err != nil {
		t.Fatal(err)
	}
	in.Doomed = d
	made, err := w.p.MakeKeys(in)
	if err != nil {
		t.Fatal(err)
	}
	// the sixteen touches up to the signatures, and none for the two deletes
	if made.TouchesInAll != w.plan.Touches-2 || made.Touches != 16 || w.touchLines() != 14 || len(made.Births.Lines) != len(ckPlanned)+2 {
		t.Errorf("%d of %d touches, %d in the plan, %d lines", made.Touches, made.TouchesInAll, w.plan.Touches, len(made.Births.Lines))
	}
}
