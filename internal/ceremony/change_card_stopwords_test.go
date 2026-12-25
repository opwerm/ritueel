package ceremony_test

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The words of a lost signature, in the stop of a run.
const cdUnlisted = "may have made a signature that no line of the journal lists"

// A closed attempt with no line of its key may have left one in the slot only until a later completed ceremony bears a key there.
func TestASlotThatACompletedCeremonyTookHasNoLostKeyLeft(t *testing.T) {
	t.Parallel()
	w, _ := cdOne(t)
	first := cbStopped(w)
	w.now = w.now.Add(time.Hour)
	p, _ := w.mustRun()
	if !slices.Equal(p.CardBirths[0].Unjournaled, []string{first}) {
		t.Fatalf("the plan after the close: %+v", p.CardBirths)
	}
	w.now = w.now.Add(time.Hour)
	// one delegation is one key: the bound one is withdrawn, and a new one asks for a key in the same place
	if err := os.Remove(filepath.Join(w.dir(), "want", "delegations", "daily.yaml")); err != nil {
		t.Fatal(err)
	}
	w.cbWant("daily2", "sign", "on", "day", "0"+cbSerial)
	p, _ = w.mustPlan()
	if b := p.CardBirths[0]; len(b.Unjournaled)+len(b.Destroys) != 0 {
		t.Errorf("a key that is gone is named: %+v", b)
	}
	cbHas(t, p, "subkey 1: the signature slot must be empty; a run refuses a card that holds a key there")

	// an attempt that is closed after that ceremony counts again
	second := cbStopped(w)
	w.now = w.now.Add(time.Hour)
	p, _ = w.mustPlan()
	if b := p.CardBirths[0]; !slices.Equal(b.Unjournaled, []string{second}) {
		t.Errorf("after a later close: %+v", b)
	}
}

// A closed attempt that bore a key took the slot too: what an attempt before it may have left there is gone.
func TestASlotThatALaterClosedAttemptTookHasNoLostKeyLeft(t *testing.T) {
	t.Parallel()
	w, _ := cdOne(t)
	cbStopped(w)
	w.now = w.now.Add(time.Hour)
	key := strings.Repeat("cd", 32)
	second := cbStopped(w, cbLine("openpgp-sign", "signature", key))
	w.now = w.now.Add(time.Hour)
	p, _ := w.mustPlan()
	b := p.CardBirths[0]
	if len(b.Unjournaled) != 0 || !slices.Equal(b.Destroys, []ceremony.OldKey{{Ceremony: second, PublicKeySHA256: key}}) {
		t.Errorf("the plan: %+v", b)
	}
}

// A request that stands keeps its key when its delegation gets another name: no plan destroys it.
func TestTheKeyOfAStandingRequestIsNotDestroyedUnderAnotherName(t *testing.T) {
	t.Parallel()
	w, k := cdTwo(t)
	k.lost = 2
	p, found := w.mustPlan()
	if _, err := w.run(p, found); err == nil {
		t.Fatal("the run went through")
	}
	if out := w.close(p.Name); out.code != cgOK {
		t.Fatalf("close: %d %s", out.code, out.stderr)
	}
	k.lost = 0
	w.now = w.now.Add(time.Hour)
	wants := filepath.Join(w.dir(), "want", "delegations")
	if err := os.Rename(filepath.Join(wants, "daily.yaml"), filepath.Join(wants, "other.yaml")); err != nil {
		t.Fatal(err)
	}
	_, _, err := w.plan()
	cgRefused(t, "another name", err, ceremony.ReasonSlotOccupied)
	if err == nil || !strings.Contains(err.Error(), "would destroy the key of the request requests/daily") {
		t.Errorf("the words: %v", err)
	}
	if err := os.Rename(filepath.Join(wants, "other.yaml"), filepath.Join(wants, "daily.yaml")); err != nil {
		t.Fatal(err)
	}
	p, _ = w.mustPlan()
	if len(p.CardBirths) != 1 || p.Bindings.Subkeys[0].Fingerprint == "" {
		t.Errorf("the name put back: %+v", p.Bindings)
	}
}

// A stop at the second key leaves the request of the first, and the next run binds it with no new key.
func TestAStopAtTheSecondKeyLeavesTheFirstRequest(t *testing.T) {
	t.Parallel()
	w, k := cdTwo(t)
	proofs := 0
	k.proof = func(f attesttest.CardFields) attesttest.CardFields {
		if proofs++; proofs == 2 {
			return f.With(attesttest.CardSerial, attesttest.Integer(t, 87654321))
		}
		return f
	}
	p, found := w.mustPlan()
	_, err := w.run(p, found)
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || stop.Step != ceremony.StepCardProof {
		t.Fatalf("the run gave %v", err)
	}
	if !w.exists("requests/daily") || w.exists("requests/ssh") || !strings.Contains(err.Error(), "requests/daily/ stands") {
		t.Errorf("the request of the first key: %v", err)
	}
	if strings.Contains(err.Error(), cdUnlisted) {
		t.Errorf("every signature has its line: %v", err)
	}
	if out := w.close(p.Name); out.code != cgOK {
		t.Fatalf("close: %d %s", out.code, out.stderr)
	}
	w.now = w.now.Add(time.Hour)
	k.proof = nil
	p2, _ := w.mustRun()
	if len(p2.CardBirths) != 1 || !strings.HasSuffix(p2.CardBirths[0].Place, "/authentication") {
		t.Errorf("the next run made other keys: %+v", p2.CardBirths)
	}
	w.bound("after the second run", k, cdSlotTwo)
}

// From the moment a new key is asked to sign until its line stands, a stop says that a signature may be in no line.
func TestTheStopSaysThatASignatureMayBeInNoLine(t *testing.T) {
	t.Parallel()
	for name, lost := range map[string]int{"the first key": 1, "the second key": 2} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, k := cdTwo(t)
			k.lost = lost
			p, found := w.mustPlan()
			_, err := w.run(p, found)
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) || stop.Step != ceremony.StepCardSign {
				t.Fatalf("the run gave %v", err)
			}
			slot := []string{"signature", "authentication"}[lost-1]
			if !strings.Contains(err.Error(), "the new key in the "+slot+" slot "+cdUnlisted) {
				t.Errorf("the words: %v", err)
			}
		})
	}
}

// The words of the two answers of a card that a missed touch can give.
const (
	cdNoTouch     = "the back signature was not made: no touch was given in time (status 6600)"
	cdNoTouchOr   = "the back signature was not made: no touch was given in time, or the card no longer held the PIN as verified (status 6982)"
	cdTouchSpoken = "touch was given"
)

// A touch that nobody gives is said by the stop, for the signing key and for the authentication key, with the words
// of the status that the card gave.
func TestAMissedTouchIsSaid(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		missed   int
		security bool
		words    string
	}{
		"the first key, 6600":  {1, false, cdNoTouch},
		"the second key, 6600": {2, false, cdNoTouch},
		"the first key, 6982":  {1, true, cdNoTouchOr},
		"the second key, 6982": {2, true, cdNoTouchOr},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := cbTwo(t)
			// both keys ask for a touch here: the signing key of cbTwo asks for none
			w.cbWant("daily", "sign", "on", "day", "0"+cbSerial)
			k := cdNewCard(t, w.now, openpgpcardtest.Options{MissedTouchAsSecurity: x.security})
			k.card.SetKey(openpgpcardtest.Decryption, openpgpcardtest.Key{Fingerprint: [20]byte{2}, Created: time.Unix(1_700_000_000, 0)})
			w.ride = k.inputs
			k.missed = x.missed
			p, found := w.mustPlan()
			_, err := w.run(p, found)
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) || stop.Step != ceremony.StepCardSign {
				t.Fatalf("the run gave %v", err)
			}
			slot := []string{"signature", "authentication"}[x.missed-1]
			if !strings.Contains(err.Error(), "the new key in the "+slot+" slot did not become a request: "+x.words) {
				t.Errorf("the words: %v", err)
			}
		})
	}
}

// With touch off no touch was waited for, so the same answers of the card say nothing of a touch.
func TestARefusalWithTouchOffNamesNoTouch(t *testing.T) {
	t.Parallel()
	for name, status := range map[string]uint16{"6600": 0x6600, "6982": 0x6982} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := cgNew(t)
			w.cbWant("daily", "sign", "off", "day", "0"+cbSerial)
			k := cdNewCard(t, w.now, openpgpcardtest.Options{})
			k.lost, k.lostErr = 1, &openpgpapp.StatusError{Op: "compute-signature", SW: status}
			w.ride = k.inputs
			p, found := w.mustPlan()
			_, err := w.run(p, found)
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) || stop.Step != ceremony.StepCardSign {
				t.Fatalf("the run gave %v", err)
			}
			if !strings.Contains(err.Error(), "the back signature was not made") || strings.Contains(err.Error(), cdTouchSpoken) {
				t.Errorf("the words: %v", err)
			}
		})
	}
}

// A slot that shows another key than the one just born: the stop says what the next plan names and what a run then does, and it is so.
func TestASlotThatShowsAnotherKeyIsSaidAsTheNextRunTreatsIt(t *testing.T) {
	t.Parallel()
	w, k := cdOne(t)
	k.swap = true
	p, found := w.mustPlan()
	_, err := w.run(p, found)
	if err == nil {
		t.Fatal("the run went through")
	}
	for _, want := range []string{
		"the slot shows another key than the one just made, or none; the journal of births lists the key that was made, so the next plan names that one and not the key that the slot shows",
		"destroys the listed key if the slot holds it again, and refuses any other key there",
		"is in its slot if nothing else was put there",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the stop lacks %q: %v", want, err)
		}
	}
	out := w.close(p.Name)
	if out.code != cgOK || !strings.Contains(out.stderr, "the signature slot of the card holds it if nothing else was put there; the next plan names it") {
		t.Fatalf("close: %d %s", out.code, out.stderr)
	}
	w.now = w.now.Add(time.Hour)
	before := cdDigest(t, k.card.PublicKey(openpgpcardtest.Signature))
	p2, found2 := w.mustPlan()
	if b := p2.CardBirths[0]; len(b.Destroys) != 1 || len(b.Unjournaled) != 0 {
		t.Fatalf("the next plan: %+v", b)
	}
	_, err = w.run(p2, found2)
	cgRefused(t, "the next run", err, "slot-occupied")
	if cdDigest(t, k.card.PublicKey(openpgpcardtest.Signature)) != before {
		t.Error("the other key was destroyed")
	}
}

// cdFill binds n more subkeys under the adopted key in the certificate that found holds, as if earlier ceremonies had.
func cdFill(w *cgW, found *ceremony.Found, n int) {
	t := w.t
	t.Helper()
	st := found.Key
	held, err := openpgp.ParseHeldDigest(st.CertificateSHA256)
	if err != nil {
		t.Fatal(err)
	}
	fk, err := openpgp.ReadForeignCertificate(st.Certificate, held)
	if err != nil {
		t.Fatal(err)
	}
	store, err := software.Open(software.Config{KeyDir: w.keyDir(), BundleDir: w.dir(), Mode: software.ModePassphrase, Passphrases: w})
	if err != nil {
		t.Fatal(err)
	}
	key, err := store.OpenAdopted(context.Background(), st.Label, software.Expect{Fingerprint: st.Fingerprint, Created: st.Created, Cert: st.Certificate})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := openpgp.NewAdoptedIssuer(fk, key)
	if err != nil {
		t.Fatal(err)
	}
	var bindings []*openpgp.AdoptedBinding
	for range n {
		r := exporttest.Request(t, st.Certificate, "sign", w.now.Add(-2*time.Minute))
		sub, backs, err := openpgp.SplitSubkeyFile(r.Subkey, 1)
		if err != nil {
			t.Fatal(err)
		}
		b, err := openpgp.BindAdoptedSubkey(rand.Reader, issuer, openpgp.AdoptedBindParams{CeremonyTime: w.now.Add(-time.Minute), Subkey: sub, BackSig: backs[0], Capability: "sign"})
		if err != nil {
			t.Fatal(err)
		}
		bindings = append(bindings, b)
	}
	full, err := openpgp.MergeBindings(st.Certificate, held, bindings...)
	if err != nil {
		t.Fatal(err)
	}
	st.Certificate, st.CertificateSHA256 = full, files.Digest(full)
}

// A certificate with no room for the new keys is refused by the plan, so no card makes a key that could not be bound.
func TestThePlanOfABirthRefusesACertificateWithNoRoom(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		room  int
		words string
	}{
		"no room at all":      {0, "the new key for the delegation daily cannot be bound"},
		"room for one of two": {1, "the new subkeys cannot be bound together"},
		"room for both":       {2, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, k := cdTwo(t)
			found, err := w.find()
			if err != nil {
				t.Fatal(err)
			}
			have := len(cgSubkeysOf(t, found.Key.Certificate))
			cdFill(w, found, openpgp.MaxForeignSubkeys-have-x.room)
			var in ceremony.RunIn
			k.inputs(&in)
			p, err := ceremony.MakeBindingPlan(context.Background(), found, in.Change, w.env(""))
			if x.words == "" {
				if err != nil || len(p.CardBirths) != 2 {
					t.Errorf("a certificate with room: %v", err)
				}
			} else {
				cgRefused(t, name, err, ceremony.ReasonBindingRefused)
				if p != nil || !strings.Contains(err.Error(), x.words) || !strings.Contains(err.Error(), "64 subkeys") {
					t.Errorf("the plan %v, the words %v", p, err)
				}
			}
			if k.opens != 0 {
				t.Error("a card was opened")
			}
		})
	}
}
