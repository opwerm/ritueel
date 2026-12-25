package ceremony_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

var cdSlotOne = map[string]openpgpcardtest.Slot{"daily": openpgpcardtest.Signature}

var cdSlotTwo = map[string]openpgpcardtest.Slot{"daily": openpgpcardtest.Signature, "ssh": openpgpcardtest.Authentication}

// cdJournal is a journal of a ceremony as lines.
func (w *cgW) cdJournal(ceremonyName, file string) []string {
	w.t.Helper()
	b := w.read("history/" + ceremonyName + "/" + file)
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func TestARunInWhichACardMakesOneKey(t *testing.T) {
	t.Parallel()
	w, k := cdOne(t)
	person := cdDigest(t, k.card.PublicKey(openpgpcardtest.Authentication))
	p, done := w.mustRun()
	w.bound("after the run", k, cdSlotOne)
	if cdDigest(t, k.card.PublicKey(openpgpcardtest.Authentication)) != person {
		t.Error("the key of the person in the other slot was changed")
	}
	births := w.cdJournal(p.Name, "births.jsonl")
	line, err := files.ReadBirthLine([]byte(births[0]))
	if len(births) != 1 || err != nil || line.Place != cbSerial+"/signature" || line.Purpose != "openpgp-sign" ||
		line.PublicKeySHA256 != cdDigest(t, k.card.PublicKey(openpgpcardtest.Signature)) {
		t.Errorf("the journal of births: %v %v", births, err)
	}
	sigs := w.cdJournal(p.Name, "signatures.jsonl")
	first, err := files.ReadSignatureLine([]byte(sigs[0]))
	if len(sigs) != 2 || err != nil || first.Kind != files.KindSubkeyBackSignature || first.Key != w.requestKey("daily").Fingerprint() {
		t.Errorf("the journal of signatures: %v %v", sigs, err)
	}
	transcript := string(w.read("history/" + p.Name + "/transcript.txt"))
	for _, want := range []string{"touch the card now", "new subkey for the delegation daily: fingerprint " + w.requestKey("daily").Fingerprint(), "writes: requests/daily/daily.proof.json"} {
		if !strings.Contains(transcript, want) {
			t.Errorf("the transcript lacks %q", want)
		}
	}
	if k.opens != 1 || k.asks != 1 || k.wire.Closed() != 1 || done.TrustSequence != 2 {
		t.Errorf("opened %d times, PINs asked %d times, closed %d times, sequence %d", k.opens, k.asks, k.wire.Closed(), done.TrustSequence)
	}
	w.noPINs()
	if f, err := w.find(); err != nil || !f.Nothing() {
		t.Errorf("after the run: %+v, %v", f, err)
	}
}

func TestARunInWhichACardMakesTwoKeys(t *testing.T) {
	t.Parallel()
	w, k := cdTwo(t)
	person := cdDigest(t, k.card.PublicKey(openpgpcardtest.Signature))
	p, _ := w.mustRun()
	w.bound("after the run", k, cdSlotTwo)
	if person != "" || len(w.cdJournal(p.Name, "births.jsonl")) != 2 || len(w.cdJournal(p.Name, "signatures.jsonl")) != 4 {
		t.Errorf("the journals of two keys")
	}
	kinds := []string{}
	for _, l := range w.cdJournal(p.Name, "signatures.jsonl") {
		x, err := files.ReadSignatureLine([]byte(l))
		if err != nil {
			t.Fatal(err)
		}
		kinds = append(kinds, x.Kind)
	}
	if !slices.Equal(kinds, []string{files.KindSubkeyBackSignature, files.KindSubkeyBackSignature, files.KindSubkeyBinding, files.KindSubkeyBinding}) {
		t.Errorf("the order of the signatures: %v", kinds)
	}
	w.noPINs()
}

func TestACardRunWithAStandingRequestBesideABirth(t *testing.T) {
	t.Parallel()
	w, k := cdOne(t)
	standing := w.request("other", "authenticate")
	w.mustRun()
	var got []string
	for _, s := range cgSubkeysOf(t, w.state().Certificate) {
		got = append(got, s.Fingerprint)
	}
	for _, want := range []string{standing.Fingerprint, w.requestKey("daily").Fingerprint()} {
		if !slices.Contains(got, want) {
			t.Errorf("the certificate lacks %s: %v", want, got)
		}
	}
	w.clean("mixed")
	if k.opens != 1 {
		t.Errorf("opened %d times", k.opens)
	}
}

func TestASavedPlanWithABirthRuns(t *testing.T) {
	t.Parallel()
	w, k := cdOne(t)
	p, found := w.mustPlan()
	w.save(p, found)
	if _, err := w.run(p, nil); err != nil {
		t.Fatal(err)
	}
	w.bound("after the saved plan", k, cdSlotOne)
}

func TestARunWithNoBirthOpensNoCard(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	r := w.request("daily", "sign")
	k := cdNewCard(t, w.now, openpgpcardtest.Options{})
	w.ride = k.inputs
	w.mustRun()
	w.wantSubkeys("no birth", r)
	if k.opens != 0 || k.asks != 0 {
		t.Errorf("a plan with no birth opened the card %d times and asked for the PINs %d times", k.opens, k.asks)
	}
}

// nothingWritten fails the test when a run that was refused before the attempt wrote a plan folder or an attempt, or changed the signature slot.
func (w *cgW) nothingWritten(what string, p *ceremony.PlanOut, err error) {
	w.t.Helper()
	if err == nil {
		w.t.Fatalf("%s: the run was taken", what)
	}
	if w.exists("history/"+p.Name) || w.exists("requests/daily") {
		w.t.Errorf("%s: something was written: %v", what, err)
	}
	if strings.Contains(err.Error(), cbSerial) {
		w.t.Errorf("%s: the text names the serial number: %v", what, err)
	}
	w.noPINs(err)
}

func TestARunWithABirthNeedsTheCardAndThePINs(t *testing.T) {
	t.Parallel()
	for name, drop := range map[string]func(*ceremony.RunIn){
		"no card": func(in *ceremony.RunIn) { in.OpenCard = nil },
		"no PINs": func(in *ceremony.RunIn) { in.CardPINs = nil },
	} {
		w, k := cdOne(t)
		p, found := w.mustPlan()
		w.ride = func(in *ceremony.RunIn) { k.inputs(in); drop(in) }
		_, err := w.run(p, found)
		w.nothingWritten(name, p, err)
		if k.opens != 0 || k.asks != 0 || w.asks != 0 {
			t.Errorf("%s: something was asked", name)
		}
	}
}

func TestACardThatDoesNotFitIsRefusedBeforeTheAttempt(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		options openpgpcardtest.Options
		change  func(w *cgW, k *cdCard)
		reason  string
	}{
		"another serial": {options: openpgpcardtest.Options{Serial: "00000009"}, reason: "card-unknown"},
		"old firmware":   {options: openpgpcardtest.Options{Firmware: [3]byte{5, 4, 3}}, reason: "firmware-old"},
		"older than policy": {change: func(w *cgW, _ *cdCard) {
			w.write("ritueel.yaml", strings.Replace(string(w.read("ritueel.yaml")), "min_firmware: 5.7.0", "min_firmware: 5.9.0", 1))
		}, reason: "firmware-old"},
		"one try": {change: func(_ *cgW, k *cdCard) { k.card.SetTries(1, 0, 3) }, reason: "pin-tries-low"},
		"a key of the person": {change: func(_ *cgW, k *cdCard) {
			k.card.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{Fingerprint: [20]byte{7}, Created: time.Unix(1_700_000_000, 0)})
		}, reason: "slot-occupied"},
		"a key with no fingerprint": {change: func(_ *cgW, k *cdCard) { k.card.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{}) }, reason: "slot-occupied"},
		"a key that cannot be read": {change: func(_ *cgW, k *cdCard) {
			k.card.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{})
			k.unreadable = true
		}, reason: "slot-occupied"},
		"a fixed touch": {change: func(_ *cgW, k *cdCard) { k.card.SetTouch(openpgpcardtest.Signature, 2) }, reason: "touch-fixed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := cgNew(t)
			w.cbWant("daily", "sign", "on", "day", "0"+cbSerial)
			k := cdNewCard(t, w.now, x.options)
			w.ride = k.inputs
			if x.change != nil {
				x.change(w, k)
			}
			before := cdDigest(t, k.card.PublicKey(openpgpcardtest.Signature))
			p, found := w.mustPlan()
			_, err := w.run(p, found)
			w.nothingWritten(name, p, err)
			cgRefused(t, name, err, x.reason)
			if x.reason == "slot-occupied" && !strings.Contains(err.Error(), "the signature slot of the card") {
				t.Errorf("the words name no slot: %v", err)
			}
			if k.asks != 0 || w.asks != 0 || cdDigest(t, k.card.PublicKey(openpgpcardtest.Signature)) != before {
				t.Errorf("%s: a secret was asked, or the slot was changed", name)
			}
		})
	}
}

// verifies counts the commands of the log that send a PIN.
func cdVerifies(k *cdCard) int {
	n := 0
	for _, c := range k.card.Log() {
		if c.INS == 0x20 && c.P1 == 0 && c.Lc > 0 {
			n++
		}
	}
	return n
}

func TestAPINThatIsRefusedStopsBeforeTheAttempt(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		user, admin, reason string
		sent                int
	}{
		"wrong user PIN":    {user: "not-it-12", admin: cdAdminPIN, reason: "wrong-pin", sent: 1},
		"wrong Admin PIN":   {user: cdUserPIN, admin: "not-it-12", reason: "wrong-pin", sent: 2},
		"factory user PIN":  {user: "123456", admin: cdAdminPIN, reason: "pin-default"},
		"factory Admin PIN": {user: cdUserPIN, admin: "12345678", reason: "pin-default"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, k := cdOne(t)
			k.user, k.admin = x.user, x.admin
			p, found := w.mustPlan()
			_, err := w.run(p, found)
			w.nothingWritten(name, p, err)
			cgRefused(t, name, err, x.reason)
			var backend *ceremony.BackendError
			if !errors.As(err, &backend) {
				t.Errorf("not a refusal of the card (exit code 4): %v", err)
			}
			if k.asks != 1 || cdVerifies(k) != x.sent || k.wire.Closed() != 1 {
				t.Errorf("asked %d times, sent %d PINs, closed %d times", k.asks, cdVerifies(k), k.wire.Closed())
			}
		})
	}
}

func TestAProofThatDoesNotFitSignsNothing(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(t testing.TB, f attesttest.CardFields) attesttest.CardFields{
		"another serial": func(t testing.TB, f attesttest.CardFields) attesttest.CardFields {
			return f.With(attesttest.CardSerial, attesttest.Integer(t, 87654321))
		},
		"another touch": func(t testing.TB, f attesttest.CardFields) attesttest.CardFields {
			return f.With(attesttest.CardTouch, attesttest.Octets(t, 0))
		},
		"an imported key": func(t testing.TB, f attesttest.CardFields) attesttest.CardFields {
			return f.With(attesttest.CardSource, attesttest.Integer(t, 0))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, k := cdOne(t)
			k.proof = func(f attesttest.CardFields) attesttest.CardFields { return change(t, f) }
			p, found := w.mustPlan()
			_, err := w.run(p, found)
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) || stop.Step != ceremony.StepCardProof || !stop.Attempt {
				t.Fatalf("the run gave %v", err)
			}
			if len(w.read("history/"+p.Name+"/signatures.jsonl")) != 0 || w.exists("requests/daily") || w.newSet("2-") != "" {
				t.Errorf("something was signed or written: %v", err)
			}
			for _, c := range k.card.Log() {
				if c.INS == 0x2A || c.INS == 0x88 {
					t.Errorf("the key signed: %v", c)
				}
			}
			if !strings.Contains(err.Error(), "is refused") || !strings.Contains(err.Error(), "in the signature slot of the card: a new key, which the journal of births lists") {
				t.Errorf("the words: %v", err)
			}
			w.noPINs(err)
			// the next run names the key and replaces it
			out := w.close(p.Name)
			if out.code != cgOK || !strings.Contains(out.stderr, "no requests/daily/ stands, and the journal of births lists the key") {
				t.Fatalf("close: %d %s", out.code, out.stderr)
			}
			w.now = w.now.Add(time.Hour)
			k.proof = nil
			p2, found2 := w.mustPlan()
			if len(p2.CardBirths) != 1 || len(p2.CardBirths[0].Destroys) != 1 {
				t.Fatalf("the next plan: %+v", p2.CardBirths)
			}
			if _, err := w.run(p2, found2); err != nil {
				t.Fatal(err)
			}
			w.bound("after the second run", k, cdSlotOne)
		})
	}
}

// A plan that names a key to destroy, and a slot that is empty: the run says so in one line and goes on.
func TestASlotThatIsEmptyWhereThePlanNamesAKey(t *testing.T) {
	t.Parallel()
	w, k := cdOne(t)
	k.proof = func(f attesttest.CardFields) attesttest.CardFields { return f.Without(attesttest.CardSerial) }
	p, found := w.mustPlan()
	if _, err := w.run(p, found); err == nil {
		t.Fatal("a proof with no serial number was taken")
	}
	if out := w.close(p.Name); out.code != cgOK {
		t.Fatal(out.stderr)
	}
	w.now = w.now.Add(time.Hour)
	fresh := cdNewCard(t, w.now, openpgpcardtest.Options{})
	w.ride = fresh.inputs
	w.mustRun()
	if !strings.Contains(w.console.String(), "the signature slot of the card is empty, so no key is destroyed there") {
		t.Error("the empty slot is not said")
	}
	w.bound("after the second run", fresh, cdSlotOne)
}

// A request that a stopped run left is bound with no new key and no card.
func TestARequestThatStandsAfterAStopIsBoundWithNoCard(t *testing.T) {
	t.Parallel()
	w, k := cdTwo(t)
	p, found := w.mustPlan()
	// stop before the transcript: both requests stand by then
	w.clockHook = func() *time.Time {
		if w.exists("requests/ssh") && !w.exists("history/"+p.Name+"/transcript.txt") {
			w.cancel()
		}
		return nil
	}
	_, err := w.run(p, found)
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) {
		t.Fatalf("the run gave %v", err)
	}
	for _, want := range []string{"requests/daily/ stands", "requests/ssh/ stands", "a request that stands is bound with no new key"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the stop lacks %q: %v", want, err)
		}
	}
	w.clockHook, w.ctx = nil, t.Context()
	out := w.close(p.Name)
	if out.code != cgOK || !strings.Contains(out.stderr, "requests/daily/ stands: the next apply binds its key and makes no new key") {
		t.Fatalf("close: %d %s", out.code, out.stderr)
	}
	w.now = w.now.Add(time.Hour)
	opens := k.opens
	p2, _ := w.mustRun()
	if p2.MakesKeys() || k.opens != opens {
		t.Errorf("the next run made a key")
	}
	w.bound("after the second run", k, cdSlotTwo)
}

// cdSweep runs the bundle of two keys once for each n of 0 up to total whose remainder is part, stops it with cut, settles it and runs it again.
func cdSweep(t *testing.T, part, parts, total int, cut func(w *cgW, k *cdCard, at int)) {
	t.Helper()
	for at := part; at < total; at += parts {
		t.Run(fmt.Sprintf("%03d", at), func(t *testing.T) {
			t.Parallel()
			w, k := cdTwo(t)
			person := cdDigest(t, k.card.PublicKey(openpgpcardtest.Decryption))
			p, found := w.mustPlan()
			cut(w, k, at)
			_, err := w.run(p, found)
			if err == nil {
				// the cut came after the last command or write that matters
				w.bound("a run that went through", k, cdSlotTwo)
				return
			}
			w.cdSettle(p, err)
			k.unplug, w.fsst.at = -1, 0
			w.now = w.now.Add(time.Hour)
			if f, ferr := w.find(); ferr != nil {
				t.Fatalf("after %v: %v", err, ferr)
			} else if !f.Nothing() {
				w.mustRun()
			}
			w.bound("after "+err.Error(), k, cdSlotTwo)
			if cdDigest(t, k.card.PublicKey(openpgpcardtest.Decryption)) != person {
				t.Error("the key of the person was destroyed")
			}
			if tries := cdTries(t, k); tries.User != 3 || tries.Admin != 3 {
				t.Errorf("a try of a PIN was spent: %+v", tries)
			}
			w.noPINs(err)
		})
	}
}

func cdTries(t testing.TB, k *cdCard) openpgpapp.PINTries {
	t.Helper()
	s, err := openpgpapp.Open(k.card.Transport(), 12345678, openpgpapp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	tries, err := s.PINTries()
	if err != nil {
		t.Fatal(err)
	}
	return tries
}

// cdSettle holds the words of a stop to the disk and closes the attempt when one is open.
func (w *cgW) cdSettle(p *ceremony.PlanOut, runErr error) {
	t := w.t
	t.Helper()
	h := "history/" + p.Name + "/"
	attempt, record := w.exists(h+"attempt.json"), w.exists(h+"record.json")
	var stop *ceremony.StoppedError
	if !errors.As(runErr, &stop) {
		if attempt {
			t.Fatalf("an attempt stands and the run gave no stop: %v", runErr)
		}
		return
	}
	if stop.Attempt != (attempt && !record) {
		t.Errorf("the stop says that an attempt is open: %v; attempt %v, record %v: %v", stop.Attempt, attempt, record, runErr)
	}
	text := runErr.Error()
	for _, name := range []string{"daily", "ssh"} {
		stands := w.exists("requests/" + name)
		if strings.Contains(text, "requests/"+name+"/ stands") && !stands || strings.Contains(text, "requests/"+name+"/ does not stand") && stands {
			t.Errorf("the stop is wrong about requests/%s: %s", name, text)
		}
		if stands && attempt && !record && !strings.Contains(text, "requests/"+name+"/ stands") {
			t.Errorf("the stop does not say that requests/%s stands: %s", name, text)
		}
	}
	if attempt && !record {
		if out := w.close(p.Name); out.code != cgOK {
			t.Fatalf("close: %d %s", out.code, out.stderr)
		}
	}
}

// cdCommands is the number of commands of a whole run of two keys.
func cdCommands(t *testing.T) int {
	t.Helper()
	w, k := cdTwo(t)
	w.mustRun()
	return len(k.card.Log())
}

func cdPulled(t *testing.T, part int) {
	t.Parallel()
	total := cdCommands(t)
	if total < 40 {
		t.Fatalf("the run has %d commands", total)
	}
	cdSweep(t, part, 4, total, func(_ *cgW, k *cdCard, at int) { k.unplug = at })
}

func TestACardPulledOutAtEveryCommandPart1(t *testing.T) { cdPulled(t, 0) }
func TestACardPulledOutAtEveryCommandPart2(t *testing.T) { cdPulled(t, 1) }
func TestACardPulledOutAtEveryCommandPart3(t *testing.T) { cdPulled(t, 2) }
func TestACardPulledOutAtEveryCommandPart4(t *testing.T) { cdPulled(t, 3) }

// cdWrites is the number of changing calls of a whole run of two keys.
func cdWrites(t *testing.T) int {
	t.Helper()
	w, _ := cdTwo(t)
	w.mustRun()
	n := 0
	for _, o := range w.fsst.ops() {
		if strings.HasPrefix(o, "write ") {
			n++
		}
	}
	return n
}

func cdCut(t *testing.T, part int) {
	t.Parallel()
	total := cdWrites(t)
	if total < 30 {
		t.Fatalf("the run has %d changing calls", total)
	}
	cdSweep(t, part, 4, total, func(w *cgW, _ *cdCard, at int) {
		w.fsst.kind, w.fsst.at, w.fsst.err = "write", at+1, errors.New("test: the write was cut")
	})
}

func TestACardRunThatStopsAtEveryWritePart1(t *testing.T) { cdCut(t, 0) }
func TestACardRunThatStopsAtEveryWritePart2(t *testing.T) { cdCut(t, 1) }
func TestACardRunThatStopsAtEveryWritePart3(t *testing.T) { cdCut(t, 2) }
func TestACardRunThatStopsAtEveryWritePart4(t *testing.T) { cdCut(t, 3) }
