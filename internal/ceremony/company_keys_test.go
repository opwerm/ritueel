//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The tests of the making of the keys of a company's birth. The names start with ck.

// ckW is a company bundle whose cards are proven and sealed.
type ckW struct {
	*cpW
	p      *ceremony.CompanyPrep
	births *mmkJournal
	// calls is what was asked of the cards of the births: "serial/slot verb".
	calls []string
	// before is called in the place of a call when it gives an error, and after once the card answered.
	before func(call string) error
	after  func(call string)
	born   func(call string, b *rootcard.Born)
	state  func(call string, s *rootcard.State)
	// agrees changes the check of a recovery key's proof.
	agrees func(use func(ecdh.KeyExchanger) error) func(ecdh.KeyExchanger) error
	typed  string
	shown  []ceremony.CompanyKeyMade
	// deletes is what the person types for a delete; empty: the right answer.
	deletes string
	asked   []ceremony.MainKeyHalfBorn
	// spki is the public key that held last saw in each slot, and old that of each half-born key.
	spki, old map[string]string
}

type ckOptions struct {
	both, noRecovery bool
	// halfBorn are the slots that hold a key of a stopped birth, by serial.
	halfBorn map[string][]string
	// gone are slots of the plan's half-born keys that hold no key any more, by serial.
	gone map[string][]string
}

var ckPurposes = map[string]string{"86": "x509-root", "87": port.PurposeOpenPGPPrimary, "89": port.PurposeBackupRecovery}

func ckNew(t *testing.T, o ckOptions) *ckW {
	t.Helper()
	files_ := map[string]string{}
	if o.noRecovery {
		files_["ritueel.yaml"] = strings.Replace(cbSettings, "backup_recovery: true\n", "", 1)
	}
	w := &ckW{cpW: cpNew(t, cpOptions{files: files_}), births: &mmkJournal{}, typed: "yes", spki: map[string]string{}, old: map[string]string{}}
	if o.both {
		w.plugged["202"] = true
	}
	for serial, slots := range o.halfBorn {
		i := slices.Index([]string{"101", "202"}, serial)
		h := &files.CompanyHalfBorn{}
		for _, slot := range slots {
			key := w.halfBornKey(serial, slot)
			switch slot {
			case "86":
				h.X509Root = key
			case "87":
				h.OpenPGPPrimary = key
			case "89":
				h.BackupRecovery = key
			}
		}
		k := &w.plan.CompanyBirth.Keys[i]
		k.HalfBorn = h
		k.CardSteps = files.StepsOfCompanyKey(len(slots), !o.noRecovery)
		w.plan.Touches += int64(len(slots))
	}
	for serial, slots := range o.gone {
		k := &w.plan.CompanyBirth.Keys[slices.Index([]string{"101", "202"}, serial)]
		k.HalfBorn = &files.CompanyHalfBorn{}
		for _, slot := range slots {
			key := &files.HalfBornKey{Ceremony: "20260101T000000Z-apply", Label: "C", PublicKeySHA256: files.Digest([]byte(serial + slot))}
			switch slot {
			case "86":
				k.HalfBorn.X509Root = key
			case "87":
				k.HalfBorn.OpenPGPPrimary = key
			case "89":
				k.HalfBorn.BackupRecovery = key
			}
		}
		k.CardSteps = files.StepsOfCompanyKey(len(slots), !o.noRecovery)
		w.plan.Touches += int64(len(slots))
	}
	if o.halfBorn != nil {
		for _, at := range w.held() {
			w.old[at] = w.spki[at]
		}
	}
	p, err := w.run(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.Seal(); err != nil {
		t.Fatal(err)
	}
	w.p = p
	p.SetBirth(w.openBirth)
	return w
}

// halfBornKey makes a key in the slot, as a birth that stopped before it read it.
func (w *ckW) halfBornKey(serial, slot string) *files.HalfBornKey {
	w.t.Helper()
	i := slices.Index([]string{"101", "202"}, serial)
	mk, err := hex.DecodeString(cpKeys[i])
	if err != nil {
		w.t.Fatal(err)
	}
	o := w.cards[serial].Options(rootcard.JobBirth)
	o.Purpose = ckPurposes[slot]
	c, err := rootcard.Open(context.Background(), o)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.WritePlaceholder(context.Background(), mk); err != nil {
		w.t.Fatal(err)
	}
	if _, _, err := c.MakeKey(context.Background(), mk); err != nil {
		w.t.Fatal(err)
	}
	return &files.HalfBornKey{Ceremony: "20260101T000000Z-apply", Label: "C"}
}

func (w *ckW) openBirth(_ context.Context, serial uint32, row int, purpose string) (ceremony.CompanyBirthCard, error) {
	s := strconv.FormatUint(uint64(serial), 10)
	if !w.plugged[s] {
		return nil, rootcard.ErrNoCard
	}
	o := w.cards[s].Options(rootcard.JobBirth)
	o.Purpose = purpose
	c, err := rootcard.Open(context.Background(), o)
	if err != nil || row != w.rowOf(serial) {
		return nil, errors.Join(err, errors.New("test"))
	}
	w.t.Cleanup(func() { _ = c.Close() })
	return &ckCard{Card: c, w: w, at: s + "/" + c.Slot()}, nil
}

type ckCard struct {
	*rootcard.Card
	w  *ckW
	at string
}

func (c *ckCard) call(verb string, do func()) error {
	name := c.at + " " + verb
	c.w.calls = append(c.w.calls, name)
	if c.w.before != nil {
		if err := c.w.before(name); err != nil {
			return err
		}
	}
	do()
	if c.w.after != nil {
		c.w.after(name)
	}
	return nil
}

func (c *ckCard) Look(ctx context.Context) (st rootcard.State, err error) {
	if e := c.call("look", func() {
		st, err = c.Card.Look(ctx)
		if c.w.state != nil {
			c.w.state(c.at+" look", &st)
		}
	}); e != nil {
		return st, e
	}
	return st, err
}

func (c *ckCard) WritePlaceholder(ctx context.Context, key []byte) (out rootcard.Outcome, err error) {
	if e := c.call("placeholder", func() { out, err = c.Card.WritePlaceholder(ctx, key) }); e != nil {
		return rootcard.Unknown, e
	}
	return out, err
}

func (c *ckCard) MakeKey(ctx context.Context, key []byte) (b rootcard.Born, out rootcard.Outcome, err error) {
	if e := c.call("make", func() {
		b, out, err = c.Card.MakeKey(ctx, key)
		if c.w.born != nil {
			c.w.born(c.at+" make", &b)
		}
	}); e != nil {
		return rootcard.Born{}, rootcard.Unknown, e
	}
	return b, out, err
}

func (c *ckCard) DeleteHalfBorn(ctx context.Context, slot string, spki []byte, bundle [][]byte, key []byte) (out rootcard.Outcome, err error) {
	if e := c.call("delete", func() { out, err = c.Card.DeleteHalfBorn(ctx, slot, spki, bundle, key) }); e != nil {
		return rootcard.Unknown, e
	}
	return out, err
}

func (c *ckCard) ProveAgreementBy(ctx context.Context, pin []byte, touch func(), use func(ecdh.KeyExchanger) error) (a rootcard.Agreement, err error) {
	if c.w.agrees != nil {
		use = c.w.agrees(use)
	}
	if e := c.call("agree", func() { a, err = c.Card.ProveAgreementBy(ctx, pin, touch, use) }); e != nil {
		return a, e
	}
	return a, err
}

func (w *ckW) Fingerprints(_ context.Context, shown []ceremony.CompanyKeyMade) ([]byte, error) {
	w.shown = shown
	w.calls = append(w.calls, "fingerprints")
	return []byte(w.typed), nil
}

func (w *ckW) Deletes(_ context.Context, keys []ceremony.MainKeyHalfBorn) ([]byte, error) {
	w.asked = keys
	if w.deletes != "" {
		return []byte(w.deletes), nil
	}
	return []byte(ceremony.DeleteAnswer(keys)), nil
}

// Births and Signatures make ckW the trace of the run.
func (w *ckW) Births() ceremony.Journal     { return w.births }
func (w *ckW) Signatures() ceremony.Journal { return &mmkJournal{} }

func (w *ckW) keysIn() ceremony.CompanyKeysIn {
	// the typed papers: any 64 bytes are a seed
	seeds := map[string][]byte{}
	for _, k := range w.plan.CompanyBirth.Keys {
		seeds[k.Label] = bytes.Repeat([]byte(k.Label), 64)
	}
	return ceremony.CompanyKeysIn{AttemptWritten: true, Env: aoClockEnv(), Trace: w, Prompts: w, Seeds: seeds,
		About: func(ceremony.MainKeyAct) error { return nil }}
}

// held are the slots of the row that hold a key, as "serial/slot".
func (w *ckW) held() (out []string) {
	w.t.Helper()
	for _, serial := range []string{"101", "202"} {
		c := w.cards[serial]
		c.Insert()
		c.Touch()
		card := c.Open(rootcard.JobBirth)
		s, err := card.Look(context.Background())
		if err != nil {
			w.t.Fatal(err)
		}
		_ = card.Close()
		for _, x := range s.Slots {
			if x.Row == 3 && x.Key == rootcard.Yes {
				out = append(out, serial+"/"+x.Slot)
				w.spki[serial+"/"+x.Slot] = string(x.SPKI)
			}
		}
	}
	return out
}

// journal is each line as "purpose place".
func (w *ckW) journal() (out []string) {
	w.t.Helper()
	for _, raw := range w.births.lines {
		l, err := files.ReadBirthLine(raw)
		if err != nil {
			w.t.Fatal(err)
		}
		out = append(out, l.Purpose+" "+l.Place)
	}
	return out
}

func (w *ckW) touchLines() (n int) {
	for _, l := range strings.Split(w.console.String(), "\n") {
		// the two proofs of the start of the run are touches 1 and 2, and are not of the making of the keys
		if strings.HasPrefix(l, "touch ") && !strings.HasSuffix(l, "to check its management key") {
			n++
		}
	}
	return n
}

// keyWiped says whether the management keys that the cards got are wiped, and pinWiped whether the PINs are.
func (w *ckW) keyWiped(n int) bool {
	for _, serial := range []string{"101", "202"} {
		if len(w.given[serial]) != 2 || strings.Trim(string(w.given[serial][n]), "\x00") != "" {
			return false
		}
	}
	return true
}

// stopped holds what every stop owes: a step, the secrets wiped, and every key on a card named.
func (w *ckW) stopped(made *ceremony.CompanyKeysMade, err error) {
	w.t.Helper()
	var stop *ceremony.CompanyKeysStopError
	if !errors.As(err, &stop) || stop.Step == "" || made == nil {
		w.t.Fatalf("no stop: %v, calls %q", err, w.calls)
	}
	if !w.keyWiped(0) || !w.keyWiped(1) {
		w.t.Errorf("a secret was not wiped after a stop")
	}
	w.noSecret(err)
	named := map[string]string{}
	for _, k := range made.Keys {
		named[k.Serial+"/"+k.Slot] = k.Stands
	}
	held := w.held()
	for _, at := range held {
		// a half-born key that was not deleted yet stands, and the plan names it
		if w.old[at] != "" && w.old[at] == w.spki[at] {
			continue
		}
		if s := named[at]; s != ceremony.CompanyKeyExists && s != ceremony.CompanyKeyMayExist && !slices.ContainsFunc(made.Deleted,
			func(d ceremony.MainKeyBorn) bool { return d.Serial+"/"+d.Slot == at }) && (made.DeleteUnknown == nil || made.DeleteUnknown.Serial+"/"+made.DeleteUnknown.Slot != at) {
			w.t.Errorf("the slot %s holds a key, and the result says %q (%v)", at, s, err)
		}
	}
	for at, s := range named {
		if s == ceremony.CompanyKeyExists && !slices.Contains(held, at) {
			w.t.Errorf("the result says that %s holds a key, and it does not", at)
		}
	}
}

var ckPlanned = []string{"x509-root 202/86", "openpgp-primary 202/87", "backup-recovery 202/89", "recovery-proven 202/89",
	"x509-root 101/86", "openpgp-primary 101/87", "backup-recovery 101/89", "recovery-proven 101/89"}

func TestCompanyKeysAreMadeOnBothCards(t *testing.T) {
	for name, o := range map[string]ckOptions{
		"one port": {}, "both plugged in": {both: true}, "no recovery key": {noRecovery: true}, "no recovery key, both": {noRecovery: true, both: true},
	} {
		t.Run(name, func(t *testing.T) {
			w := ckNew(t, o)
			made, err := w.p.MakeKeys(w.keysIn())
			if err != nil {
				t.Fatal(err)
			}
			want := ckPlanned
			steps := 16
			if o.noRecovery {
				want = []string{want[0], want[1], want[4], want[5]}
				steps = 10
			}
			if got := w.journal(); !slices.Equal(got, want) {
				t.Errorf("the journal is %q", got)
			}
			if len(made.Births.Lines) != len(want) || made.Unknown != "" {
				t.Errorf("%d lines, unknown %q", len(made.Births.Lines), made.Unknown)
			}
			// the proofs of the management keys are of the start of the run
			if made.Touches != int64(steps) || w.touchLines() != steps-2 || made.TouchesInAll != w.plan.Touches {
				t.Errorf("%d touches, %d lines, %d in all of %d", made.Touches, w.touchLines(), made.TouchesInAll, w.plan.Touches)
			}
			swaps := 2
			if o.both {
				swaps = 0
			}
			if len(w.swaps) != swaps {
				t.Errorf("swaps %+v", w.swaps)
			}
			keys := 3
			if o.noRecovery {
				keys = 2
			}
			if len(made.Attested()) != 2*keys || len(w.shown) != 2*keys || len(made.Recovery()) != 2*(keys-2) || len(w.held()) != 2*keys {
				t.Errorf("%d attested, %d shown, %d recovery, held %q", len(made.Attested()), len(w.shown), len(made.Recovery()), w.held())
			}
			for _, k := range made.Keys {
				if k.Stands != ceremony.CompanyKeyExists || !k.Checked || len(k.Attestation) == 0 || len(k.Signer) == 0 || k.Created != w.plan.Time ||
					(k.Fingerprint != "") != (k.Purpose == port.PurposeOpenPGPPrimary) || k.Pin != files.Digest(k.SPKI) {
					t.Errorf("%+v", k)
				}
				for _, want := range []string{k.Pin, k.Fingerprint} {
					if !strings.Contains(w.console.String(), want) {
						t.Errorf("not shown: %s", want)
					}
				}
			}
			// the PINs stay for the signatures
			if !w.keyWiped(0) || w.keyWiped(1) {
				t.Errorf("the management keys are wiped and the PINs are not")
			}
			w.noSecret(nil)
			if more, err := w.p.MakeKeys(w.keysIn()); err == nil || more != nil {
				t.Errorf("a second call: %v", err)
			}
		})
	}
}

// ckCalls are the calls of a whole run, in order.
func ckCalls(t *testing.T, o ckOptions) []string {
	t.Helper()
	w := ckNew(t, o)
	doomed := w.confirm(o)
	in := w.keysIn()
	in.Doomed = doomed
	n := len(w.calls)
	if _, err := w.p.MakeKeys(in); err != nil {
		t.Fatal(err)
	}
	return w.calls[n:]
}

func (w *ckW) confirm(o ckOptions) *ceremony.CompanyDoomed {
	w.t.Helper()
	if o.halfBorn == nil {
		return nil
	}
	d, err := w.p.ConfirmDeletes([][]byte{}, map[string]bool{}, w)
	if err != nil {
		w.t.Fatal(err)
	}
	return d
}

var ckHalfBorn = ckOptions{halfBorn: map[string][]string{"101": {"86", "87", "89"}, "202": {"89"}}}

func TestCompanyKeysDeleteHalfBornKeysFirst(t *testing.T) {
	w := ckNew(t, ckHalfBorn)
	old := w.held()
	doomed := w.confirm(ckHalfBorn)
	if len(w.asked) != 4 {
		t.Fatalf("asked %+v", w.asked)
	}
	in := w.keysIn()
	in.Doomed = doomed
	made, err := w.p.MakeKeys(in)
	if err != nil {
		t.Fatal(err)
	}
	want := slices.Concat([]string{"half-born-deleted 202/89"}, ckPlanned[:4],
		[]string{"half-born-deleted 101/86", "half-born-deleted 101/87", "half-born-deleted 101/89"}, ckPlanned[4:])
	if got := w.journal(); !slices.Equal(got, want) {
		t.Errorf("the journal is %q", got)
	}
	// the placeholders of the four slots stand, and each delete takes a touch
	if len(old) != 4 || len(made.Deleted) != 4 || made.Touches != 16 || made.TouchesInAll != w.plan.Touches-4 {
		t.Errorf("%q, %d deleted, %d of %d touches", old, len(made.Deleted), made.Touches, made.TouchesInAll)
	}
	for _, d := range made.Deleted {
		for _, k := range made.Keys {
			if slices.Equal(d.SPKI, k.SPKI) {
				t.Errorf("the deleted key of %s/%s stands again", d.Serial, d.Slot)
			}
		}
	}
}

func TestCompanyKeysRefuseADeleteThatIsNotConfirmed(t *testing.T) {
	w := ckNew(t, ckHalfBorn)
	before := w.held()
	if made, err := w.p.MakeKeys(w.keysIn()); err == nil || made != nil {
		t.Errorf("keys are made without the confirmation: %v", err)
	}
	w.deletes = "no"
	if _, err := w.p.ConfirmDeletes([][]byte{}, map[string]bool{}, w); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Errorf("%v", err)
	}
	w.deletes = ""
	if _, err := w.p.ConfirmDeletes(nil, map[string]bool{}, w); err == nil || !strings.Contains(err.Error(), "not whole") {
		t.Errorf("no list of named keys is taken: %v", err)
	}
	if _, err := w.p.ConfirmDeletes([][]byte{}, nil, w); err == nil || !strings.Contains(err.Error(), "not whole") {
		t.Errorf("no digests of named keys are taken: %v", err)
	}
	if got := w.held(); !slices.Equal(got, before) {
		t.Errorf("held %q, before %q", got, before)
	}
	// an empty Doomed is not a confirmation of the keys that are there
	in := w.keysIn()
	in.Doomed = &ceremony.CompanyDoomed{}
	made, err := w.p.MakeKeys(in)
	if err == nil || !strings.Contains(err.Error(), "was not confirmed") || len(made.Deleted) != 0 || len(w.births.lines) != 0 {
		t.Errorf("%v", err)
	}
}

// ckStops stops a run at each call on the card of the serial, in one way, and holds what the stop owes.
func ckStops(t *testing.T, o ckOptions, serial, mode string, verbs ...string) {
	t.Helper()
	calls := ckCalls(t, o)
	stops := 0
	for n, call := range calls {
		verb := call[strings.IndexByte(call, ' ')+1:]
		if !strings.HasPrefix(call, serial+"/") || len(verbs) != 0 && !slices.Contains(verbs, verb) {
			continue
		}
		stops++
		t.Run(strconv.Itoa(n)+" "+call, func(t *testing.T) {
			w := ckNew(t, o)
			in := w.keysIn()
			in.Doomed = w.confirm(o)
			from := len(w.calls)
			at := func() bool { return len(w.calls) == from+n+1 }
			card := w.cards[serial]
			switch mode {
			case "error":
				w.before = func(string) error {
					if at() {
						return errors.New("the test fails here")
					}
					return nil
				}
			case "cancel":
				w.after = func(string) {
					if at() {
						w.cancel()
					}
				}
			case "pulled":
				w.before = func(string) error {
					if at() {
						card.PullBefore(rootcardtest.Point{Command: rootcardtest.AnyCommand, N: 1})
					}
					return nil
				}
			case "no touch":
				w.before = func(string) error {
					if at() {
						card.NoTouch()
					}
					return nil
				}
			}
			made, err := w.p.MakeKeys(in)
			if err == nil {
				t.Fatalf("no stop")
			}
			w.stopped(made, err)
			switch mode {
			case "error":
				if len(w.calls) != from+n+1 {
					t.Errorf("after the failed call: %q", w.calls[from+n+1:])
				}
			case "cancel":
				if !errors.Is(err, context.Canceled) {
					t.Errorf("not cancelled: %v", err)
				}
				for _, c := range w.calls[from+n+1:] {
					if !strings.HasSuffix(c, " look") {
						t.Errorf("after the cancel: %q", c)
					}
				}
			}
		})
	}
	if stops == 0 {
		t.Errorf("no call to stop at in %q", calls)
	}
}

var ckTouched = []string{"placeholder", "make", "agree", "delete"}

func TestCompanyKeysStopAtAnErrorOfTheFirstCard(t *testing.T) {
	ckStops(t, ckOptions{}, "202", "error")
}

func TestCompanyKeysStopAtAnErrorOfTheOtherCard(t *testing.T) {
	ckStops(t, ckOptions{}, "101", "error")
}

func TestCompanyKeysStopAtACancelOfTheFirstCard(t *testing.T) {
	ckStops(t, ckOptions{}, "202", "cancel")
}

func TestCompanyKeysStopAtACancelOfTheOtherCard(t *testing.T) {
	ckStops(t, ckOptions{}, "101", "cancel")
}

func TestCompanyKeysStopAtAPulledFirstCard(t *testing.T) {
	ckStops(t, ckOptions{}, "202", "pulled", ckTouched...)
}

func TestCompanyKeysStopAtAPulledOtherCard(t *testing.T) {
	ckStops(t, ckOptions{}, "101", "pulled", ckTouched...)
}

func TestCompanyKeysStopAtAMissedTouchOfTheFirstCard(t *testing.T) {
	ckStops(t, ckOptions{}, "202", "no touch", ckTouched...)
}

func TestCompanyKeysStopAtAMissedTouchOfTheOtherCard(t *testing.T) {
	ckStops(t, ckOptions{}, "101", "no touch", ckTouched...)
}

func TestCompanyKeysStopAtADelete(t *testing.T) {
	for _, mode := range []string{"error", "cancel", "pulled", "no touch"} {
		t.Run(mode, func(t *testing.T) { ckStops(t, ckHalfBorn, "101", mode, "delete") })
	}
}

func TestCompanyKeysStopAtTheJournal(t *testing.T) {
	for n := 1; n <= len(ckPlanned); n++ {
		w := ckNew(t, ckOptions{})
		w.births.failAt = n
		made, err := w.p.MakeKeys(w.keysIn())
		if err == nil || !strings.Contains(err.Error(), "was not written") {
			t.Fatalf("line %d: %v", n, err)
		}
		w.stopped(made, err)
		if len(made.Births.Lines) != n-1 {
			t.Errorf("line %d: %d lines", n, len(made.Births.Lines))
		}
		if proven := len(made.Recovery()); proven != n/4-btoi(n%4 == 0) && n != 8 {
			t.Errorf("line %d: %d proven", n, proven)
		}
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestCompanyKeysRefuseAChangedSlot(t *testing.T) {
	row2 := files.RootCardSlots(2)[0]
	for name, c := range map[string]struct {
		slot, from string
		keys       int
	}{
		"another row, before the births":    {row2, "202/86 look", 0},
		"the SSH slot, before the births":   {"88", "202/86 look", 0},
		"the other card, before its births": {row2, "101/86 look", 3},
		"another row, during the births":    {row2, "202/89 make", 3},
		"the SSH slot, during the births":   {"88", "101/86 make", 6},
	} {
		t.Run(name, func(t *testing.T) {
			w := ckNew(t, ckOptions{})
			serial, changed := c.from[:3], false
			w.after = func(call string) { changed = changed || call == c.from }
			// the change is there from the call on, also in the look that is the call
			w.state = func(call string, s *rootcard.State) {
				if strings.HasPrefix(call, serial+"/") && (changed || call == c.from) {
					i := slices.IndexFunc(s.Slots, func(x rootcard.SlotState) bool { return x.Slot == c.slot })
					s.Slots[i].Key = rootcard.Yes
				}
			}
			made, err := w.p.MakeKeys(w.keysIn())
			if err == nil || !strings.Contains(err.Error(), "slot "+c.slot+" of the root card") {
				t.Fatalf("%v", err)
			}
			if len(made.Keys) != c.keys || len(w.shown) != 0 {
				t.Errorf("%d keys", len(made.Keys))
			}
		})
	}
}

func TestCompanyKeysRefuseAWrongAttestation(t *testing.T) {
	for name, edit := range map[string]func(b *rootcard.Born){
		"another card": func(b *rootcard.Born) { b.Evidence.Serial = "9" },
		"no evidence":  func(b *rootcard.Born) { b.Evidence = nil },
		"another slot": func(b *rootcard.Born) { b.Slot = "83" },
	} {
		for _, call := range []string{"202/86 make", "202/89 make", "101/87 make"} {
			t.Run(name+" "+call, func(t *testing.T) {
				w := ckNew(t, ckOptions{})
				w.born = func(at string, b *rootcard.Born) {
					if at == call {
						edit(b)
					}
				}
				made, err := w.p.MakeKeys(w.keysIn())
				if err == nil || !strings.Contains(err.Error(), "was not accepted") {
					t.Fatalf("%v", err)
				}
				w.stopped(made, err)
				last := made.Keys[len(made.Keys)-1]
				if last.Stands != ceremony.CompanyKeyExists || last.Checked || len(made.Births.Lines) == 0 || w.calls[len(w.calls)-1] != call {
					t.Errorf("%+v, last call %q", last, w.calls[len(w.calls)-1])
				}
			})
		}
	}
}

func TestCompanyKeysAreNotSignedWithoutYes(t *testing.T) {
	w := ckNew(t, ckOptions{})
	w.typed = "no"
	made, err := w.p.MakeKeys(w.keysIn())
	if err == nil || !strings.Contains(err.Error(), "not confirmed with yes") {
		t.Fatalf("%v", err)
	}
	w.stopped(made, err)
	if len(w.held()) != 6 {
		t.Errorf("held %q", w.held())
	}
}

func TestCompanyKeysRefuseAnInputThatIsNotWhole(t *testing.T) {
	w := ckNew(t, ckOptions{})
	for name, change := range map[string]func(in *ceremony.CompanyKeysIn){
		"no attempt": func(in *ceremony.CompanyKeysIn) { in.AttemptWritten = false },
		"no trace":   func(in *ceremony.CompanyKeysIn) { in.Trace = nil },
		"no about":   func(in *ceremony.CompanyKeysIn) { in.About = nil },
		"no prompts": func(in *ceremony.CompanyKeysIn) { in.Prompts = nil },
	} {
		in := w.keysIn()
		change(&in)
		if made, err := w.p.MakeKeys(in); err == nil || made != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	q := cpNew(t, cpOptions{})
	p, err := q.run(nil)
	if err != nil {
		t.Fatal(err)
	}
	if made, err := p.MakeKeys(w.keysIn()); err == nil || made != nil || !strings.Contains(err.Error(), "sealed") {
		t.Errorf("before the sealing: %v", err)
	}
	if len(w.calls) != 0 {
		t.Errorf("a card was asked: %q", w.calls)
	}
}
