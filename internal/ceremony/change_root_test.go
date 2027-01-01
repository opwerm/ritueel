package ceremony_test

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The chain of a binding under the published key: a birth, the set-up of a new day card, and a run with two births and
// two signatures of the root card. The names start with rk.

const rkDayCard = "day-new"

type rkW struct {
	*mrW
	day *cdCard
	// asked is every question and touch line in the order of the run, as the models saw them.
	dayOpen, rootOpen bool
	rootOpens         int
	pinSends          int
	rootSigns         int
	rootPIN           []byte
	onSign            func(n int)
	rootOpenErr       error
	// rootAt is the card of w.cards that openRoot opens: 0 that of the published key, 1 that of the standby.
	rootAt int
}

func rkNew(t *testing.T) *rkW {
	t.Helper()
	return rkNewAfter(t, nil)
}

// rkNewAfter is rkNew with what before does to the adopted bundle ahead of the birth.
func rkNewAfter(t *testing.T, before func(m *mrW)) *rkW {
	t.Helper()
	m := mrNew(t, 1)
	if before != nil {
		before(m)
	}
	return rkBorn(t, m)
}

// rkBorn runs the first birth that is due in m, and makes two keys of a day-to-day card due under the published key.
func rkBorn(t *testing.T, m *mrW) *rkW {
	t.Helper()
	if _, _, err := m.birth(); err != nil {
		t.Fatalf("the birth: %v\n%s", err, m.console)
	}
	w := &rkW{mrW: m, rootPIN: bytes.Clone(mmkPINs[0])}
	w.suCard(rkDayCard, suSerial, "")
	w.day = cdNewCard(t, w.now, openpgpcardtest.Options{Serial: suSerial, AdminPIN: "12345678"})
	// the set-up under the published key has no key directory, no key file and no passphrase of one, and changes no certificate
	if err := os.RemoveAll(w.keyDir()); err != nil {
		t.Fatal(err)
	}
	certs, sets := w.mainCerts(), w.sets()
	w.ride = func(in *ceremony.RunIn) { in.KeyDir, in.BundleDir, in.Passphrases = "", "", nil }
	if _, _, err := w.suRun(&suHand{card: w.day.card}, suPerson()); err != nil {
		t.Fatalf("the set-up under the published key: %v\n%s", err, w.console)
	}
	if !maps.EqualFunc(certs, w.mainCerts(), bytes.Equal) || !slices.Equal(sets, w.sets()) {
		t.Error("the set-up changed a certificate of a main key or wrote a trust set")
	}
	w.day.sealed = []string{suPass}
	for name, capability := range map[string]string{"ssh": "authenticate", "work": "sign"} {
		w.write("want/delegations/"+name+".yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: "+capability+"\ncard: "+rkDayCard+"\ntouch: on\n")
	}
	w.ride = w.inputs
	w.console.Reset()
	return w
}

func (w *rkW) inputs(in *ceremony.RunIn) {
	w.day.inputs(in)
	openDay := in.OpenCard
	in.OpenCard = func(ctx context.Context, serial openpgpapp.Serial) (daycard.Session, error) {
		if w.rootOpen || w.dayOpen {
			w.t.Error("the day card was opened while a card was open")
		}
		s, err := openDay(ctx, serial)
		if err != nil {
			return nil, err
		}
		w.dayOpen = true
		return rkDaySession{Session: s, w: w}, nil
	}
	in.KeyDir, in.BundleDir, in.Passphrases = "", "", nil
	in.RootSign = ceremony.RootSignIn{Prompts: w, Open: w.openRoot}
}

type rkDaySession struct {
	daycard.Session
	w *rkW
}

func (s rkDaySession) Close() error {
	s.w.dayOpen = false
	return s.Session.Close()
}

// PIN is the person at the PIN of the root card.
func (w *rkW) PIN(ctx context.Context, card, serial string) ([]byte, error) {
	if w.rootPIN == nil { // the birth
		return w.mrW.PIN(ctx, card, serial)
	}
	w.asked = append(w.asked, "pin "+card)
	return bytes.Clone(w.rootPIN), nil
}

func (w *rkW) openRoot(ctx context.Context, _ uint32, _ int) (ceremony.RootSignCard, error) {
	if w.rootOpen || w.dayOpen {
		w.t.Error("the root card was opened while a card was open")
	}
	if w.rootOpenErr != nil {
		return nil, w.rootOpenErr
	}
	c, err := rootcard.Open(ctx, w.cards[w.rootAt].Options(rootcard.JobSign))
	if err != nil {
		return nil, err
	}
	w.rootOpen = true
	w.rootOpens++
	return rkRoot{Card: c, w: w}, nil
}

type rkRoot struct {
	*rootcard.Card
	w *rkW
}

func (c rkRoot) Unlock(ctx context.Context, pin []byte) error {
	c.w.pinSends++
	return c.Card.Unlock(ctx, pin)
}

func (c rkRoot) Signer(ctx context.Context, spki []byte, touch func()) (crypto.Signer, error) {
	s, err := c.Card.Signer(ctx, spki, touch)
	if err != nil {
		return nil, err
	}
	return rkSigner{Signer: s, w: c.w}, nil
}

func (c rkRoot) Close() error {
	c.w.rootOpen = false
	return c.Card.Close()
}

type rkSigner struct {
	crypto.Signer
	w *rkW
}

func (s rkSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.w.rootSigns++
	if s.w.onSign != nil {
		s.w.onSign(s.w.rootSigns)
	}
	return s.Signer.Sign(random, digest, opts)
}

// mainCerts are the .pgp files of the newest trust set, by fingerprint.
func (w *rkW) mainCerts() map[string][]byte {
	w.t.Helper()
	out := map[string][]byte{}
	for _, k := range w.state().MainKeys {
		out[k.Label] = k.Certificate
	}
	return out
}

func (w *rkW) planRun() (*ceremony.PlanOut, *ceremony.Done, error) {
	w.t.Helper()
	w.now = w.now.Add(time.Second)
	p, found := w.mustPlan()
	done, err := w.run(p, found)
	return p, done, err
}

func (w *rkW) says(what string, words ...string) {
	w.t.Helper()
	for _, s := range words {
		if !strings.Contains(what, s) {
			w.t.Errorf("the words miss %q:\n%s", s, what)
		}
	}
}

func TestTheRootRunBindsTwoNewKeys(t *testing.T) {
	w := rkNew(t)
	before := w.mainCerts()
	subkeys := len(w.state().Published().Subkeys)
	asks, signs, touched, rootTouched := w.day.asks, w.day.signs, w.day.touched, w.cards[0].Received(rootcardtest.Verify)
	w.asked = nil
	p, done, err := w.planRun()
	if err != nil {
		t.Fatalf("the run: %v\n%s", err, w.console)
	}
	if w.dayOpen || w.rootOpen {
		t.Error("a card was left open")
	}
	// the root card: one PIN, asked once; proven and signed with, two signatures
	if !slices.Equal(w.asked, []string{"pin root-a"}) || w.pinSends != 2 || w.rootSigns != 2 || w.rootOpens != 3 {
		t.Errorf("asked %v, %d unlocks, %d signatures, %d opens of the root card", w.asked, w.pinSends, w.rootSigns, w.rootOpens)
	}
	if w.cards[0].Received(rootcardtest.Verify) <= rootTouched {
		t.Error("no PIN reached the root card")
	}
	// the day card: one user PIN, two back signatures
	if w.day.asks-asks != 1 || w.day.signs-signs != 2 {
		t.Errorf("%d user PINs, %d signatures, %d touches on the day card", w.day.asks-asks, w.day.signs-signs, w.day.touched-touched)
	}
	out := w.console.String()
	w.says(out, "next is the day card "+rkDayCard+": first the passphrase of its sealed file, then its user PIN", "touch 1 of 2: touch the root card root-a", "touch 2 of 2: touch the root card root-a",
		"to sign the subkey ", "of the delegation work", "the certificate of the old key A did not change",
		"compare the result with the plan on a second device")
	if strings.Index(out, "touch 1 of 2") < strings.Index(out, "next is the day card") {
		t.Error("the root card signed before the day card was done")
	}
	_, last, _ := strings.Cut(out, "is recorded")
	for _, not := range []string{"key directory", "key file"} {
		if strings.Contains(last, not) {
			t.Errorf("the last words name a %s:\n%s", not, out)
		}
	}
	after := w.mainCerts()
	if !bytes.Equal(before["A"], after["A"]) || !bytes.Equal(before["C"], after["C"]) || bytes.Equal(before["B"], after["B"]) {
		t.Error("another certificate than that of B changed, or B's did not")
	}
	if n := len(w.state().Published().Subkeys) - subkeys; n != 2 {
		t.Errorf("%d new subkeys under B", n)
	}
	if got := w.state().Published().Delegations; !slices.Contains(got, "delegations/work") || !slices.Contains(got, "delegations/ssh") {
		t.Errorf("bound under B: %v", got)
	}
	rec := w.record(p.Name)
	if rec.Root == nil || rec.Root.Store != files.StorePIV || rec.Root.Label != "B" {
		t.Errorf("the root of the record: %+v", rec.Root)
	}
	var listed, vouches int
	for _, a := range rec.Artifacts {
		if strings.HasPrefix(a.Path, done.TrustSet+"/") {
			listed++
			if strings.Contains(a.Path, "/vouches/") {
				vouches++
			}
		}
	}
	if listed < 8 || vouches == 0 || done.Roots[0].Store != files.StorePIV {
		t.Errorf("%d files of the set, %d vouch files, roots %+v", listed, vouches, done.Roots)
	}
	w.clean("after the binding under B")
}

// stopped runs a binding that is expected to stop, and returns the plan and the words.
func (w *rkW) stopped(step string, words ...string) (*ceremony.PlanOut, string) {
	w.t.Helper()
	p, _, err := w.planRun()
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || stop.Step != step {
		w.t.Fatalf("the run did not stop at %s: %v\n%s", step, err, w.console)
	}
	w.says(err.Error(), words...)
	for _, s := range []string{"key directory", "nothing was written"} {
		if strings.Contains(err.Error(), s) {
			w.t.Errorf("the words say %q: %v", s, err)
		}
	}
	if w.dayOpen || w.rootOpen {
		w.t.Error("a card was left open")
	}
	return p, err.Error()
}

// again closes the attempt and runs what the bundle asks for now.
func (w *rkW) again(p *ceremony.PlanOut, closeWords ...string) {
	w.t.Helper()
	out := w.close(p.Name)
	if out.code != 0 {
		w.t.Fatalf("close: %d %s %s", out.code, out.stdout, out.stderr)
	}
	w.says(out.stderr, closeWords...)
	if strings.Contains(out.stderr, "same key directory") {
		w.t.Errorf("close asks for a key directory:\n%s", out.stderr)
	}
	w.clean("after the close")
	w.onSign, w.rootOpenErr, w.fsst.onOp = nil, nil, nil
	w.cards[0].Touch()
	opens := w.day.opens
	next, _, err := w.planRun()
	if err != nil {
		w.t.Fatalf("apply again: %v\n%s", err, w.console)
	}
	if len(next.CardBirths) != 0 || w.day.opens != opens {
		w.t.Errorf("apply again made %d keys and opened the day card %d times", len(next.CardBirths), w.day.opens-opens)
	}
	w.clean("after apply again")
}

func TestTheRootRunStopsBeforeTheAttempt(t *testing.T) {
	w := rkNew(t)
	tree, opens := w.tree(), w.day.opens
	refused := func(name, words string) {
		t.Helper()
		_, _, err := w.planRun()
		if err == nil || !strings.Contains(err.Error(), words) {
			t.Fatalf("%s: %v", name, err)
		}
		if w.dayOpen || w.rootOpen {
			t.Errorf("%s: a card was left open", name)
		}
		if got := w.tree(); len(got) != len(tree) {
			t.Errorf("%s: %d files, there were %d", name, len(got), len(tree))
		}
	}
	for name, err := range map[string]error{"another root card": rootcard.ErrWrongCard, "no root card": rootcard.ErrNoCard} {
		w.rootOpenErr = err
		refused(name, "root card root-a")
		if w.day.opens != opens {
			t.Errorf("%s: the day card was opened", name)
		}
	}
	// another card in place of the day card: after the root card was proven, before anything is written
	w.rootOpenErr, w.day.openErr = nil, openpgpapp.ErrWrongSerial
	refused("another day card", "day card "+rkDayCard)
	// a wrong PIN of the root card costs one try, and the day card is not opened
	w.rootPIN, w.day.openErr = []byte("000000"), nil
	sends, was := w.pinSends, w.day.opens
	refused("a wrong PIN", "root card root-a")
	if w.pinSends-sends != 1 || w.day.opens != was {
		t.Errorf("the PIN was sent %d times, the day card opened %d times", w.pinSends-sends, w.day.opens-was)
	}
}

func TestTheRootRunStopsAtTheSecondTouch(t *testing.T) {
	w := rkNew(t)
	before := w.mainCerts()
	w.onSign = func(n int) {
		if n == 2 {
			w.cards[0].NoTouch()
		}
	}
	p, _ := w.stopped(ceremony.StepChangeSign, "the root card gave no signature", "1 signature of the root card was made before it",
		"requests/work/ stands", "close the attempt", "run ritueel apply again in this bundle: ")
	if w.rootSigns != 2 {
		t.Errorf("%d signatures were asked for: a missed touch is not retried", w.rootSigns)
	}
	after := w.mainCerts()
	if !bytes.Equal(before["B"], after["B"]) || !bytes.Equal(before["A"], after["A"]) {
		t.Error("a stopped run changed a certificate")
	}
	w.again(p, "requests/work/ stands")
}

func TestTheRootRunStopsWhenTheRootCardIsGone(t *testing.T) {
	w := rkNew(t)
	opens := 0
	w.ride = func(in *ceremony.RunIn) {
		w.inputs(in)
		open := in.RootSign.Open
		in.RootSign.Open = func(ctx context.Context, serial uint32, row int) (ceremony.RootSignCard, error) {
			if opens++; opens == 3 { // after the births
				return nil, rootcard.ErrNoCard
			}
			return open(ctx, serial, row)
		}
	}
	p, _ := w.stopped(ceremony.StepChangeSign, "root card root-a", "did not open for its signatures", "requests/ssh/ stands")
	w.ride = w.inputs
	w.again(p)
}

// The bundle as it would stand is judged before the set is written: a history that would be refused gets no new set.
func TestTheRootRunWritesNoSetThatTheHistoryRefuses(t *testing.T) {
	w := rkNew(t)
	sets := w.sets()
	old := "trust/" + sets[0]
	ents, err := os.ReadDir(filepath.Join(w.dir(), filepath.FromSlash(old)))
	if err != nil || len(ents) == 0 {
		t.Fatal(ents, err)
	}
	old += "/" + ents[0].Name()
	w.onSign = func(n int) {
		if n == 2 {
			w.write(old, string(w.read(old))+"changed")
		}
	}
	w.stopped(ceremony.StepArtifacts, "would be refused, and the set was not written")
	if got := w.sets(); !slices.Equal(got, sets) {
		t.Errorf("the sets %v, before the run %v", got, sets)
	}
}

// failAfterSet makes the first write after the rename of the new set fail.
func (w *rkW) failAfterSet() {
	w.fsst.onOp = func(kind, desc string, n int) {
		if kind == "write" && strings.HasPrefix(desc, "rename trust/") && w.fsst.at == 0 {
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", n+1, errors.New("the disk is full")
		}
	}
}

// The folders that a closed birth left under roots/ are no main keys: a set of the birth after it is closed as any other.
func TestTheRootRunClosesASetAfterAClosedBirth(t *testing.T) {
	for name, stop := range map[string]struct {
		at    string
		files bool // whether a file stands under roots/B after the stop
	}{
		"which left files":         {"roots/C/", true},
		"which left empty folders": {"roots/B/", false},
	} {
		t.Run(name, func(t *testing.T) {
			w := rkNewAfter(t, func(m *mrW) {
				m.mdStopped(func(m *mrW) { m.mbFull(stop.at) })
				m.mdRelabel("B", "D")
				m.mdRelabel("C", "E")
			})
			left, err := os.ReadDir(filepath.Join(w.dir(), "roots", "B"))
			if err != nil || (len(left) > 0) != stop.files {
				t.Fatalf("under roots/B: %v, %v", left, err)
			}
			w.fsst.reset()
			w.failAfterSet()
			p, _ := w.stopped(ceremony.StepArtifacts, "close the attempt")
			w.fsst.at, w.fsst.onOp = 0, nil
			out := w.close(p.Name)
			if out.code != 0 {
				t.Fatalf("close: %d %s", out.code, out.stderr)
			}
			w.says(out.stderr, "the stopped run left the trust set")
			w.clean("after the close")
			if _, _, err := w.planRun(); err != nil {
				t.Fatalf("apply again: %v\n%s", err, w.console)
			}
			w.clean("after apply again")
		})
	}
}

// A set that a stopped run left and that is not whole is not listed by close.
func TestTheRootRunCloseRefusesASetThatIsNotWhole(t *testing.T) {
	for name, damage := range map[string]func(w *rkW, set string){
		"a file that does not belong": func(w *rkW, set string) { w.write(set+"/stray", "x") },
		"a changed certificate": func(w *rkW, set string) {
			ents, err := os.ReadDir(filepath.Join(w.dir(), filepath.FromSlash(set)))
			if err != nil {
				w.t.Fatal(err)
			}
			for _, e := range ents {
				if strings.HasSuffix(e.Name(), ".asc") {
					w.write(set+"/"+e.Name(), string(w.read(set+"/"+e.Name()))+"x")
					return
				}
			}
			w.t.Fatal("no armoured certificate in the set")
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := rkNew(t)
			before := w.sets()
			w.failAfterSet()
			p, _ := w.stopped(ceremony.StepArtifacts, "close the attempt")
			w.fsst.at, w.fsst.onOp = 0, nil
			var set string
			for _, s := range w.sets() {
				if !slices.Contains(before, s) {
					set = "trust/" + s
				}
			}
			if set == "" {
				t.Fatal("no new set stands")
			}
			damage(w, set)
			out := w.close(p.Name)
			if out.code == 0 {
				t.Fatalf("close lists a damaged set: %s", out.stderr)
			}
			w.says(out.stderr, "is not a whole trust set of the main keys")
			if w.exists("history/" + p.Name + "/record.json") {
				t.Error("close wrote a record")
			}
		})
	}
}

// The day card is pulled out after the root card was proven: the root card signs nothing and no certificate changes.
func TestTheRootRunStopsWhenTheDayCardIsPulled(t *testing.T) {
	for name, c := range map[string]struct {
		at, step string
	}{
		"at the first birth":                 {"births.jsonl", ceremony.StepCardBirth},
		"after the request of the first one": {"requests/ssh", ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := rkNew(t)
			before := w.mainCerts()
			pulled := false
			w.fsst.onOp = func(kind, desc string, _ int) {
				if kind == "write" && !pulled && strings.Contains(desc, c.at) {
					pulled = true
					w.day.wire.UnplugAfter(0)
				}
			}
			p, _, err := w.planRun()
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) || c.step != "" && stop.Step != c.step {
				t.Fatalf("the run did not stop: %v\n%s", err, w.console)
			}
			if !pulled || w.dayOpen || w.rootOpen {
				t.Errorf("pulled %t, open: day %t, root %t", pulled, w.dayOpen, w.rootOpen)
			}
			if w.rootSigns != 0 || w.rootOpens != 2 { // the two opens that prove the PIN, and none to sign
				t.Errorf("%d signatures, %d opens of the root card", w.rootSigns, w.rootOpens)
			}
			after := w.mainCerts()
			for _, label := range []string{"A", "B", "C"} {
				if !bytes.Equal(before[label], after[label]) {
					t.Errorf("the certificate of %s changed", label)
				}
			}
			w.fsst.onOp = nil
			if out := w.close(p.Name); out.code != 0 {
				t.Fatalf("close: %d %s", out.code, out.stderr)
			}
			w.clean("after the close")
			if _, _, err := w.planRun(); err != nil {
				t.Fatalf("apply again: %v\n%s", err, w.console)
			}
			w.clean("after apply again")
		})
	}
}

// The standby root card in the reader in place of that of the published key gets no PIN, and the day card stays shut.
func TestTheRootRunRefusesTheStandbyCardInPlace(t *testing.T) {
	w := rkNew(t)
	w.ride = func(in *ceremony.RunIn) {
		w.inputs(in)
		in.RootSign.Open = func(ctx context.Context, _ uint32, _ int) (ceremony.RootSignCard, error) {
			c, err := rootcard.Open(ctx, w.cards[1].Options(rootcard.JobSign))
			if err != nil {
				return nil, err
			}
			w.rootOpen = true
			return rkRoot{Card: c, w: w}, nil
		}
	}
	asked, sends, opens, tree := len(w.asked), w.pinSends, w.day.opens, len(w.tree())
	_, _, err := w.planRun()
	if err == nil || !strings.Contains(err.Error(), "is not the card of the plan") {
		t.Fatalf("the standby card was taken: %v", err)
	}
	if len(w.asked) != asked || w.pinSends != sends || w.day.opens != opens || len(w.tree()) != tree || w.rootOpen {
		t.Errorf("asked %v, %d PINs, the day card opened %d times, %d files and %d before", w.asked[asked:], w.pinSends-sends, w.day.opens-opens, len(w.tree()), tree)
	}
}

func TestTheRootRunStopsInTheWriteOfTheSet(t *testing.T) {
	for name, c := range map[string]struct {
		after  string // the write after which the next one fails
		words  string
		listed bool
	}{
		"in the vouch files":  {after: "/vouches", words: "no trust set"},
		"after the set stood": {after: "rename trust/", words: "stands", listed: true},
	} {
		t.Run(name, func(t *testing.T) {
			w := rkNew(t)
			w.fsst.onOp = func(kind, desc string, n int) {
				hit := strings.HasPrefix(desc, "mkdir trust/") && strings.HasSuffix(desc, c.after) || c.listed && strings.HasPrefix(desc, c.after)
				if kind == "write" && hit && w.fsst.at == 0 {
					w.fsst.kind, w.fsst.at, w.fsst.err = "write", n+1, errors.New("the disk is full")
				}
			}
			p, _ := w.stopped(ceremony.StepArtifacts, "lists 4 signatures", "close the attempt")
			w.fsst.at = 0
			closing := "no trust set stands"
			if c.listed {
				closing = "the stopped run left the trust set"
			}
			if !c.listed {
				w.again(p)
				return
			}
			// the bindings of a closed set count as bound, so nothing is due
			out := w.close(p.Name)
			if out.code != 0 {
				t.Fatalf("close: %d %s", out.code, out.stderr)
			}
			w.says(out.stderr, closing, "/vouches/")
			w.clean("after the close of a set with several keys")
			subkeys, err := w.state().BoundSubkeys(w.fs())
			if err != nil {
				t.Fatal(err)
			}
			closed := 0
			for _, s := range subkeys {
				if s.ClosedSet != "" && s.Label == "B" {
					closed++
				}
			}
			if closed != 2 {
				t.Errorf("%d subkeys of B are bound in the closed set only", closed)
			}
			w.fsst.onOp = nil
			next, _, err := w.planRun()
			if err != nil {
				t.Fatalf("apply again: %v\n%s", err, w.console)
			}
			if len(next.CardBirths) != 0 {
				t.Errorf("apply again made %d keys", len(next.CardBirths))
			}
			w.clean("after apply again")
		})
	}
}
