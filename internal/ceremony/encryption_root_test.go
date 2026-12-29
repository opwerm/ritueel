package ceremony_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The encryption key under the published key: the make on a root card, the finish of a stopped make and the load on the
// day cards. The names hold PublishedEncryption and start with ek.

// ekNew is the bundle of [rkNewAfter] that asks for no subkey and for an encryption key.
func ekNew(t *testing.T, before func(m *mrW)) *rkW {
	t.Helper()
	w := rkNewAfter(t, before)
	for _, name := range []string{"ssh", "work"} {
		if err := os.Remove(filepath.Join(w.dir(), "want", "delegations", name+".yaml")); err != nil {
			t.Fatal(err)
		}
	}
	w.mkWant(1)
	w.mrW.again = true
	w.asked = nil
	return w
}

// ekMake plans and runs what is due, a second later than the run before, with a as the person at the backup.
func (w *rkW) ekMake(a *mkAsk) (*ceremony.PlanOut, *ceremony.Done, error) {
	w.t.Helper()
	w.ride = func(in *ceremony.RunIn) {
		w.inputs(in)
		in.Encryption = ceremony.EncryptionIn{Prompts: a}
	}
	w.now = w.now.Add(time.Second)
	p, found := w.mkPlan()
	done, err := w.run(p, found)
	return p, done, err
}

// ekMade holds the bundle to a whole make under B and returns the path of the backup.
func (w *rkW) ekMade(what string, done *ceremony.Done) string {
	w.t.Helper()
	if done == nil {
		w.t.Fatalf("%s: nothing was done", what)
	}
	st := w.state()
	cur := st.EncryptionOf(st.Published()).Current
	if cur == nil {
		w.t.Fatalf("%s: B has no encryption key", what)
	}
	k := w.mkOpen(cur.Path)
	defer k.Wipe()
	if k.Primary != st.Published().Fingerprint || k.Fingerprint != cur.Fingerprint {
		w.t.Errorf("%s: the backup is of %s, subkey %s", what, k.Primary, k.Fingerprint)
	}
	if !slices.ContainsFunc(cgSubkeysOf(w.t, st.Published().OwnCertificate), func(s openpgp.ForeignSubkey) bool {
		return s.Fingerprint == k.Fingerprint && s.Bound && !s.Revoked && s.Flags == 0x0C
	}) {
		w.t.Errorf("%s: B's certificate does not hold the subkey", what)
	}
	if !slices.ContainsFunc(done.Artifacts, func(a files.FileRef) bool { return a.Path == cur.Path }) {
		w.t.Errorf("%s: the record does not list the backup", what)
	}
	w.clean(what)
	if w.suFind().MakesEncryptionKey() {
		w.t.Errorf("%s: the key is due again", what)
	}
	return cur.Path
}

// ekSecrets fails the test when a PIN or a passphrase is shown or stands in a file.
func (w *rkW) ekSecrets(err error) {
	w.t.Helper()
	w.suNoSecret(err, mkPass, mkBadPass, suPass, string(mmkPINs[0]), "PRIVATE KEY BLOCK")
}

// ekLoad loads the card of h with what is due.
func (w *rkW) ekLoad(h *suHand, a *ldAsk) (*ceremony.PlanOut, error) {
	w.t.Helper()
	w.ride = func(in *ceremony.RunIn) {
		in.KeyDir, in.BundleDir, in.Passphrases = "", "", nil
		in.Load = ceremony.LoadIn{Prompts: a}
		in.OpenCard = h.open
	}
	p, found := w.ldPlan()
	_, err := w.ldRunPlan(p, found, h, a)
	return p, err
}

// ekHolds fails the test unless the card holds the current key of B.
func (w *rkW) ekHolds(what string, h *suHand) {
	w.t.Helper()
	st := w.state()
	own := st.Published().OwnCertificate
	held, err := openpgp.ParseHeldDigest(ceremonyDigest(string(own)))
	if err != nil {
		w.t.Fatal(err)
	}
	point, _, _, ok, err := openpgp.CertificateEncryptionKey(own, held, st.EncryptionOf(st.Published()).Current.Fingerprint, false)
	if err != nil || !ok {
		w.t.Fatalf("%s: B's certificate does not hold the key: %t %v", what, ok, err)
	}
	if got, ok := h.card.Public(openpgpcardtest.Decryption).(*ecdh.PublicKey); !ok || !bytes.Equal(got.Bytes(), point) {
		w.t.Errorf("%s: the card does not hold the key", what)
	}
}

func TestPublishedEncryptionTranscriptNamesTheRootCard(t *testing.T) {
	w := ekNew(t, nil)
	p, _, err := w.ekMake(mkPerson())
	if err != nil {
		t.Fatalf("the make: %v\n%s", err, w.console)
	}
	text := string(w.read("history/" + p.Name + "/transcript.txt"))
	if !strings.Contains(text, ceremony.CheckedChangeRootCard) || strings.Contains(text, "key file") {
		t.Errorf("the transcript:\n%s", text)
	}
}

func TestPublishedEncryptionIsMadeAndLoadedOnTwoDayCards(t *testing.T) {
	w := ekNew(t, nil)
	const second = "day-two"
	w.suCard(second, "23456789", "")
	two := suNewCard(openpgpcardtest.Options{Serial: "23456789"})
	if _, _, err := w.suRun(two, suPerson()); err != nil {
		t.Fatalf("the second set-up: %v\n%s", err, w.console)
	}
	w.console.Reset()
	before, opens, rootOpens, sends := w.mainCerts(), w.day.opens, w.rootOpens, w.pinSends
	a := mkPerson()
	p, done, err := w.ekMake(a)
	if err != nil {
		t.Fatalf("the make: %v\n%s", err, w.console)
	}
	w.ekMade("the make", done)
	if len(done.NextSteps) == 0 || done.NextSteps[0].Code != ceremony.NextCompareResult || !strings.Contains(done.NextSteps[0].Text, "Compare the result with the plan") {
		t.Errorf("the first next step of the make: %v", done.NextSteps)
	}
	// one PIN, asked once and sent twice; one signature; one new passphrase; no day card
	if !slices.Equal(w.asked, []string{"pin root-a"}) || w.pinSends-sends != 2 || w.rootSigns != 1 || w.rootOpens-rootOpens != 3 ||
		!slices.Equal(a.calls, []string{"new"}) || w.day.opens != opens {
		t.Errorf("asked %v and %v, %d PINs, %d signatures, %d opens of the root card, %d of the day card",
			w.asked, a.calls, w.pinSends-sends, w.rootSigns, w.rootOpens-rootOpens, w.day.opens-opens)
	}
	after := w.mainCerts()
	if !bytes.Equal(before["A"], after["A"]) || !bytes.Equal(before["C"], after["C"]) || bytes.Equal(before["B"], after["B"]) {
		t.Error("another certificate than that of B changed, or B's did not")
	}
	if p.EncryptionKey.Label != "B" || p.EncryptionKey.Finishes != nil {
		t.Errorf("the plan: %+v", p.EncryptionKey)
	}
	out := w.console.String()
	at := 0
	for _, want := range []string{"touch 1 of 1: touch the root card root-a", "to sign the encryption subkey ", "the backup of the new key is", "writes: ", "is recorded",
		"the certificate of the old key A did not change", "compare the result with the plan on a second device"} {
		i := strings.Index(out[at:], want)
		if i < 0 {
			t.Fatalf("the output does not say %q in this order:\n%s", want, out)
		}
		at += i + len(want)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "key directory") || strings.Contains(line, "key file") {
			t.Errorf("the words name a key file: %s", line)
		}
	}
	w.ekSecrets(nil)

	// the load: each day card in turn, with no root card and no trust set
	sets, rootOpens := w.sets(), w.rootOpens
	one := &suHand{card: w.day.card}
	for _, c := range []struct {
		name string
		hand *suHand
	}{{rkDayCard, one}, {second, two}} {
		w.console.Reset()
		lp, err := w.ekLoad(c.hand, ldPerson())
		if err != nil {
			t.Fatalf("the load on %s: %v\n%s", c.name, err, w.console)
		}
		if lp.CardLoad.Card != c.name || lp.CardLoad.Published != "B" {
			t.Errorf("the plan of the load: %+v", lp.CardLoad)
		}
		w.ekHolds(c.name, c.hand)
		w.says(w.console.String(), "the main key on root card root-a is not used", "If you did not compare the result of the make with its plan",
			"/"+w.state().Published().Fingerprint+".asc")
		w.clean("after the load on " + c.name)
		w.ekSecrets(nil)
	}
	if w.rootOpens != rootOpens || !slices.Equal(sets, w.sets()) || w.suFind().LoadsCard() {
		t.Errorf("%d opens of the root card, sets %v, a load is due %t", w.rootOpens-rootOpens, w.sets(), w.suFind().LoadsCard())
	}
}

// A make that stopped is finished with its backup: no second key, one more PIN and one more touch.
func TestPublishedEncryptionFinishesAStoppedMake(t *testing.T) {
	for name, c := range map[string]struct {
		arrange func(w *rkW)
		step    string
		words   []string
		backups int // the backups that stand after the stop
		signs   int // the signatures that the stopped run asked the root card for
	}{
		"a missed touch": {func(w *rkW) { w.onSign = func(int) { w.cards[0].NoTouch() } }, ceremony.StepChangeSign,
			[]string{"the root card gave no signature", "no backup was written", "it makes a new key"}, 0, 1},
		"the root card gone at its second opening": {func(w *rkW) {
			opens := 0
			ride := w.ride
			w.ride = func(in *ceremony.RunIn) {
				ride(in)
				open := in.RootSign.Open
				in.RootSign.Open = func(ctx context.Context, serial uint32, row int) (ceremony.RootSignCard, error) {
					if opens++; opens == 3 {
						return nil, rootcard.ErrNoCard
					}
					return open(ctx, serial, row)
				}
			}
		}, ceremony.StepChangeSign, []string{"did not open for its signatures", "no backup was written"}, 0, 0},
		"the write of the backup": {func(w *rkW) { w.ekFail("create sealed/encryption/", 1) }, ceremony.StepSeal,
			[]string{"no backup was written", "it makes a new key"}, 0, 1},
		"the transcript": {func(w *rkW) {
			w.lineHook = func() error {
				if strings.Contains(w.console.String(), "checked: ") {
					return errors.New("test: the console is gone")
				}
				return nil
			}
		}, ceremony.StepTranscript, []string{"it finishes the backup", "keep its passphrase"}, 1, 1},
		"the write of the set": {func(w *rkW) { w.ekFail("mkdir trust/", 1) }, ceremony.StepArtifacts, []string{"it finishes the backup"}, 1, 1},
		"the record":           {func(w *rkW) { w.ekFail("rename trust/", 1) }, ceremony.StepArtifacts, []string{"the trust set", "stands"}, 1, 1},
	} {
		t.Run(name, func(t *testing.T) {
			w := ekNew(t, nil)
			a := mkPerson()
			w.ride = func(in *ceremony.RunIn) {
				w.inputs(in)
				in.Encryption = ceremony.EncryptionIn{Prompts: a}
			}
			c.arrange(w)
			w.now = w.now.Add(time.Second)
			p, found := w.mkPlan()
			_, err := w.run(p, found)
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) || stop.Step != c.step {
				t.Fatalf("the run did not stop at %s: %v\n%s", c.step, err, w.console)
			}
			w.says(err.Error(), c.words...)
			w.says(err.Error(), "close the attempt")
			if strings.Contains(err.Error(), "key directory") || strings.Contains(err.Error(), "adopted key") {
				t.Errorf("the words: %v", err)
			}
			if w.rootOpen || w.rootSigns != c.signs || len(w.mkBackups()) != c.backups {
				t.Fatalf("open %t, %d signatures, backups %v", w.rootOpen, w.rootSigns, w.mkBackups())
			}
			w.ekSecrets(err)
			w.onSign, w.lineHook, w.fsst.onOp, w.fsst.at = nil, nil, nil, 0
			w.cards[0].Touch()
			var sealed []byte
			if c.backups == 1 {
				sealed = w.read(w.mkBackups()[0])
			}
			out := w.close(p.Name)
			if out.code != 0 {
				t.Fatalf("close: %d %s", out.code, out.stderr)
			}
			if c.backups == 1 {
				w.says(out.stderr, "the closing record lists the backup of the encryption key:", "the next apply makes no new key")
			} else {
				w.says(out.stderr, "no backup of this make stands")
			}
			w.clean("after the close")
			w.console.Reset()
			signs := w.rootSigns
			w.asked = nil
			again := mkPerson()
			next, done, err := w.ekMake(again)
			if err != nil {
				t.Fatalf("apply again: %v\n%s", err, w.console)
			}
			path := w.ekMade("apply again", done)
			want := "new"
			if c.backups == 1 {
				want = "old"
				if next.EncryptionKey.Finishes == nil || !bytes.Equal(w.read(path), sealed) {
					t.Errorf("another key was made: %+v", next.EncryptionKey)
				}
			}
			if w.rootSigns-signs != 1 || !slices.Equal(w.asked, []string{"pin root-a"}) || !slices.Equal(again.calls, []string{want}) || len(w.mkBackups()) != 1 {
				t.Errorf("%d signatures, asked %v and %v, backups %v", w.rootSigns-signs, w.asked, again.calls, w.mkBackups())
			}
			w.ekSecrets(nil)
		})
	}
}

// ekFail fails the write that comes more writes, at least one, after the first one whose description starts with desc.
func (w *rkW) ekFail(desc string, more int) {
	w.fsst.onOp = func(kind, got string, n int) {
		if kind == "write" && strings.HasPrefix(got, desc) && w.fsst.at == 0 {
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", n+more, errors.New("the disk is full")
		}
	}
}

// A wrong passphrase and a damaged backup stop the finish before anything is signed or written.
func TestPublishedEncryptionRefusesABackupThatDoesNotOpen(t *testing.T) {
	w := ekNew(t, nil)
	w.lineHook = func() error {
		if strings.Contains(w.console.String(), "checked: ") {
			return errors.New("test: the console is gone")
		}
		return nil
	}
	p, _, err := w.ekMake(mkPerson())
	if err == nil {
		t.Fatal("the run completed")
	}
	w.lineHook = nil
	if out := w.close(p.Name); out.code != 0 {
		t.Fatalf("close: %d %s", out.code, out.stderr)
	}
	path, signs, tree := w.mkBackups()[0], w.rootSigns, len(w.tree())
	a := &mkAsk{olds: []string{mkBadPass}}
	_, _, err = w.ekMake(a)
	var back *ceremony.BackendError
	if !errors.As(err, &back) || !slices.Equal(back.Reasons, []string{ceremony.ReasonWrongPassphrase}) || len(a.calls) != 3 {
		t.Errorf("a wrong passphrase: %v, asked %v", err, a.calls)
	}
	if w.rootSigns != signs || len(w.tree()) != tree {
		t.Errorf("%d signatures, %d files and %d before", w.rootSigns-signs, len(w.tree()), tree)
	}
	w.ekSecrets(err)
	// the history holds the bytes of the backup, so a damaged one is refused before anything is planned
	sealed := w.read(path)
	sealed[len(sealed)-1] ^= 1
	w.write(path, string(sealed))
	if _, err := w.find(); err == nil {
		t.Error("a damaged backup passes")
	} else {
		w.ekSecrets(err)
	}
}

// A card pulled out at a command of the load stops it, and the next apply completes it.
func TestPublishedEncryptionLoadStoppedWhenTheCardIsPulled(t *testing.T) {
	w := ekNew(t, nil)
	if _, _, err := w.ekMake(mkPerson()); err != nil {
		t.Fatalf("the make: %v\n%s", err, w.console)
	}
	rootOpens, stops := w.rootOpens, 0
	hand := &suHand{card: w.day.card}
	for n := 1; ; n++ {
		if n > 200 {
			t.Fatal("the load does not end")
		}
		sent, pulled := 0, false
		hand.cut = func([]byte) (bool, bool) {
			sent++
			if sent == n {
				pulled = true
			}
			return pulled, false
		}
		w.console.Reset()
		p, err := w.ekLoad(hand, ldPerson())
		w.ekSecrets(err)
		if err == nil {
			break
		}
		var stop *ceremony.StoppedError
		if errors.As(err, &stop) && stop.Attempt {
			stops++
			if out := w.close(p.Name); out.code != 0 {
				t.Fatalf("command %d: close: %d %s", n, out.code, out.stderr)
			}
		}
		w.clean("after a stopped load")
		n += 4 // every fifth command is enough
	}
	hand.cut = nil
	w.ekHolds("after the last load", hand)
	w.clean("after the load")
	if stops == 0 || w.rootOpens != rootOpens {
		t.Errorf("%d stops with an open attempt, %d opens of the root card", stops, w.rootOpens-rootOpens)
	}
}

// A backup of a make under A, stopped before the birth, is not finished under B: B's key is a new one.
func TestPublishedEncryptionNeverFinishesABackupOfTheAdoptedKey(t *testing.T) {
	var old string
	w := ekNew(t, func(m *mrW) {
		ceremony.PlanEncryptionKeys(t, true)
		ride, again := m.ride, m.again
		m.cmBefore(func() {
			m.mkWant(1)
			first := m.mkStoppedRun()
			old = m.mkBackups()[0]
			m.mkClose(first.Name)
			m.mkWant(0)
		})
		m.ride, m.again = ride, again
	})
	// the generation of A's backup is refused under B, so that backup is not finished
	if f, err := w.find(); err == nil || !strings.Contains(err.Error(), "write 2") {
		t.Fatalf("generation 1 is taken, to apply %v: %v", f != nil && f.MakesEncryptionKey(), err)
	}
	w.mkWant(2)
	a := mkPerson()
	p, done, err := w.ekMake(a)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console)
	}
	path := w.ekMade("the make", done)
	if p.EncryptionKey.Finishes != nil || path == old || !slices.Equal(a.calls, []string{"new"}) || len(w.mkBackups()) != 2 {
		t.Errorf("finishes %+v, backup %s, asked %v", p.EncryptionKey.Finishes, path, a.calls)
	}
}

// No root card, a wrong PIN and a passphrase that is refused: nothing is written and nothing is signed.
func TestPublishedEncryptionStopsBeforeTheAttempt(t *testing.T) {
	w := ekNew(t, nil)
	tree := len(w.tree())
	refused := func(name string, a *mkAsk, asked int, words string) {
		t.Helper()
		sends := w.pinSends
		_, _, err := w.ekMake(a)
		if err == nil || !strings.Contains(err.Error(), words) {
			t.Fatalf("%s: %v", name, err)
		}
		if w.rootSigns != 0 || len(w.tree()) != tree || w.rootOpen || len(a.calls) != asked || w.pinSends-sends > 1 {
			t.Errorf("%s: %d signatures, %d files and %d before, asked %v, %d PINs", name, w.rootSigns, len(w.tree()), tree, a.calls, w.pinSends-sends)
		}
		w.ekSecrets(err)
	}
	w.rootOpenErr = rootcard.ErrNoCard
	refused("no root card", mkPerson(), 0, "root card root-a")
	w.rootOpenErr = nil
	refused("a short passphrase", &mkAsk{news: []string{"short"}}, 3, "no passphrase was taken for the backup")
	w.rootPIN = []byte("000000") // last: the try that it costs stays spent
	refused("a wrong PIN", mkPerson(), 0, "root card root-a")
}
