package ceremony_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/status"
)

// The tests of the load of an encryption key on a card. The names hold LoadKeyRun. The card is the model of package openpgpcardtest and the person
// is a fake.

// ldAsk is the person. Each list gives the answers of one question in order, and its last one again.
type ldAsk struct {
	backup, sealed []string
	calls          []string
}

func ldPerson() *ldAsk { return &ldAsk{backup: []string{mkPass}, sealed: []string{suPass}} }

func (a *ldAsk) answer(kind, path string, list []string) ([]byte, error) {
	n := 0
	for _, c := range a.calls {
		if strings.HasPrefix(c, kind+" ") {
			n++
		}
	}
	a.calls = append(a.calls, kind+" "+path)
	return []byte(list[min(n, len(list)-1)]), nil
}

func (a *ldAsk) BackupPassphrase(_ context.Context, path string, _ bool) ([]byte, error) {
	return a.answer("backup", path, a.backup)
}

func (a *ldAsk) SealedPassphrase(_ context.Context, path string, _ bool) ([]byte, error) {
	return a.answer("sealed", path, a.sealed)
}

// ldNew is an adopted bundle with a card that is set up and an encryption key that is made: the card waits for its load.
func ldNew(t *testing.T) (*cgW, *suHand) {
	t.Helper()
	w := mkNew(t)
	w.suCard(suCardFile, suSerial, "")
	h := suNewCard(openpgpcardtest.Options{})
	if _, _, err := w.suRun(h, suPerson()); err != nil {
		t.Fatalf("the set-up: %v", err)
	}
	w.ldMake(mkPerson())
	return w, h
}

// ldMake makes the encryption key that is due.
func (w *cgW) ldMake(a *mkAsk) {
	w.t.Helper()
	w.now = w.now.Add(time.Second)
	if _, _, err := w.mkRun(a); err != nil {
		w.t.Fatalf("the make: %v", err)
	}
	w.console.Reset()
}

func (w *cgW) ldPlan() (*ceremony.PlanOut, *ceremony.Found) {
	w.t.Helper()
	w.now = w.now.Add(time.Second)
	found := w.suFind()
	p, err := ceremony.MakeLoadPlan(found, w.env(""))
	if err != nil {
		w.t.Fatalf("the plan: %v (applies %v)", err, found.Applies)
	}
	return p, found
}

func (w *cgW) ldRunPlan(p *ceremony.PlanOut, found *ceremony.Found, h *suHand, a *ldAsk) (*ceremony.Done, error) {
	w.t.Helper()
	w.again = true
	w.ride = func(in *ceremony.RunIn) {
		in.Load = ceremony.LoadIn{Prompts: a}
		in.OpenCard = h.open
	}
	return w.run(p, found)
}

func (w *cgW) ldRun(h *suHand, a *ldAsk) (*ceremony.PlanOut, *ceremony.Done, error) {
	w.t.Helper()
	p, found := w.ldPlan()
	done, err := w.ldRunPlan(p, found, h, a)
	return p, done, err
}

// ldPoint is the public key of the current encryption key, from the certificate of the bundle.
func (w *cgW) ldPoint() []byte {
	w.t.Helper()
	st := w.state()
	held, err := openpgp.ParseHeldDigest(st.CertificateSHA256)
	if err != nil {
		w.t.Fatal(err)
	}
	point, _, _, ok, err := openpgp.CertificateEncryptionKey(st.Certificate, held, st.Facts.Encryption.Current.Fingerprint, false)
	if err != nil || !ok {
		w.t.Fatalf("the certificate does not hold the key: %t %v", ok, err)
	}
	return point
}

// ldLoaded holds the card and the bundle to a whole load.
func (w *cgW) ldLoaded(what string, h *suHand) {
	w.t.Helper()
	got, ok := h.card.Public(openpgpcardtest.Decryption).(*ecdh.PublicKey)
	if !ok || !bytes.Equal(got.Bytes(), w.ldPoint()) {
		w.t.Errorf("%s: the card does not hold the key", what)
	}
	if touch := h.card.Touch(openpgpcardtest.Decryption); touch != openpgpcardtest.TouchOn {
		w.t.Errorf("%s: touch %d", what, touch)
	}
	w.clean(what)
	if f := w.suFind(); f.LoadsCard() {
		w.t.Errorf("%s: the load is due again", what)
	}
}

func TestALoadKeyRunLoadsTheCard(t *testing.T) {
	w, h := ldNew(t)
	verified := h.sent(0x20)
	a := ldPerson()
	p, done, err := w.ldRun(h, a)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	w.ldLoaded("the load", h)
	backup := w.mkBackups()[0]
	k := w.mkOpen(backup)
	defer k.Wipe()
	st := w.state()
	armour := st.SetDir + "/" + st.Fingerprint + ".asc"
	if len(done.Artifacts) != 0 || h.sent(0x20) != verified+1 || !w.exists(armour) {
		t.Errorf("artifacts %v, the PIN was sent %d times", done.Artifacts, h.sent(0x20)-verified)
	}
	var codes []string
	for _, s := range done.NextSteps {
		codes = append(codes, s.Code)
	}
	if !slices.Equal(codes, []string{ceremony.NextImportCertificate, ceremony.NextCommitBundle, ceremony.NextPublishOptional}) ||
		!strings.Contains(done.NextSteps[0].Text, armour) {
		t.Errorf("next steps %v", done.NextSteps)
	}
	said := w.console.String()
	for _, word := range []string{
		"loads the encryption key on the card " + suCardFile + ", serial " + suSerial, k.Fingerprint, "a touch for every decryption",
		"main key and your key file are not used", "left as it is",
	} {
		if !strings.Contains(said, word) {
			t.Errorf("the words do not say %q:\n%s", word, said)
		}
	}
	// the sealed file has another passphrase than the backup, so it is asked for once
	if len(a.calls) != 2 || a.calls[0] != "backup "+backup || !strings.HasPrefix(a.calls[1], "sealed "+suSealedDir) {
		t.Errorf("asked %v", a.calls)
	}
	raw := k.SecretKey.Value()
	sealedFiles := w.suFiles()
	w.suNoSecret(nil, string(raw), hex.EncodeToString(raw), base64.StdEncoding.EncodeToString(raw), mkPass, suPass, w.suPIN(sealedFiles[0], suPass))
	if rec := w.record(p.Name); rec.BirthsSHA256 != "" || rec.SignaturesSHA256 != "" || rec.TrustSequence != 0 {
		t.Errorf("record %+v", rec)
	}
	r, err := status.Run(context.Background(), w.fs(), w.now)
	if err != nil || !slices.Equal(r.Cards, []status.CardKey{{Card: suCardFile, Serial: suSerial}}) {
		t.Errorf("status %+v %v", r.Cards, err)
	}
}

// ldSnapshot and ldRestore keep and put back the files of the bundle.
func (w *cgW) ldSnapshot() map[string][]byte {
	w.t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(w.dir(), func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		out[path], err = os.ReadFile(path)
		return err
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

func (w *cgW) ldRestore(tree map[string][]byte) {
	w.t.Helper()
	err := filepath.WalkDir(w.dir(), func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		if _, ok := tree[path]; !ok {
			return os.Remove(path)
		}
		return nil
	})
	if err != nil {
		w.t.Fatal(err)
	}
	// a folder that the run made is left empty by the removal, and every reader takes an empty one for a fault
	for _, dir := range []string{"history"} {
		ents, err := os.ReadDir(filepath.Join(w.dir(), dir))
		if err != nil {
			w.t.Fatal(err)
		}
		for _, e := range ents {
			_ = os.Remove(filepath.Join(w.dir(), dir, e.Name(), "wanted", "want", "cards"))
			_ = os.Remove(filepath.Join(w.dir(), dir, e.Name(), "wanted", "want", "roots"))
			_ = os.Remove(filepath.Join(w.dir(), dir, e.Name(), "wanted", "want"))
			_ = os.Remove(filepath.Join(w.dir(), dir, e.Name(), "wanted"))
			_ = os.Remove(filepath.Join(w.dir(), dir, e.Name()))
		}
	}
}

// ldCard is a new model card with the Admin PIN that the set-up of the bundle sealed: the card as it was after its set-up.
func (w *cgW) ldCard(o openpgpcardtest.Options) *suHand {
	w.t.Helper()
	h := suNewCard(o)
	s := ldSession(w.t, h)
	defer func() { _ = s.Close() }()
	old, pin := apdu.NewSecret([]byte(suFactory)), apdu.NewSecret([]byte(w.suPIN(w.suFiles()[0], suPass)))
	if err := s.ChangeAdminPIN(old, pin, openpgpapp.PINOptions{}); err != nil {
		w.t.Fatal(err)
	}
	return h
}

func ldSession(t testing.TB, h *suHand) *openpgpapp.Session {
	t.Helper()
	s, err := openpgpapp.Open(h.card.Transport(), 12345678, openpgpapp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// ldForeign puts an X25519 key that no bundle knows into the decryption slot, as keytocard does.
func (w *cgW) ldForeign(h *suHand) {
	w.t.Helper()
	s := ldSession(w.t, h)
	defer func() { _ = s.Close() }()
	pin := apdu.NewSecret([]byte(w.suPIN(w.suFiles()[0], suPass)))
	if err := s.VerifyPIN(openpgpapp.PINAdmin, pin, openpgpapp.PINOptions{}); err != nil {
		w.t.Fatal(err)
	}
	scalar, err := openpgp.GenerateEncryptionScalar(nil)
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := s.LoadDecryptionKey(apdu.NewSecret(scalar), openpgpapp.LoadOptions{}); err != nil {
		w.t.Fatal(err)
	}
}

// ldFinish closes the stopped load and runs it again, which must complete it.
func (w *cgW) ldFinish(what, name string, h *suHand) {
	w.t.Helper()
	said, listed := w.mkClose(name)
	if len(listed) != 0 || !strings.Contains(said, "lists no file") || !strings.Contains(said, "may hold that key") {
		w.t.Errorf("%s: close lists %v and says:\n%s", what, listed, said)
	}
	if _, _, err := w.ldRun(h, ldPerson()); err != nil {
		w.t.Fatalf("%s: the run again: %v", what, err)
	}
	w.ldLoaded(what, h)
}

func TestALoadKeyRunStoppedAtEveryCardCommand1(t *testing.T) { ldCutCommands(t, 0) }
func TestALoadKeyRunStoppedAtEveryCardCommand2(t *testing.T) { ldCutCommands(t, 1) }
func TestALoadKeyRunStoppedAtEveryCardCommand3(t *testing.T) { ldCutCommands(t, 2) }
func TestALoadKeyRunStoppedAtEveryCardCommand4(t *testing.T) { ldCutCommands(t, 3) }

// ldSlices is in how many tests the cuts of the card commands are tried.
const ldSlices = 4

func ldCutCommands(t *testing.T, slice int) {
	w, _ := ldNew(t)
	tree := w.ldSnapshot()
	count := 0
	h := w.ldCard(openpgpcardtest.Options{})
	h.cut = func([]byte) (bool, bool) { count++; return false, false }
	if _, _, err := w.ldRun(h, ldPerson()); err != nil {
		t.Fatal(err)
	}
	if count < 10 {
		t.Fatalf("%d commands", count)
	}
	for at := slice + 1; at <= count; at += ldSlices {
		for _, delivered := range []bool{false, true} {
			w.ldRestore(tree)
			h := w.ldCard(openpgpcardtest.Options{})
			n, write := 0, false
			h.cut = func(command []byte) (bool, bool) {
				n++
				if n != at {
					return false, false
				}
				write = command[1] == 0x20 || command[1] == 0xDA || command[1] == 0xDB
				return true, delivered
			}
			p, done, err := w.ldRun(h, ldPerson())
			h.cut = nil
			what := "command " + strconv.Itoa(at) + ", delivered " + strconv.FormatBool(delivered)
			var stop *ceremony.StoppedError
			switch {
			case err == nil && done != nil:
				// a command after which nothing is lost, as a read of a PIN counter that is only reported
				w.ldLoaded(what, h)
			case errors.As(err, &stop):
				if !strings.Contains(stop.Msg, "ritueel close "+p.Name) {
					t.Errorf("%s: no word of close: %s", what, stop.Msg)
				}
				// a cut read leaves the card as the writes before it did, so only the cut writes are run again
				if write {
					w.ldFinish(what, p.Name, h)
				}
			default:
				if w.exists("history/"+p.Name) || h.card.Public(openpgpcardtest.Decryption) != nil {
					t.Errorf("%s: %v wrote something before the attempt", what, err)
				}
			}
			if delivered == false && !write {
				break // a read that the card did not get and one that it did are the same to the card
			}
		}
	}
}

func TestALoadKeyRunStoppedAtEveryWrite(t *testing.T) {
	w, _ := ldNew(t)
	tree := w.ldSnapshot()
	if _, _, err := w.ldRun(w.ldCard(openpgpcardtest.Options{}), ldPerson()); err != nil {
		t.Fatal(err)
	}
	var cuts []int
	writes := 0
	for _, op := range w.fsst.ops() {
		call, found := strings.CutPrefix(op, "write ")
		if !found {
			continue
		}
		writes++
		if kind, _, _ := strings.Cut(call, " "); kind == "mkdir" || kind == "rename" || kind == "sync-dir" {
			cuts = append(cuts, writes)
		}
	}
	if len(cuts) < 8 {
		t.Fatalf("the run has %d calls to cut", len(cuts))
	}
	for _, at := range cuts {
		w.ldRestore(tree)
		h := w.ldCard(openpgpcardtest.Options{})
		p, found := w.ldPlan()
		w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, errors.New("test: the write was cut")
		_, err := w.ldRunPlan(p, found, h, ldPerson())
		what := "write " + strconv.Itoa(at) + ", " + w.fsst.fired
		w.fsst.kind = ""
		var stop *ceremony.StoppedError
		if w.fsst.fired == "" || !errors.As(err, &stop) {
			t.Fatalf("%s: %v", what, err)
		}
		if w.exists("history/"+p.Name+"/record.json") || !w.exists("history/"+p.Name+"/attempt.json") {
			continue // nothing to close, or the ceremony is whole
		}
		w.ldFinish(what, p.Name, h)
	}
}

func TestALoadKeyRunReplacesAnOlderKey(t *testing.T) {
	w, h := ldNew(t)
	if _, _, err := w.ldRun(h, ldPerson()); err != nil {
		t.Fatal(err)
	}
	old := w.mkBackups()[0]
	const second = "another backup phrase for the newer key"
	w.mkWant(2)
	w.ldMake(&mkAsk{news: []string{second}})
	newer := w.state().Facts.Encryption.Current.Path
	tree := w.ldSnapshot()
	for what, c := range map[string]struct{ olds []string }{
		"the passphrase of the old backup": {olds: []string{second, mkBadPass}},
		"an empty line":                    {olds: []string{second, ""}},
	} {
		verified := h.sent(0x20)
		p, done, err := w.ldRun(h, &ldAsk{backup: c.olds, sealed: []string{suPass}})
		cgRefused(t, what, err, ceremony.ReasonOldBackupUnopened)
		if done != nil || w.exists("history/"+p.Name) || h.sent(0x20) != verified || !strings.Contains(err.Error(), "keeps the old key") {
			t.Errorf("%s: something was written or sent: %v", what, err)
		}
		// a reset would destroy the only thing that still reads the old mail, so it is not advised
		if strings.Contains(err.Error(), "reset") || !strings.Contains(err.Error(), "keep this card as it is") ||
			!strings.Contains(err.Error(), "or load another card") {
			t.Errorf("%s: the advice is %v", what, err)
		}
		w.ldRestore(tree)
	}
	// a backup that is gone or changed fails the history, so no load is planned on it
	saved := w.read(old)
	w.write(old, "other bytes")
	if _, err := w.find(); err == nil {
		t.Error("a changed old backup was taken")
	}
	w.write(old, string(saved))
	a := &ldAsk{backup: []string{second, mkPass}, sealed: []string{suPass}}
	p, done, err := w.ldRun(h, a)
	if err != nil || done == nil {
		t.Fatal(err)
	}
	w.ldLoaded("the replace", h)
	if len(p.CardLoad.Replaces) != 1 || p.CardLoad.Replaces[0].Sealed.Path != old || len(a.calls) != 3 ||
		a.calls[0] != "backup "+newer || a.calls[1] != "backup "+old {
		t.Errorf("replaces %+v, asked %v", p.CardLoad.Replaces, a.calls)
	}
	said := w.console.String()
	for _, word := range []string{"may hold one of these older keys", "the card holds the older key " + p.CardLoad.Replaces[0].Fingerprint} {
		if !strings.Contains(said, word) {
			t.Errorf("the words do not say %q:\n%s", word, said)
		}
	}

	// an empty slot needs no old backup, and none is asked for
	w.ldRestore(tree)
	empty := &ldAsk{backup: []string{second}, sealed: []string{suPass}}
	p, _, err = w.ldRun(w.ldCard(openpgpcardtest.Options{}), empty)
	if err != nil || len(p.CardLoad.Replaces) != 1 || len(empty.calls) != 2 || empty.calls[0] != "backup "+newer ||
		!strings.Contains(w.console.String(), "holds no key in its decryption slot") {
		t.Errorf("%v, asked %v", err, empty.calls)
	}

	// a key that no load named is refused before any PIN is sent, whatever the plan may replace
	w.ldRestore(tree)
	foreign := w.ldCard(openpgpcardtest.Options{})
	w.ldForeign(foreign)
	verified, imports := foreign.sent(0x20), foreign.sent(0xDB)
	p, done, err = w.ldRun(foreign, &ldAsk{backup: []string{second}, sealed: []string{suPass}})
	cgRefused(t, "a foreign key", err, ceremony.ReasonSlotOccupied)
	for _, word := range []string{"use another card", "may be the only one that reads your old mail", "erases every OpenPGP key of the card, the signing and authentication keys too",
		"raise admin_pin_generation in the card file before the next apply"} {
		if !strings.Contains(err.Error(), word) {
			t.Errorf("a foreign key: the refusal does not say %q: %v", word, err)
		}
	}
	if done != nil || len(p.CardLoad.Replaces) != 1 || foreign.sent(0x20) != verified || foreign.sent(0xDB) != imports || w.exists("history/"+p.Name) {
		t.Errorf("something was written or sent: %v", err)
	}
}

const (
	ldSecond = "another backup phrase for the newer key"
	ldThird  = "a third backup phrase for the newest key"
)

// ldNewKey makes the encryption key of the generation, with the passphrase for its backup.
func (w *cgW) ldNewKey(generation int, pass string) {
	w.t.Helper()
	w.mkWant(generation)
	w.ldMake(&mkAsk{news: []string{pass}})
}

// ldStopAtImport runs a load whose import of the key is cut, and closes the attempt. With delivered the key reached the card.
func (w *cgW) ldStopAtImport(h *suHand, a *ldAsk, delivered bool) {
	w.t.Helper()
	h.cut = func(command []byte) (bool, bool) { return command[1] == 0xDB, delivered }
	p, _, err := w.ldRun(h, a)
	h.cut = nil
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) {
		w.t.Fatalf("the load was not stopped: %v", err)
	}
	said, _ := w.mkClose(p.Name)
	if !strings.Contains(said, "may hold that key") {
		w.t.Errorf("close says:\n%s", said)
	}
	const only = "keep these backups; after a load completes, only they read that old mail"
	if len(p.CardLoad.Replaces) != 0 && !strings.Contains(said, only) {
		w.t.Errorf("close does not say %q:\n%s", only, said)
	}
}

func TestALoadKeyRunSaysWhatAResetCostsWhenTheCardDoesNotKeepTheTouch(t *testing.T) {
	w, _ := ldNew(t)
	h := w.ldCard(openpgpcardtest.Options{LoadLosesTouch: true, TouchStaysOff: true})
	_, _, err := w.ldRun(h, ldPerson())
	suStopped(t, "the touch is lost", err, ceremony.StepLoadCard, "does not keep the touch setting", "use another card",
		"erases every OpenPGP key of the card, the signing and authentication keys too", "raise admin_pin_generation in the card file before the next apply")
}

// ldTakes runs the load with the answers, which must complete, ask for these backups in this order, and name these older keys, the newest first.
func (w *cgW) ldTakes(what string, h *suHand, a *ldAsk, older []string, asked ...string) {
	w.t.Helper()
	p, _, err := w.ldRun(h, a)
	if err != nil {
		w.t.Fatalf("%s: %v\n%s", what, err, w.console.String())
	}
	var got, backups []string
	for _, k := range p.CardLoad.Replaces {
		got = append(got, k.Sealed.Path)
	}
	for _, c := range a.calls {
		if path, found := strings.CutPrefix(c, "backup "); found {
			backups = append(backups, path)
		}
	}
	if !slices.Equal(got, older) || !slices.Equal(backups, asked) {
		w.t.Errorf("%s: older keys %v, asked %v", what, got, backups)
	}
	w.ldLoaded(what, h)
}

func (w *cgW) ldCurrent() string { return w.state().Facts.Encryption.Current.Path }

func TestALoadKeyRunReplacesAKeyOfAnOlderSetUp(t *testing.T) {
	w, h := ldNew(t)
	if _, _, err := w.ldRun(h, ldPerson()); err != nil {
		t.Fatal(err)
	}
	first := w.ldCurrent()
	w.suCard(suCardFile, suSerial, "admin_pin_generation: 2\n")
	a := suPerson()
	a.which = ceremony.AdminPINSealed
	if _, _, err := w.suRun(h, a); err != nil {
		t.Fatal(err)
	}
	w.ldNewKey(2, ldSecond)
	w.ldTakes("after a new set-up", h, &ldAsk{backup: []string{ldSecond, mkPass}, sealed: []string{suPass}}, []string{first}, w.ldCurrent(), first)
}

func TestALoadKeyRunReplacesTheKeyOfAStoppedFirstLoad(t *testing.T) {
	w, h := ldNew(t)
	first := w.ldCurrent()
	w.ldStopAtImport(h, ldPerson(), true)
	w.ldNewKey(2, ldSecond)
	w.ldTakes("after a stopped load", h, &ldAsk{backup: []string{ldSecond, mkPass}, sealed: []string{suPass}}, []string{first}, w.ldCurrent(), first)
}

func TestALoadKeyRunReplacesAfterAStoppedReplace(t *testing.T) {
	for _, delivered := range []bool{true, false} {
		w, h := ldNew(t)
		if _, _, err := w.ldRun(h, ldPerson()); err != nil {
			t.Fatal(err)
		}
		first := w.ldCurrent()
		w.ldNewKey(2, ldSecond)
		second := w.ldCurrent()
		w.ldStopAtImport(h, &ldAsk{backup: []string{ldSecond, mkPass}, sealed: []string{suPass}}, delivered)
		w.ldNewKey(3, ldThird)
		// only the backup of the key that the card holds is asked for
		held, pass := second, ldSecond
		if !delivered {
			held, pass = first, mkPass
		}
		w.ldTakes("delivered "+strconv.FormatBool(delivered), h, &ldAsk{backup: []string{ldThird, pass}, sealed: []string{suPass}},
			[]string{second, first}, w.ldCurrent(), held)
	}
}

// An expired key is not loaded: nobody encrypts to it. An older key that a card holds may be expired.
func TestALoadKeyRunRefusesAnExpiredKey(t *testing.T) {
	w, h := ldNew(t)
	current := w.state().Facts.Encryption.Current
	ends, err := time.Parse(time.RFC3339, current.Ends)
	if err != nil {
		t.Fatal(err)
	}
	found := w.suFind()
	key := files.LoadKey{Fingerprint: current.Fingerprint, Generation: current.Generation, Sealed: files.FileRef{Path: current.Path, SHA256: current.SHA256}}
	if err := ceremony.HeldPublic(found, key, false, ends.Add(-time.Second)); err != nil {
		t.Errorf("before its end: %v", err)
	}
	cgRefused(t, "at its end", ceremony.HeldPublic(found, key, false, ends), ceremony.ReasonKeyExpired)
	if err := ceremony.HeldPublic(found, key, true, ends.Add(time.Hour)); err != nil {
		t.Errorf("an older key that expired: %v", err)
	}
	w.now = ends.Add(time.Hour)
	_, err = ceremony.MakeLoadPlan(found, w.env(""))
	cgRefused(t, "the plan", err, ceremony.ReasonKeyExpired)
	if err == nil || !strings.Contains(err.Error(), "raise encryption_generation") {
		t.Errorf("the words: %v", err)
	}
	// near the end and after it the renewal comes first
	for _, at := range []time.Time{ends.Add(-3 * time.Second), ends.Add(time.Hour)} {
		if w.now = at; !w.suFind().Renews() {
			t.Errorf("no renewal is due at %s", at)
		}
	}
	// a plan that was made before the renewal was due is not run after the end
	w.now = ends.AddDate(0, -5, 0)
	p, before := w.ldPlan()
	w.now = ends.Add(time.Second)
	done, err := w.ldRunPlan(p, before, h, ldPerson())
	cgRefused(t, "the run", err, ceremony.ReasonPlanStale)
	if done != nil || w.exists("history/"+p.Name) || h.sent(0xDB) != 0 {
		t.Error("something was written or sent")
	}
}

// A run that another command closed while the card was loaded writes no record after the closing one.
func TestALoadKeyRunClosedWhileTheCardIsLoadedWritesNoRecord(t *testing.T) {
	w, h := ldNew(t)
	p, found := w.ldPlan()
	closed := false
	h.cut = func(command []byte) (bool, bool) {
		if command[1] == 0xDB && !closed {
			closed = true
			now := w.now
			if said, err := w.suCloseRun(p.Name); err != nil {
				t.Errorf("close: %v\n%s", err, said)
			}
			w.now = now
		}
		return false, false
	}
	done, err := w.ldRunPlan(p, found, h, ldPerson())
	h.cut = nil
	suStopped(t, "closed during the load", err, ceremony.StepLookAgain, "the card holds the key", "the attempt may be closed by now",
		"this run wrote no record", "run ritueel apply again")
	if done != nil || !closed || w.exists("history/"+p.Name+"/record.json") {
		t.Error("a record was written")
	}
	w.clean("after the run")
	w.now = w.now.Add(time.Hour)
	if _, _, err := w.ldRun(h, ldPerson()); err != nil {
		t.Fatalf("the run again: %v", err)
	}
	w.ldLoaded("the run again", h)
}

// The same for a set-up: closed while the card is changed, it writes no record, and it does not tell the person to delete the file whose PIN the card has.
func TestALoadKeyRunSiblingASetUpClosedWhileTheCardIsChangedWritesNoRecord(t *testing.T) {
	w := mkNew(t)
	w.suCard(suCardFile, suSerial, "")
	h := suNewCard(openpgpcardtest.Options{})
	w.now = w.now.Add(time.Second)
	p, found := w.suPlan()
	closed := false
	h.cut = func(command []byte) (bool, bool) {
		if command[1] == 0x24 && !closed {
			closed = true
			now := w.now
			if said, err := w.suCloseRun(p.Name); err != nil {
				t.Errorf("close: %v\n%s", err, said)
			}
			w.now = now
		}
		return false, false
	}
	done, err := w.suRunPlan(p, found, h, suPerson())
	h.cut = nil
	suStopped(t, "closed during the set-up", err, ceremony.StepLookAgain, "keep that file and its passphrase", "run ritueel apply again")
	if done != nil || !closed || w.exists("history/"+p.Name+"/record.json") || strings.Contains(err.Error(), "delete that file") {
		t.Errorf("a record was written, or the words say to delete: %v", err)
	}
	w.clean("after the run")
}

// A read that fails at the look of a set-up does not say that the bundle was changed.
func TestALoadKeyRunSiblingASetUpTellsAFailedReadFromAChange(t *testing.T) {
	w := mkNew(t)
	w.suCard(suCardFile, suSerial, "")
	h := suNewCard(openpgpcardtest.Options{})
	w.now = w.now.Add(time.Second)
	p, found := w.suPlan()
	// the first look reads after the last write of the attempt and before the first write under sealed/: a run that is cut at the change of the PIN shows
	// where that is
	h.cut = func(command []byte) (bool, bool) { return command[1] == 0x24, false }
	tree := w.ldSnapshot()
	_, err := w.suRunPlan(p, found, h, suPerson())
	if err == nil {
		t.Fatal("the run was not stopped")
	}
	reads, at := 0, 0
	sealed := false
	for _, op := range w.fsst.ops() {
		switch {
		case strings.HasPrefix(op, "read "):
			reads++
		case strings.Contains(op, "sealed/"):
			sealed = true
		case !sealed:
			at = reads + 1
		}
	}
	if !sealed || at == 0 {
		t.Fatalf("no write under sealed/ among %d reads", reads)
	}
	w.ldRestore(tree)
	h = suNewCard(openpgpcardtest.Options{})
	w.fsst.kind, w.fsst.at, w.fsst.err = "read", at, errors.New("test: the read failed")
	_, err = w.suRunPlan(p, found, h, suPerson())
	w.fsst.kind = ""
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || stop.Step != ceremony.StepLookAgain || strings.Contains(stop.Msg, "changed the bundle") {
		t.Errorf("%v", err)
	}
}

// The words say that another command changed the bundle only when a look found that: a read that failed does not say it.
func TestALoadKeyRunTellsAFailedReadFromAChange(t *testing.T) {
	const changed = "changed the bundle"
	w, _ := ldNew(t)
	tree := w.ldSnapshot()
	// The run is cut at the first command after the two looks. The reads that are counted are those of the writing of the attempt, up to its last write,
	// and then those of the two looks, alike in number: a look writes nothing.
	h := w.ldCard(openpgpcardtest.Options{})
	p, found := w.ldPlan()
	h.cut = func(command []byte) (bool, bool) { return command[1] == 0x20, false }
	_, err := w.ldRunPlan(p, found, h, ldPerson())
	reads, back := 0, 0
	for _, op := range w.fsst.ops() {
		if strings.HasPrefix(op, "read ") {
			reads++
		} else {
			back = reads
		}
	}
	look := (reads - back) / 2
	if err == nil || back == 0 || look < 2 || (reads-back)%2 != 0 {
		t.Fatalf("%v, %d reads, the attempt at %d", err, reads, back)
	}
	for what, at := range map[string]int{"the first look": back + 1, "the second look": back + look + 1} {
		for _, change := range []bool{false, true} {
			w.ldRestore(tree)
			h := w.ldCard(openpgpcardtest.Options{})
			p, found := w.ldPlan()
			if change {
				w.fsst.onOp = func(kind, _ string, n int) {
					if kind == "read" && n == at {
						w.write("history/20990101T000000Z-apply/attempt.json", string(w.read("history/"+p.Name+"/attempt.json")))
					}
				}
			} else {
				w.fsst.kind, w.fsst.at, w.fsst.err = "read", at, errors.New("test: the read failed")
			}
			done, err := w.ldRunPlan(p, found, h, ldPerson())
			w.fsst.kind, w.fsst.onOp = "", nil
			var stop *ceremony.StoppedError
			if done != nil || !errors.As(err, &stop) || stop.Step != ceremony.StepLookAgain {
				t.Fatalf("%s, change %t: %v", what, change, err)
			}
			if strings.Contains(stop.Msg, changed) != change {
				t.Errorf("%s, change %t: %s", what, change, stop.Msg)
			}
		}
	}
}

func TestALoadKeyRunAfterANewSetUpWritesNothingToTheSlot(t *testing.T) {
	w, h := ldNew(t)
	if _, _, err := w.ldRun(h, ldPerson()); err != nil {
		t.Fatal(err)
	}
	w.suCard(suCardFile, suSerial, "admin_pin_generation: 2\n")
	if f := w.suFind(); f.LoadsCard() || !f.SetsUp() {
		t.Fatalf("applies %v: a card whose set-up is due waits", f.Applies)
	}
	a := suPerson()
	a.which = ceremony.AdminPINSealed
	if _, _, err := w.suRun(h, a); err != nil {
		t.Fatal(err)
	}
	imports := h.sent(0xDB)
	if _, _, err := w.ldRun(h, ldPerson()); err != nil {
		t.Fatal(err)
	}
	w.ldLoaded("the second load", h)
	if h.sent(0xDB) != imports {
		t.Error("the key was sent again")
	}
}

func TestALoadKeyRunLoadsOneCardAtATime(t *testing.T) {
	w, h := ldNew(t)
	const second, serial = "spare", "87654321"
	w.suCard(second, serial, "")
	other := suNewCard(openpgpcardtest.Options{Serial: serial})
	if _, _, err := w.suRun(other, suPerson()); err != nil {
		t.Fatal(err)
	}
	p, _, err := w.ldRun(h, ldPerson())
	if err != nil {
		t.Fatal(err)
	}
	if p.CardLoad.Card != suCardFile || !slices.Contains(p.LeavesOut, ceremony.LeftOut{Object: "cards/" + second, Reason: "one ceremony loads one card: run apply again after it"}) {
		t.Errorf("loads %s, leaves out %v", p.CardLoad.Card, p.LeavesOut)
	}
	r, err := status.Run(context.Background(), w.fs(), w.now)
	if err != nil || !slices.Equal(r.Cards, []status.CardKey{{Card: suCardFile, Serial: suSerial}, {Card: second, Serial: serial, Waits: true}}) {
		t.Errorf("status %+v %v", r.Cards, err)
	}
	if f := w.suFind(); !f.LoadsCard() || f.Applies[0].Object != "cards/"+second {
		t.Errorf("applies %v", f.Applies)
	}
}

func TestALoadKeyRunRefusesBeforeItWritesOrSends(t *testing.T) {
	w, _ := ldNew(t)
	tree := w.ldSnapshot()
	backup := w.mkBackups()[0]
	for what, c := range map[string]struct {
		reason string
		card   openpgpcardtest.Options
		change func(h *suHand, a *ldAsk)
	}{
		// the history check finds a missing or changed backup before the load reads it
		"no backup": {reason: "file-missing", change: func(*suHand, *ldAsk) {
			if err := os.Remove(filepath.Join(w.dir(), filepath.FromSlash(backup))); err != nil {
				t.Fatal(err)
			}
		}},
		"another backup":  {reason: "file-digest", change: func(*suHand, *ldAsk) { w.write(backup, "other bytes") }},
		"the passphrase":  {reason: ceremony.ReasonWrongPassphrase, change: func(_ *suHand, a *ldAsk) { a.backup = []string{mkBadPass} }},
		"the sealed file": {reason: ceremony.ReasonWrongPassphrase, change: func(_ *suHand, a *ldAsk) { a.sealed = []string{suBadPass} }},
		"a foreign key":   {reason: ceremony.ReasonSlotOccupied, change: func(h *suHand, _ *ldAsk) { w.ldForeign(h) }},
		"an RSA key": {reason: ceremony.ReasonSlotOccupied, change: func(h *suHand, _ *ldAsk) {
			h.card.SetRSA(openpgpcardtest.Decryption, openpgpcardtest.Key{})
		}},
		"a fixed touch": {reason: ceremony.ReasonTouchFixed, change: func(h *suHand, _ *ldAsk) {
			h.card.SetTouch(openpgpcardtest.Decryption, openpgpcardtest.TouchFixed)
		}},
		"one try left": {reason: ceremony.ReasonPINTriesLow, change: func(h *suHand, _ *ldAsk) { h.card.SetTries(3, 3, 1) }},
		"old firmware": {reason: ceremony.ReasonFirmwareOld, card: openpgpcardtest.Options{Firmware: [3]byte{5, 4, 3}}},
	} {
		w.ldRestore(tree)
		h := w.ldCard(c.card)
		a := ldPerson()
		p, found := w.ldPlan()
		if c.change != nil {
			c.change(h, a)
		}
		verified, imports := h.sent(0x20), h.sent(0xDB)
		done, err := w.ldRunPlan(p, found, h, a)
		cgRefused(t, what, err, c.reason)
		if done != nil || w.exists("history/"+p.Name) || h.sent(0x20) != verified || h.sent(0xDB) != imports {
			t.Errorf("%s: something was written or sent", what)
		}
		w.write(backup, string(tree[filepath.Join(w.dir(), filepath.FromSlash(backup))]))
	}
}

func TestALoadKeyRunNeedsItsPromptsAndATerminal(t *testing.T) {
	w, h := ldNew(t)
	p, found := w.ldPlan()
	w.again = false
	w.ride = func(in *ceremony.RunIn) { in.Load, in.OpenCard = ceremony.LoadIn{Prompts: ldPerson()}, h.open }
	var usage *ceremony.UsageError
	if _, err := w.run(p, found); !errors.As(err, &usage) {
		t.Errorf("passphrases from a descriptor: %v", err)
	}
	w.again = true
	w.ride = func(in *ceremony.RunIn) { in.OpenCard = h.open }
	if _, err := w.run(p, found); !errors.Is(err, ceremony.ErrNotBuilt) {
		t.Errorf("nobody to ask: %v", err)
	}
	if err := ceremony.PlanLoadAtCount(w.suFind(), 64); err == nil {
		t.Error("a 65th load was planned")
	} else {
		cgRefused(t, "a 65th load", err, ceremony.ReasonCardLoadsFull)
	}
	ceremony.PlanEncryptionKeys(t, false)
	if _, err := w.ldRunPlan(p, found, h, ldPerson()); !errors.Is(err, ceremony.ErrNotBuilt) {
		t.Errorf("switched off: %v", err)
	}
}

func TestALoadKeyRunSaysThatTheCardRefusedThePINOnce(t *testing.T) {
	w, _ := ldNew(t)
	// the card has another Admin PIN than the sealed one: a new model card, with the factory PIN
	h := suNewCard(openpgpcardtest.Options{})
	p, done, err := w.ldRun(h, ldPerson())
	suStopped(t, "a wrong PIN", err, ceremony.StepLoadCard, "does not have the Admin PIN of the sealed file", "do not run this apply again",
		"nothing was written to the card", "ritueel close "+p.Name)
	var back *ceremony.BackendError
	if done != nil || !errors.As(err, &back) || !slices.Equal(back.Reasons, []string{ceremony.ReasonWrongPIN}) || h.sent(0x20) != 1 {
		t.Errorf("%v, the PIN was sent %d times", err, h.sent(0x20))
	}
	r, serr := status.Run(context.Background(), w.fs(), w.now)
	if serr != nil || !slices.ContainsFunc(r.Findings, func(f status.Finding) bool { return f.LoadCard == suCardFile }) {
		t.Errorf("status %+v %v", r, serr)
	}
	// close does not know why the run stopped, so it must not send the same PIN again without a condition
	said, _ := w.mkClose(p.Name)
	for _, word := range []string{"refused its Admin PIN, do not run apply yet: raise admin_pin_generation", "or if it did not say that, run ritueel apply again"} {
		if !strings.Contains(said, word) {
			t.Errorf("close does not say %q:\n%s", word, said)
		}
	}
}

func TestALoadKeyRunSetsAChangedTouch(t *testing.T) {
	w, h := ldNew(t)
	if _, _, err := w.ldRun(h, ldPerson()); err != nil {
		t.Fatal(err)
	}
	w.suCard(suCardFile, suSerial, "decryption_touch: cached\n")
	imports := h.sent(0xDB)
	p, _, err := w.ldRun(h, ldPerson())
	if err != nil {
		t.Fatal(err)
	}
	if p.CardLoad.Touch != "cached" || p.CardLoad.Replaces != nil || h.card.Touch(openpgpcardtest.Decryption) != openpgpcardtest.TouchCached ||
		h.sent(0xDB) != imports || !strings.Contains(w.console.String(), "for 15 seconds") {
		t.Errorf("touch %d, plan %+v", h.card.Touch(openpgpcardtest.Decryption), p.CardLoad)
	}
	w.mkWant(0)
	w.suCard(suCardFile, suSerial, "")
	if found, err := w.find(); err == nil && found.LoadsCard() {
		t.Error("a load with encryption off")
	}
}

func TestALoadKeyRunReadsABackupAgainstItsRecord(t *testing.T) {
	w, _ := ldNew(t)
	current := w.state().Facts.Encryption.Current
	ref := files.FileRef{Path: current.Path, SHA256: current.SHA256}
	wr, err := fsx.Open(w.dir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = wr.Close() }()
	if err := ceremony.ReadLoadBackup(wr, ref); err != nil {
		t.Fatal(err)
	}
	other := []byte("other bytes")
	w.write(ref.Path, string(other))
	cgRefused(t, "other bytes", ceremony.ReadLoadBackup(wr, ref), ceremony.ReasonBackupWrong)
	cgRefused(t, "no backup of that form", ceremony.ReadLoadBackup(wr, files.FileRef{Path: ref.Path, SHA256: files.Digest(other)}), ceremony.ReasonBackupWrong)
	if err := os.Remove(filepath.Join(w.dir(), filepath.FromSlash(ref.Path))); err != nil {
		t.Fatal(err)
	}
	cgRefused(t, "gone", ceremony.ReadLoadBackup(wr, ref), ceremony.ReasonBackupMissing)
}

// The bundle and the key store each name a backup file: the two names are the same.
func TestALoadKeyRunNamesABackupAsTheKeyStoreDoes(t *testing.T) {
	fingerprint, file := strings.Repeat("ab", 20), []byte("a backup")
	of, err := software.EncryptionKeyPath(fingerprint, file)
	if err != nil {
		t.Fatal(err)
	}
	if want := files.EncryptionKeyPath(fingerprint, files.Digest(file)); of != want {
		t.Errorf("%s, the bundle says %s", of, want)
	}
}

// Whoever can write the bundle can list any backup as the current key: it is held to the certificate by the plan, the run and status.
func TestALoadKeyRunRefusesABackupOfAnotherKey(t *testing.T) {
	w, h := ldNew(t)
	p, found := w.ldPlan()
	path := w.mkBackups()[0]
	current := w.state().Facts.Encryption.Current
	other := files.EncryptionKeyPath(strings.Repeat("ab", 20), current.SHA256)
	w.write(other, string(w.read(path)))
	if err := os.Remove(filepath.Join(w.dir(), filepath.FromSlash(path))); err != nil {
		t.Fatal(err)
	}
	record := "history/" + current.Ceremony + "/record.json"
	w.write(record, strings.ReplaceAll(string(w.read(record)), path, other))
	w.clean("the forged record")
	_, err := ceremony.MakeLoadPlan(w.suFind(), w.env(""))
	cgRefused(t, "the plan", err, ceremony.ReasonKeyNotInCertificate)
	done, err := w.ldRunPlan(p, found, h, ldPerson())
	if done != nil || err == nil || w.exists("history/"+p.Name) {
		t.Errorf("the run: %v", err)
	}
	r, err := status.Run(context.Background(), w.fs(), w.now)
	if err != nil || r.Cards != nil || !slices.ContainsFunc(r.Findings, func(f status.Finding) bool { return f.Name == status.NameEncryptionKeyNotInCertificate }) {
		t.Errorf("status %+v %v", r, err)
	}
}
