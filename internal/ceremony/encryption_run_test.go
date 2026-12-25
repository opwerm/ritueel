package ceremony_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The tests of the run of the make of an encryption key. The names hold MakeKeyRun. The person is a fake.

const (
	mkPass    = "backup phrase of its own for the tests"
	mkBadPass = "another phrase that opens no backup"
	mkDir     = "sealed/encryption"
)

// mkAsk is the person. Each list gives the answers of one question in order, and its last one again.
type mkAsk struct {
	news, olds []string
	calls      []string
}

func mkPerson() *mkAsk { return &mkAsk{news: []string{mkPass}, olds: []string{mkPass}} }

func (a *mkAsk) answer(call string, list []string) ([]byte, error) {
	n := 0
	for _, c := range a.calls {
		if c == call {
			n++
		}
	}
	a.calls = append(a.calls, call)
	return []byte(list[min(n, len(list)-1)]), nil
}

func (a *mkAsk) NewBackupPassphrase(context.Context) ([]byte, error) {
	return a.answer("new", a.news)
}

func (a *mkAsk) BackupPassphrase(context.Context, string, bool) ([]byte, error) {
	return a.answer("old", a.olds)
}

// mkRider gives the run the person, and the passphrases of a terminal.
func (w *cgW) mkRider(a *mkAsk, more func(*ceremony.RunIn)) {
	w.again = true
	w.ride = func(in *ceremony.RunIn) {
		in.Encryption = ceremony.EncryptionIn{Prompts: a}
		if more != nil {
			more(in)
		}
	}
}

// mkRun makes the plan and runs it.
func (w *cgW) mkRun(a *mkAsk) (*ceremony.PlanOut, *ceremony.Done, error) {
	w.t.Helper()
	w.mkRider(a, nil)
	p, found := w.mkPlan()
	done, err := w.run(p, found)
	return p, done, err
}

func (w *cgW) mkBackups() (out []string) {
	ents, err := os.ReadDir(filepath.Join(w.dir(), filepath.FromSlash(mkDir)))
	if err != nil {
		return nil
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), ".rt-") {
			out = append(out, mkDir+"/"+e.Name())
		}
	}
	return out
}

// mkOpen opens a backup.
func (w *cgW) mkOpen(path string) *software.EncryptionKey {
	w.t.Helper()
	k, err := software.OpenEncryptionKey([]byte(mkPass), w.read(path), func(*software.EncryptionKey) error { return nil })
	if err != nil {
		w.t.Fatalf("%s: %v", path, err)
	}
	return k
}

// mkMade holds the bundle to a whole make: the record lists the backup and the two files of the trust set, the certificate holds the subkey of the
// backup, and nothing is due.
func (w *cgW) mkMade(what string, done *ceremony.Done) string {
	w.t.Helper()
	if done == nil || len(done.Artifacts) != 3 || !strings.HasPrefix(done.Artifacts[0].Path, mkDir+"/") {
		w.t.Fatalf("%s: %+v", what, done)
	}
	path := done.Artifacts[0].Path
	k := w.mkOpen(path)
	defer k.Wipe()
	found := false
	for _, s := range cgSubkeysOf(w.t, w.state().Certificate) {
		if s.Fingerprint == k.Fingerprint {
			found = s.Bound && !s.Revoked && s.Flags == 0x0C
		}
	}
	if !found {
		w.t.Errorf("%s: the certificate does not hold the encryption subkey %s", what, k.Fingerprint)
	}
	w.clean(what)
	if f := w.suFind(); f.MakesEncryptionKey() {
		w.t.Errorf("%s: the key is due again", what)
	}
	return path
}

// mkStoppedRun runs a make whose console fails once the run has said what it checked, so that it stops with its backup written and no record.
func (w *cgW) mkStoppedRun() *ceremony.PlanOut {
	w.t.Helper()
	w.lineHook = func() error {
		if strings.Contains(w.console.String(), "checked: ") {
			return errors.New("test: the console is gone")
		}
		return nil
	}
	p, done, err := w.mkRun(mkPerson())
	if done != nil {
		w.t.Fatalf("the run completed: %+v", done)
	}
	suStopped(w.t, "stopped", err, ceremony.StepTranscript, "ritueel close "+p.Name)
	w.lineHook = nil
	return p
}

// mkClose closes the stopped ceremony and returns what close said and the files that the closing record lists.
func (w *cgW) mkClose(name string) (said string, listed []string) {
	w.t.Helper()
	said, err := w.suCloseRun(name)
	if err != nil {
		w.t.Fatalf("close %s: %v\n%s", name, err, said)
	}
	w.clean("after the close")
	ents, err := os.ReadDir(filepath.Join(w.dir(), "history"))
	if err != nil {
		w.t.Fatal(err)
	}
	newest := ""
	for _, e := range ents {
		if strings.Contains(e.Name(), "-close-") {
			newest = max(newest, e.Name())
		}
	}
	for _, a := range w.record(newest).Artifacts {
		listed = append(listed, a.Path)
	}
	w.now = w.now.Add(time.Hour)
	w.console.Reset()
	return said, listed
}

func TestAMakeKeyRunStoppedAfterTheBackupIsClosedWithIt(t *testing.T) {
	w := mkNew(t)
	p := w.mkStoppedRun()
	backups := w.mkBackups()
	if len(backups) != 1 {
		t.Fatalf("backups %v", backups)
	}
	said, listed := w.mkClose(p.Name)
	if !slices.Equal(listed, backups) {
		t.Errorf("the closing record lists %v", listed)
	}
	for _, word := range []string{
		"the closing record lists the backup of the encryption key:", backups[0], "raise encryption_generation", "no card has that key",
		"the binding that it made, if it made one, is inside the backup", "the next apply makes no new key",
	} {
		if !strings.Contains(said, word) {
			t.Errorf("close does not say %q:\n%s", word, said)
		}
	}
}

func TestAMakeKeyRunFinishesAStoppedOne(t *testing.T) {
	w := mkNew(t)
	first := w.mkStoppedRun()
	path := w.mkBackups()[0]
	sealed := string(w.read(path))
	w.mkClose(first.Name)
	a := &mkAsk{olds: []string{mkBadPass, mkPass}}
	p, done, err := w.mkRun(a)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.mkMade("the finish", done); got != path || string(w.read(path)) != sealed || len(w.mkBackups()) != 1 {
		t.Errorf("the backup is %s of %v", got, w.mkBackups())
	}
	if p.EncryptionKey.Finishes == nil || !slices.Equal(a.calls, []string{"old", "old"}) || !strings.Contains(w.console.String(), "did not open the backup") {
		t.Errorf("finishes %+v, asked %v", p.EncryptionKey.Finishes, a.calls)
	}
}

func TestAMakeKeyRunThatCannotOpenTheBackupWritesNothing(t *testing.T) {
	w := mkNew(t)
	w.mkWant(2)
	w.mkClose(w.mkStoppedRun().Name)
	a := &mkAsk{olds: []string{mkBadPass}}
	p, done, err := w.mkRun(a)
	var back *ceremony.BackendError
	if done != nil || !errors.As(err, &back) || !slices.Equal(back.Reasons, []string{ceremony.ReasonWrongPassphrase}) ||
		!strings.Contains(err.Error(), "raise encryption_generation") || len(a.calls) != 3 {
		t.Errorf("%v, asked %v", err, a.calls)
	}
	if w.exists("history/" + p.Name + "/plan.json") {
		t.Error("something was written")
	}
	w.clean("after the refusal")
}

// Whoever can write the bundle can put a backup and a record there: what it holds is held to the key before anything is signed.
func TestAMakeKeyRunRefusesTheBackupOfAnotherPrimary(t *testing.T) {
	w := mkNew(t)
	first := w.mkStoppedRun()
	path := w.mkBackups()[0]
	k := w.mkOpen(path)
	defer k.Wipe()
	spec := aoSpec(exporttest.Identity{Name: "Someone Else", Email: "else@example.org"})
	spec.Algorithm = exporttest.Ed25519
	other := exporttest.Make(t, spec)
	if other.Fingerprint == w.state().Fingerprint {
		t.Fatal("the other key is the key of the bundle")
	}
	foreign, err := openpgp.ReadForeignKey(other.File)
	if err != nil {
		t.Fatal(err)
	}
	// the other key gets the same subkey, so that the block for GnuPG is a whole one of that primary
	secret, err := foreign.OpenSecret(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe()
	issuer, err := openpgp.NewAdoptedIssuer(foreign, secret.Signer())
	if err != nil {
		t.Fatal(err)
	}
	sub, err := openpgp.NewEncryptionSubkey(k.SecretKey.Value(), k.Created)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := openpgp.BindAdoptedEncryptionSubkey(rand.Reader, issuer, sub, w.now)
	if err != nil {
		t.Fatal(err)
	}
	held, err := openpgp.ParseHeldDigest(files.Digest(foreign.Certificate()))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := openpgp.MergeBindings(foreign.Certificate(), held, binding)
	if err != nil {
		t.Fatal(err)
	}
	if held, err = openpgp.ParseHeldDigest(files.Digest(cert)); err != nil {
		t.Fatal(err)
	}
	block, err := openpgp.EncryptionSecretBlock(cert, held, k.SecretKey.Value())
	if err != nil {
		t.Fatal(err)
	}
	forged := &software.EncryptionKey{
		Primary: other.Fingerprint, Fingerprint: k.Fingerprint, Created: k.Created, Generation: k.Generation, Ceremony: k.Ceremony,
		SecretKey: software.NewKeySecret(bytes.Clone(k.SecretKey.Value())), OpenPGP: software.NewKeySecret(block),
	}
	data, err := software.SealEncryptionKey([]byte(mkPass), forged)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(w.dir(), filepath.FromSlash(path))); err != nil {
		t.Fatal(err)
	}
	planted := files.EncryptionKeyPath(k.Fingerprint, files.Digest(data))
	w.write(planted, string(data))
	if _, listed := w.mkClose(first.Name); !slices.Equal(listed, []string{planted}) {
		t.Fatalf("the closing record lists %v", listed)
	}
	p, done, err := w.mkRun(mkPerson())
	cgRefused(t, "another primary", err, ceremony.ReasonBackupWrong)
	if done != nil || w.exists("history/"+p.Name+"/plan.json") {
		t.Error("something was written or signed")
	}
}

// The backup can go or change after the plan was made again and before the run reads it.
func TestAMakeKeyRunRefusesABackupThatChangedSinceThePlan(t *testing.T) {
	// reads runs a finish, calls at before the n-th read of the backup, and returns the reads that came before the question for its passphrase
	reads := func(t *testing.T, n int, at func(full string)) (int, *mkAsk, *ceremony.Done, error) {
		w := mkNew(t)
		w.mkClose(w.mkStoppedRun().Name)
		path := w.mkBackups()[0]
		a := &mkAsk{olds: []string{mkPass}}
		w.mkRider(a, nil)
		p, found := w.mkPlan()
		seen, before := 0, 0
		w.fsst.onAny = func(kind, desc string) {
			if kind != "read" || !strings.HasSuffix(desc, path) {
				return
			}
			seen++
			if len(a.calls) == 0 {
				before = seen
			}
			if seen == n {
				at(filepath.Join(w.dir(), filepath.FromSlash(path)))
			}
		}
		done, err := w.run(p, found)
		return before, a, done, err
	}
	last, _, _, err := reads(t, 0, nil)
	if err != nil || last == 0 {
		t.Fatalf("%d reads, %v", last, err)
	}
	for reason, at := range map[string]func(full string){
		ceremony.ReasonBackupMissing: func(full string) { cdRemove(t, full) },
		ceremony.ReasonBackupWrong:   func(full string) { cdFlip(t, full) },
	} {
		t.Run(reason, func(t *testing.T) {
			_, a, done, err := reads(t, last, at)
			cgRefused(t, reason, err, reason)
			if done != nil || len(a.calls) != 0 {
				t.Errorf("asked %v", a.calls)
			}
		})
	}
}

func TestAMakeKeyRunClosedWhileFinishingListsNoBackupAgain(t *testing.T) {
	w := mkNew(t)
	w.mkClose(w.mkStoppedRun().Name)
	path := w.mkBackups()[0]
	p := w.mkStoppedRun()
	if len(w.mkBackups()) != 1 {
		t.Errorf("backups %v", w.mkBackups())
	}
	said, listed := w.mkClose(p.Name)
	if len(listed) != 0 || !strings.Contains(said, "the stopped run was finishing the backup "+path) {
		t.Errorf("listed %v:\n%s", listed, said)
	}
	_, done, err := w.mkRun(mkPerson())
	if err != nil {
		t.Fatal(err)
	}
	if got := w.mkMade("the third run", done); got != path {
		t.Errorf("the backup is %s", got)
	}
}

func TestAMakeKeyRunWhoseBackupDoesNotReadBackWritesNothingPublic(t *testing.T) {
	w := mkNew(t)
	w.fsst.flip, w.fsst.flipAt = mkDir+"/", 1
	p, done, err := w.mkRun(mkPerson())
	suStopped(t, "changed", err, ceremony.StepReadBack, "do not fit its name", "delete that file, then close", "ritueel close "+p.Name, "with a new key")
	if done != nil || w.exists("history/"+p.Name+"/record.json") || len(w.sets()) != 1 {
		t.Errorf("sets %v", w.sets())
	}
	w.fsst.flip = ""
	// the file on the disk is damaged now: close cannot list it
	path := w.mkBackups()[0]
	w.write(path, "other bytes\n")
	if _, err := w.suCloseRun(p.Name); err == nil || !strings.Contains(err.Error(), "does not fit its name") {
		t.Errorf("close: %v", err)
	}
	if err := os.Remove(filepath.Join(w.dir(), filepath.FromSlash(path))); err != nil {
		t.Fatal(err)
	}
	if said, listed := w.mkClose(p.Name); len(listed) != 0 || !strings.Contains(said, "no backup of this make stands") {
		t.Errorf("listed %v:\n%s", listed, said)
	}
}

func TestAMakeKeyRunClosedWithTwoBackupsListsNone(t *testing.T) {
	w := mkNew(t)
	p := w.mkStoppedRun()
	other := []byte("another file\n")
	planted := files.EncryptionKeyPath(strings.Repeat("ab", 20), files.Digest(other))
	w.write(planted, string(other))
	_, err := w.suCloseRun(p.Name)
	cgRefused(t, "two backups", err, ceremony.ReasonHistory)
	if err != nil && (!strings.Contains(err.Error(), planted) || !strings.Contains(err.Error(), "close lists none")) {
		t.Errorf("%v", err)
	}
}

// A run that another command closes writes neither the backup nor the trust set after that.
func TestAMakeKeyRunThatIsClosedMeanwhileWritesNoMore(t *testing.T) {
	for name, c := range map[string]struct {
		step    string
		backups int
	}{"before the backup": {ceremony.StepSeal, 0}, "before the trust set": {ceremony.StepArtifacts, 1}} {
		t.Run(name, func(t *testing.T) {
			w := mkNew(t)
			w.mkRider(mkPerson(), nil)
			p, found := w.mkPlan()
			closed := false
			closeOnce := func() {
				closed = true
				if said, err := w.suCloseRun(p.Name); err != nil {
					t.Errorf("close: %v\n%s", err, said)
				}
			}
			if c.backups == 0 {
				w.fsst.onAny = func(string, string) {
					if !closed && w.exists("history/"+p.Name+"/signatures.jsonl") && len(w.read("history/"+p.Name+"/signatures.jsonl")) > 0 {
						closeOnce()
					}
				}
			} else {
				w.lineHook = func() error {
					if !closed && strings.Contains(w.console.String(), "checked: ") {
						closeOnce()
					}
					return nil
				}
			}
			done, err := w.run(p, found)
			suStopped(t, name, err, c.step, "another command may have changed the bundle")
			w.fsst.onAny, w.lineHook = nil, nil
			if done != nil || !closed || len(w.mkBackups()) != c.backups || len(w.sets()) != 1 {
				t.Errorf("closed %v, backups %v, sets %v", closed, w.mkBackups(), w.sets())
			}
			w.clean(name)
		})
	}
}

// mkRand is a source that gives the same bytes each time, so that a test knows the secret key of a run.
type mkRand struct{}

func (mkRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(0x5A + i%7)
	}
	return len(p), nil
}

func TestAMakeKeyRunShowsAndStoresNoSecret(t *testing.T) {
	scalar, err := openpgp.GenerateEncryptionScalar(mkRand{})
	if err != nil {
		t.Fatal(err)
	}
	reversed := slices.Clone(scalar)
	slices.Reverse(reversed)
	secrets := []string{mkPass, mgNewPass, "PRIVATE KEY BLOCK"}
	for _, b := range [][]byte{scalar, reversed} {
		secrets = append(secrets, string(b), hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b)), base64.StdEncoding.EncodeToString(b), fmt.Sprintf("%v", b))
	}
	run := func(w *cgW, a *mkAsk) (*ceremony.Done, error) {
		w.mkRider(a, func(in *ceremony.RunIn) { in.Env.Rand = mkRand{} })
		p, found := w.mkPlan()
		return w.run(p, found)
	}
	w := mkNew(t)
	done, err := run(w, mkPerson())
	if err != nil {
		t.Fatal(err)
	}
	k := w.mkOpen(w.mkMade("a whole run", done))
	if !bytes.Equal(k.SecretKey.Value(), scalar) {
		t.Fatal("the secret key is not the one that the test searches for")
	}
	secrets = append(secrets, strings.Split(string(k.OpenPGP.Value()), "\n")[2])
	k.Wipe()
	w.suNoSecret(nil, secrets...)

	w = mkNew(t)
	w.lineHook = func() error {
		if strings.Contains(w.console.String(), "checked: ") {
			return errors.New("test: the console is gone")
		}
		return nil
	}
	_, err = run(w, mkPerson())
	w.suNoSecret(err, secrets...)
	w.lineHook = nil
	w.mkClose(w.mkNewest())
	_, err = run(w, &mkAsk{olds: []string{mkBadPass}})
	w.suNoSecret(err, secrets...)
}

// mkNewest is the name of the newest ceremony of an apply.
func (w *cgW) mkNewest() (newest string) {
	ents, err := os.ReadDir(filepath.Join(w.dir(), "history"))
	if err != nil {
		w.t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), "-apply") {
			newest = max(newest, e.Name())
		}
	}
	return newest
}

const mkSlices = 4

// mkCutWrites cuts one in mkSlices of the writes of a run of a make, settles each stop, and holds the bundle to one backup and a key that is made.
// finishing is true for the run that finishes a stopped make.
func mkCutWrites(t *testing.T, finishing bool, slice int) {
	world := func() *cgW {
		w := mkNew(t)
		if finishing {
			w.mkClose(w.mkStoppedRun().Name)
		}
		return w
	}
	base := world()
	if _, _, err := base.mkRun(mkPerson()); err != nil {
		t.Fatal(err)
	}
	var cuts []int
	writes := 0
	for _, op := range base.fsst.ops() {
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
	for i := slice; i < len(cuts); i += mkSlices {
		w := world()
		w.mkRider(mkPerson(), nil)
		p, found := w.mkPlan()
		w.fsst.kind, w.fsst.at, w.fsst.err = "write", cuts[i], errors.New("test: the write was cut")
		_, err := w.run(p, found)
		what := fmt.Sprintf("write %d, %s", cuts[i], w.fsst.fired)
		var stop *ceremony.StoppedError
		if w.fsst.fired == "" || err == nil {
			t.Fatalf("%s: %v", what, err)
		}
		w.suNoSecret(err, mkPass, mgNewPass)
		w.fsst.kind = ""
		if errors.As(err, &stop) && stop.Attempt {
			t.Logf("%s stopped at %s", what, stop.Step)
			if !strings.Contains(stop.Msg, "ritueel close "+p.Name) {
				t.Errorf("%s: no word of close: %s", what, stop.Msg)
			}
			w.mkClose(p.Name)
		}
		w.now = w.now.Add(time.Hour)
		if w.suFind().MakesEncryptionKey() {
			_, done, err := w.mkRun(mkPerson())
			if err != nil {
				t.Fatalf("%s: the next run: %v", what, err)
			}
			w.mkMade(what, done)
		}
		w.clean(what)
		if got := w.mkBackups(); len(got) != 1 {
			t.Errorf("%s: backups %v", what, got)
		}
		if t.Failed() {
			t.Fatalf("%s: %v", what, err)
		}
	}
}

func TestAMakeKeyRunStoppedAtEveryWrite1(t *testing.T) { mkCutWrites(t, false, 0) }
func TestAMakeKeyRunStoppedAtEveryWrite2(t *testing.T) { mkCutWrites(t, false, 1) }
func TestAMakeKeyRunStoppedAtEveryWrite3(t *testing.T) { mkCutWrites(t, false, 2) }
func TestAMakeKeyRunStoppedAtEveryWrite4(t *testing.T) { mkCutWrites(t, false, 3) }

func TestAMakeKeyRunStoppedAtEveryWriteOfAFinish1(t *testing.T) { mkCutWrites(t, true, 0) }
func TestAMakeKeyRunStoppedAtEveryWriteOfAFinish2(t *testing.T) { mkCutWrites(t, true, 1) }
func TestAMakeKeyRunStoppedAtEveryWriteOfAFinish3(t *testing.T) { mkCutWrites(t, true, 2) }
func TestAMakeKeyRunStoppedAtEveryWriteOfAFinish4(t *testing.T) { mkCutWrites(t, true, 3) }

func TestAMakeKeyRunMakesTheKeyAndItsBackup(t *testing.T) {
	w := mkNew(t)
	a := mkPerson()
	p, done, err := w.mkRun(a)
	if err != nil {
		t.Fatal(err)
	}
	path := w.mkMade("the first make", done)
	if !slices.Equal(a.calls, []string{"new"}) || w.asks != 1 {
		t.Errorf("asked %v, and the key file %d times", a.calls, w.asks)
	}
	if rec := w.record(p.Name); !rec.MakesEncryptionKey() || rec.TrustSequence != *p.Plan.TrustSequence {
		t.Errorf("record %+v", rec)
	}
	k := w.mkOpen(path)
	if k.Primary != w.state().Fingerprint || k.Generation != 1 || k.Ceremony != p.Name {
		t.Errorf("the backup is of %s, generation %d, ceremony %s", k.Primary, k.Generation, k.Ceremony)
	}
	k.Wipe()
	for _, word := range []string{"its backup is " + path, "do not import or publish the new certificate"} {
		if !strings.Contains(w.console.String(), word) {
			t.Errorf("not said: %s", word)
		}
	}
	// no card has the key yet, so no step brings the certificate to a program that encrypts to it
	if len(done.NextSteps) == 0 || slices.ContainsFunc(done.NextSteps, func(s ceremony.NextStep) bool {
		return s.Code == ceremony.NextImportCertificate || s.Code == ceremony.NextPublishOptional
	}) {
		t.Errorf("next steps %v", done.NextSteps)
	}
	// a higher generation makes a second key beside the first, and the backup of the first stays
	w.mkWant(2)
	w.now = w.now.Add(time.Hour)
	_, done, err = w.mkRun(mkPerson())
	if err != nil {
		t.Fatal(err)
	}
	w.mkMade("the second make", done)
	if got := w.mkBackups(); len(got) != 2 {
		t.Errorf("backups %v", got)
	}
}

func TestAMakeKeyRunExtendsAKeyThatEndsFirst(t *testing.T) {
	w := mkNew(t)
	w.now = cxBefore
	p, done, err := w.mkRun(mkPerson())
	if err != nil {
		t.Fatal(err)
	}
	w.mkMade("with an extension", done)
	if p.EncryptionKey.Extension == nil || len(p.BindSignatures) < 2 || done.Roots[0].NotAfter != p.EncryptionKey.Extension.End {
		t.Errorf("extension %+v, the key ends %s", p.EncryptionKey.Extension, done.Roots[0].NotAfter)
	}
}

func TestAMakeKeyRunIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	unwritten := func(t *testing.T, w *cgW, p *ceremony.PlanOut) {
		t.Helper()
		if w.exists("history/"+p.Name+"/plan.json") || w.exists("sealed") {
			t.Error("something was written")
		}
		w.clean("after the refusal")
	}
	t.Run("a descriptor", func(t *testing.T) {
		w := mkNew(t)
		a := mkPerson()
		w.mkRider(a, func(in *ceremony.RunIn) { in.PassphrasesAgain = false })
		p, found := w.mkPlan()
		done, err := w.run(p, found)
		var usage *ceremony.UsageError
		if done != nil || !errors.As(err, &usage) || !strings.Contains(err.Error(), "leave --passphrase-fd out") || w.asks != 0 || len(a.calls) != 0 {
			t.Errorf("%v", err)
		}
		unwritten(t, w, p)
	})
	for name, c := range map[string]struct{ pass, said string }{
		"an empty passphrase":            {"", "that passphrase is not accepted"},
		"the passphrase of the key file": {mgNewPass, "that is the passphrase of your key file"},
	} {
		t.Run(name, func(t *testing.T) {
			w := mkNew(t)
			a := &mkAsk{news: []string{c.pass}}
			p, done, err := w.mkRun(a)
			var back *ceremony.BackendError
			if done != nil || !errors.As(err, &back) || !strings.Contains(err.Error(), c.said) || len(a.calls) != 3 {
				t.Errorf("%v, asked %v", err, a.calls)
			}
			unwritten(t, w, p)
		})
	}
	t.Run("a second entry is taken", func(t *testing.T) {
		w := mkNew(t)
		_, done, err := w.mkRun(&mkAsk{news: []string{mgNewPass, mkPass}})
		if err != nil {
			t.Fatal(err)
		}
		w.mkMade("after a refused one", done)
	})
}
