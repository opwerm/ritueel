//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"errors"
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
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootlist"
)

// The tests of the whole run of a company's birth. The names start with cr.

// crunW is a company bundle, two simulated cards, a person and the folder outside the bundle.
type crunW struct {
	*ckW
	out string
	// signs fails at "open", "pin" or "touch" of the signatures with the key "serial purpose".
	signs map[string]string
	// opened are the keys that were opened for signatures.
	opened []string
}

func crunNew(t *testing.T, o ckOptions) *crunW {
	t.Helper()
	f := map[string]string{}
	if o.noRecovery {
		f["ritueel.yaml"] = strings.Replace(cbSettings, "backup_recovery: true\n", "", 1)
	}
	w := &crunW{ckW: &ckW{cpW: cpNew(t, cpOptions{files: f}), births: &mmkJournal{}, typed: "yes", spki: map[string]string{}, old: map[string]string{}},
		out: t.TempDir(), signs: map[string]string{}}
	if o.both {
		w.plugged["202"] = true
	}
	return w
}

type crunSignCard struct {
	*rootcard.Card
	w       *crunW
	at      string
	serial  string
	purpose string
}

func (c crunSignCard) Unlock(ctx context.Context, pin []byte) error {
	c.w.log = append(c.w.log, "sign-pin "+c.at)
	c.w.given[c.serial] = append(c.w.given[c.serial], pin)
	if c.w.signs[c.at] == "pin" {
		return errors.New("test: the card is gone")
	}
	if c.w.signs[c.at] == "touch" {
		c.w.cards[c.serial].NoTouch()
	}
	return c.Card.Unlock(ctx, pin)
}

func (w *crunW) signKey(_ context.Context, serial uint32, _ int, purpose string) (ceremony.MainKeySignCard, error) {
	s := strconv.FormatUint(uint64(serial), 10)
	at := s + " " + purpose
	w.opened = append(w.opened, at)
	if !w.plugged[s] || w.signs[at] == "open" {
		return nil, rootcard.ErrNoCard
	}
	o := w.cards[s].Options(rootcard.JobSign)
	o.Purpose = purpose
	c, err := rootcard.Open(context.Background(), o)
	if err != nil {
		return nil, err
	}
	w.t.Cleanup(func() { _ = c.Close() })
	return crunSignCard{Card: c, w: w, at: at, serial: s, purpose: purpose}, nil
}

// run is a direct apply of the plan that the bundle asks for at the time now; fsys is in the place of the bundle when it is not nil.
func (w *crunW) run(now time.Time, fsys func(fsx.FS) fsx.FS) (*ceremony.Done, error) {
	w.t.Helper()
	env := aoClockEnv()
	env.Now = func() time.Time { return now }
	found, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(w.t, w.dir), Now: env.Now})
	if err != nil {
		return nil, err
	}
	plan, err := ceremony.MakeCompanyPlan(found, env)
	if err != nil {
		return nil, err
	}
	w.plan = plan
	var out bytes.Buffer
	env.Out = ceremony.NewConsole(&w.console, &out)
	in := w.input()
	dir := pfOpen(w.t, w.dir)
	if fsys != nil {
		dir = fsys(dir)
	}
	writer := &fsx.Writer{FS: dir}
	w.t.Cleanup(func() { _ = writer.Close() })
	return ceremony.Run(w.ctx, ceremony.RunIn{Writer: writer, Env: env, Plan: plan, Wanted: found.Wanted, BundleDir: w.dir,
		Confirm: ceremony.Confirm{Flag: true, Digest: plan.SHA256},
		Company: ceremony.CompanyRunIn{Prompts: w, Management: in.Management, Open: in.Open, Sign: in.Sign, Birth: w.openBirth,
			SignKey: w.signKey, RevocationDir: w.out}})
}

// names are the files under the folder, relative to it, without temporary files.
func crunNames(t *testing.T, root string, under ...string) (out []string) {
	t.Helper()
	for _, u := range under {
		_ = filepath.WalkDir(filepath.Join(root, u), func(p string, e os.DirEntry, err error) error {
			if err == nil && !e.IsDir() && !fsx.HasTempPrefix(e.Name()) {
				rel, _ := filepath.Rel(root, p)
				out = append(out, filepath.ToSlash(rel))
			}
			return nil
		})
	}
	return out
}

// noSecretAnywhere holds that no secret is in the console, the error or a file of the bundle.
func (w *crunW) noSecretAnywhere(err error) {
	w.t.Helper()
	w.noSecret(err)
	for _, name := range crunNames(w.t, w.dir, "history", "roots", "trust") {
		data, _ := os.ReadFile(filepath.Join(w.dir, name))
		for _, s := range []string{caHand, cpPassA, cpPassB, cpPINA, cpPINB, w.puks[0], w.puks[1], cpKeys[0], cpKeys[1]} {
			if bytes.Contains(data, []byte(s)) {
				w.t.Errorf("a secret is in %s", name)
			}
		}
	}
}

// wipedAll holds that every PIN and management key that a card got is wiped.
func (w *crunW) wipedAll() {
	w.t.Helper()
	for serial, given := range w.given {
		for n, g := range given {
			if strings.Trim(string(g), "\x00") != "" {
				w.t.Errorf("secret %d of the card %s is not wiped", n, serial)
			}
		}
	}
}

// complete holds what a birth that ended owes: a clean history, the trust set that a host takes and the files outside.
func (w *crunW) complete(done *ceremony.Done, records int) {
	w.t.Helper()
	rep, err := history.Check(context.Background(), pfOpen(w.t, w.dir))
	if err != nil || !rep.Clean() || rep.Records != records {
		w.t.Fatalf("history: %v %+v", err, rep)
	}
	var pins []string
	for _, r := range done.Roots {
		pins = append(pins, r.X509SPKISHA256)
	}
	trust, err := rootlist.PinTrust(pins)
	if err != nil {
		w.t.Fatal(err)
	}
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(w.dir, done.TrustSet, name))
		if err != nil {
			w.t.Fatal(err)
		}
		return data
	}
	if v := rootlist.Verify(rootlist.Signed{JSON: read("root-list.json"), JWS: read("root-list.jws")}, trust, w.plan.Time); !v.Accepted {
		w.t.Errorf("a host refuses the list: check %d, %s", v.Check, v.Reason)
	}
}

func TestCompanyRunBearsTheRoot(t *testing.T) {
	for name, o := range map[string]ckOptions{"one port": {}, "both plugged in": {both: true}, "no recovery key": {noRecovery: true}} {
		t.Run(name, func(t *testing.T) {
			w := crunNew(t, o)
			done, err := w.run(aoClock, nil)
			if err != nil {
				t.Fatalf("%v\n%s", err, w.console.String())
			}
			w.complete(done, 1)
			touches := 27
			if o.noRecovery {
				touches = 21
			}
			// the two proofs of the management keys are announced in other words
			var said []string
			for _, l := range strings.Split(w.console.String(), "\n") {
				if strings.HasPrefix(l, "touch ") {
					said = append(said, strings.SplitN(l, ":", 2)[0])
				}
			}
			for n, s := range said {
				if want := "touch " + strconv.Itoa(n+3) + " of " + strconv.Itoa(touches); s != want {
					t.Errorf("%q, want %q", s, want)
				}
			}
			if w.plan.Touches != int64(touches) || len(said) != touches-2 {
				t.Errorf("%d touches said of %d, the plan has %d", len(said), touches, w.plan.Touches)
			}
			swaps := 3
			if o.both {
				swaps = 0
			}
			if len(w.swaps) != swaps {
				t.Errorf("swaps %+v", w.swaps)
			}
			if want := []string{"101 openpgp-primary", "101 x509-root", "202 openpgp-primary", "202 x509-root"}; !slices.Equal(w.opened, want) {
				t.Errorf("opened %q", w.opened)
			}
			if got := crunNames(t, w.out, "."); len(got) != 6 {
				t.Errorf("outside %q", got)
			}
			for _, f := range crunNames(t, w.out, ".") {
				data, _ := os.ReadFile(filepath.Join(w.out, f))
				if !strings.Contains(w.console.String(), files.Digest(data)+"  "+f) {
					t.Errorf("no digest of %s", f)
				}
			}
			sealed := 0
			for _, a := range done.Artifacts {
				if strings.HasPrefix(a.Path, "sealed/") {
					sealed++
				}
			}
			if sealed != 2 || done.Records != 1 || len(done.Roots) != 2 {
				t.Errorf("%d sealed, %+v", sealed, done)
			}
			w.noSecretAnywhere(nil)
			w.wipedAll()
		})
	}
}

// stopped holds the words of a stop to what really stands on the disk.
func (w *crunW) stoppedWords(err error) string {
	w.t.Helper()
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) {
		w.t.Fatalf("no stop: %v", err)
	}
	words := stop.Error()
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(w.dir, "history", w.plan.Name, name))
		return err == nil
	}
	if exists(files.AttemptFile) != stop.Attempt && !exists(files.RecordFile) {
		w.t.Errorf("attempt %v: %s", stop.Attempt, words)
	}
	if !exists(files.RecordFile) {
		for _, f := range crunNames(w.t, w.dir, "sealed/cards") {
			if !strings.Contains(words, f) {
				w.t.Errorf("%s stands and is not named: %s", f, words)
			}
		}
		if len(crunNames(w.t, w.dir, "roots", "trust")) > 0 && !strings.Contains(words, "files under roots/ and trust/ may stand") {
			w.t.Errorf("bundle files stand: %s", words)
		}
	}
	for _, f := range crunNames(w.t, w.out, ".") {
		if !strings.Contains(words, f) {
			w.t.Errorf("%s stands outside and is not named: %s", f, words)
		}
	}
	for _, at := range w.held() {
		serial, slot, _ := strings.Cut(at, "/")
		if !strings.Contains(words, "slot "+slot+" of the card root-") || !strings.Contains(words, "serial "+serial) {
			w.t.Errorf("%s holds a key and is not named: %s", at, words)
		}
	}
	w.noSecretAnywhere(err)
	w.wipedAll()
	return words
}

func TestCompanyRunSaysWhatStandsAfterAStop(t *testing.T) {
	sign := func(at, how string) func(w *crunW) { return func(w *crunW) { w.signs[at] = how } }
	call := func(name string) func(w *crunW) {
		return func(w *crunW) {
			w.before = func(c string) error {
				if c == name {
					return errors.New("test: the card is gone")
				}
				return nil
			}
		}
	}
	for name, c := range map[string]struct {
		set   func(w *crunW)
		words []string
	}{
		"the first placeholder": {call("202/86 placeholder"), []string{"stopped at birth", "do not close it with this version"}},
		"a key":                 {call("101/87 make"), []string{"may exist in slot 87 of the card root-a", "do not close it with this version"}},
		"the recovery proof":    {call("101/89 agree"), []string{"exists in slot 89 of the card root-a", "do not close it with this version"}},
		"the fingerprints":      {func(w *crunW) { w.typed = "no" }, []string{"stopped at fingerprints", "nothing was signed"}},
		"the first open":        {sign("101 openpgp-primary", "open"), []string{"stopped at sign", "exists in slot 86 of the card root-b"}},
		"a PIN":                 {sign("101 x509-root", "pin"), []string{"3 signatures were made", "are lost with this run"}},
		"a touch":               {sign("202 x509-root", "touch"), []string{"8 signatures were made", "signature 9 may have been made"}},
		"a slot that changed during the signatures": {func(w *crunW) {
			w.state = func(call string, s *rootcard.State) {
				if len(w.opened) > 0 && strings.HasPrefix(call, "101/") {
					for i := range s.Slots {
						if s.Slots[i].Slot == "88" {
							s.Slots[i].Key = rootcard.Yes
						}
					}
				}
			}
		}, []string{"stopped at sign", "slot 88 of the root card root-a, serial 101, changed during the signatures", "5 signatures were made"}},
		"the folder outside is gone": {func(w *crunW) {
			w.before = func(c string) error {
				if c == "101/89 agree" {
					if err := os.RemoveAll(w.out); err != nil {
						w.t.Fatal(err)
					}
				}
				return nil
			}
		}, []string{"stopped at revocation-files", "11 signatures were made", "this birth cannot be finished"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := crunNew(t, ckOptions{})
			c.set(w)
			done, err := w.run(aoClock, nil)
			if done != nil || err == nil {
				t.Fatalf("no stop: %v", err)
			}
			words := w.stoppedWords(err)
			for _, want := range c.words {
				if !strings.Contains(words, want) {
					t.Errorf("not said: %q in %s", want, words)
				}
			}
		})
	}
}

// A failed write at the first write of each kind of file: the attempt, a journal, the sealing, the bundle, the transcript and the record.
func TestCompanyRunStopsAtAFailedWrite(t *testing.T) {
	o := ckOptions{noRecovery: true, both: true}
	dry := &qsFSState{kind: "write", err: errors.New("test: the disk is gone")}
	if _, err := crunNew(t, o).run(aoClock, func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }); err != nil {
		t.Fatal(err)
	}
	var writes []string
	for _, op := range dry.ops() {
		if strings.HasPrefix(op, "write ") {
			writes = append(writes, op)
		}
	}
	for part, step := range map[string]string{"attempt.json": ceremony.StepAttempt, "births.jsonl": ceremony.StepAttempt,
		"sealed/cards": ceremony.StepSeal, "roots/B": ceremony.StepArtifacts, "trust/": ceremony.StepArtifacts,
		"transcript.txt": ceremony.StepTranscript, "record.json": ceremony.StepRecord} {
		t.Run(part, func(t *testing.T) {
			at := slices.IndexFunc(writes, func(op string) bool { return strings.Contains(op, part) })
			w := crunNew(t, o)
			st := &qsFSState{kind: "write", at: at + 1, err: errors.New("test: the disk is gone")}
			_, err := w.run(aoClock, func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} })
			var stop *ceremony.StoppedError
			if at < 0 || !errors.As(err, &stop) || stop.Step != step {
				t.Fatalf("write %d (%s): %v\n%q", at+1, st.fired, err, writes)
			}
			w.stoppedWords(err)
		})
	}
}

// A birth that stopped after its keys, closed: the next run deletes the half-born keys and bears the root.
func TestCompanyRunDeletesHalfBornKeys(t *testing.T) {
	w := crunNew(t, ckOptions{})
	w.signs["101 openpgp-primary"] = "open"
	if _, err := w.run(aoClock, nil); err == nil {
		t.Fatal("no stop")
	}
	stopped := w.plan
	// close does not list the sealed files of a company's birth yet, so the check of the history refuses them; the test takes them away
	for _, f := range cpSealedFiles(t, w.dir) {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	cbClose(t, w.dir, stopped)
	var left []personalstate.HalfBornSlot
	lines, _, err := fsx.ReadJournal(pfOpen(t, w.dir), "history/"+stopped.Name+"/"+files.BirthsFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range lines {
		l, err := files.ReadBirthLine(raw)
		if err != nil {
			t.Fatal(err)
		}
		if serial, slot, _ := strings.Cut(l.Place, "/"); l.Purpose != files.PurposeRecoveryProven {
			left = append(left, personalstate.HalfBornSlot{Serial: serial, Slot: slot, Card: map[string]string{"101": "root-a", "202": "root-b"}[serial],
				Ceremony: stopped.Name, Label: l.Label, PublicKeySHA256: l.PublicKeySHA256})
		}
	}
	t.Cleanup(ceremony.SetCompanyLeftBy(func(*files.Closes) []personalstate.HalfBornSlot { return left }))
	delete(w.signs, "101 openpgp-primary")
	w.console.Reset()
	done, err := w.run(aoClock.Add(2*time.Hour), nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	// the stopped birth, its close and this birth
	w.complete(done, 2)
	// six deletes are added to the 27, and the six placeholders that stand take six away
	if len(left) != 6 || len(w.asked) != 6 || w.plan.Touches != 33 || !strings.Contains(w.console.String(), "touch 27 of 27:") {
		t.Errorf("%d left, %d asked, %d touches", len(left), len(w.asked), w.plan.Touches)
	}
}

// The folder outside the bundle must be one that holds no file of an earlier birth.
func TestCompanyRunRefusesAnOutsideFolderWithAFile(t *testing.T) {
	for _, name := range []string{strings.Repeat("a", 64) + ".removal.jws", strings.Repeat("b", 40) + ".compromised.asc"} {
		w := crunNew(t, ckOptions{})
		if err := os.WriteFile(filepath.Join(w.out, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		done, err := w.run(aoClock, nil)
		var r *ceremony.BackendError
		if done != nil || !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonRevocationExists}) || len(w.log) != 0 {
			t.Errorf("%s: %v, %q", name, err, w.log)
		}
	}
}
