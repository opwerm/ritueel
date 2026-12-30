//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/recoverypair"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/wanted"
)

// touches holds that the announced touches are the numbers 1 to total, without a gap or a repeat, and that the first two are the proofs of
// the management keys. After a closed birth bound is the number of the plan, which the two proofs can only say as "at most".
func (w *crunW) touches(total int, bound ...int) {
	w.t.Helper()
	var said []string
	for _, l := range strings.Split(w.console.String(), "\n") {
		if strings.HasPrefix(l, "touch ") {
			said = append(said, l)
		}
	}
	for n, l := range said {
		of := strconv.Itoa(total)
		if n < 2 && len(bound) > 0 {
			of = "at most " + strconv.Itoa(bound[0])
		}
		if want := "touch " + strconv.Itoa(n+1) + " of " + of + ": touch the "; !strings.HasPrefix(l, want) {
			w.t.Errorf("%q, want %q", l, want)
		}
		if proof := strings.HasSuffix(l, "to check its management key"); proof != (n < 2) {
			w.t.Errorf("touch %d: %q", n+1, l)
		}
	}
	if len(said) != total {
		w.t.Errorf("%d touches said of %d", len(said), total)
	}
}

// An apply of a saved plan over the attempt of a stopped birth says the plain way: close it, whatever its run left.
func TestCrunAnOpenBirthIsSaidToCloseWhateverItLeft(t *testing.T) {
	w := crunNew(t, ckOptions{})
	w.typed = "no"
	if _, err := w.run(aoClock, nil); err == nil {
		t.Fatal("the run did not stop")
	}
	env := aoClockEnv()
	_, err := w.apply(env, w.plan, nil, true, nil)
	var r *ceremony.RefusedError
	const way = "until it is closed with ritueel close, the name of that folder and --reason, and the closing record lists what the stopped run left; nothing was written"
	if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonUnfinishedCeremony}) || !strings.HasSuffix(r.Msg, way) ||
		!strings.Contains(r.Msg, "history/"+w.plan.Name) {
		t.Errorf("%v", err)
	}
}

// The tests of the whole run of a company's birth. The names start with cr.

// crunW is a company bundle, two simulated cards, a person and the folder outside the bundle.
type crunW struct {
	*ckW
	out string
	// signs fails at "open", "pin" or "touch" of the signatures with the key "serial purpose".
	signs map[string]string
	// opened are the keys that were opened for signatures.
	opened []string
	// onAny runs at every call of the run on the bundle.
	onAny func(kind, desc string)
	// onTouch runs while a signature waits for its touch, with the number of that signature.
	onTouch func(n int)
	touched int
	// paper is the person at the screen of the papers, and stdout what the run printed there.
	paper  *cpaper
	stdout bytes.Buffer
	// file is the closed file of a pair in software that the run is given to take over, or nil.
	file []byte
	// events hears the run, or is nil.
	events func(ceremony.Event)
}

func (c crunSignCard) Signer(ctx context.Context, spki []byte, touch func()) (crypto.Signer, error) {
	return c.Card.Signer(ctx, spki, func() {
		touch()
		c.w.touched++
		if c.w.onTouch != nil {
			c.w.onTouch(c.w.touched)
		}
	})
}

func crunNew(t *testing.T, o ckOptions) *crunW {
	t.Helper()
	f := map[string]string{}
	if o.noRecovery {
		f["ritueel.yaml"] = strings.Replace(cbSettings, "backup_recovery: true\n", "", 1)
	}
	w := &crunW{ckW: &ckW{cpW: cpNew(t, cpOptions{files: f}), births: &mmkJournal{}, typed: "yes", spki: map[string]string{}, old: map[string]string{}},
		out: t.TempDir(), signs: map[string]string{}, paper: &cpaper{sheets: map[string][]string{}}}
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
	return w.apply(env, plan, found.Wanted, false, fsys)
}

// apply runs the plan, a saved one when saved is true.
func (w *crunW) apply(env ceremony.Env, plan *ceremony.PlanOut, used []wanted.File, saved bool, fsys func(fsx.FS) fsx.FS) (*ceremony.Done, error) {
	w.t.Helper()
	w.plan = plan
	env.Out = ceremony.NewConsole(&w.console, &w.stdout)
	in := w.input()
	dir := pfOpen(w.t, w.dir)
	if fsys != nil {
		dir = fsys(dir)
	}
	writer := &fsx.Writer{FS: dir}
	w.t.Cleanup(func() { _ = writer.Close() })
	return ceremony.Run(w.ctx, ceremony.RunIn{Writer: writer, Env: env, Plan: plan, Wanted: used, Saved: saved, BundleDir: w.dir,
		Confirm: ceremony.Confirm{Flag: true, Digest: plan.SHA256}, Events: w.events,
		Company: ceremony.CompanyRunIn{Prompts: w, Management: in.Management, Open: in.Open, Sign: in.Sign, Birth: w.openBirth,
			SignKey: w.signKey, RevocationDir: w.out, SoftwareFile: w.file, SoftwareName: files.SoftwarePairFile}})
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
	for _, name := range crunNames(w.t, w.dir, "history", "recovery", "roots", "trust") {
		data, _ := os.ReadFile(filepath.Join(w.dir, name))
		for _, s := range []string{caHand, cpPassA, cpPassB, cpPassS, cpPINA, cpPINB, w.puks[0], w.puks[1], cpKeys[0], cpKeys[1]} {
			if bytes.Contains(data, []byte(s)) {
				w.t.Errorf("a secret is in %s", name)
			}
		}
	}
}

// softwareBorn holds the two files of the pair in software to each other: the file outside opens with its passphrase,
// against the public halves that the bundle keeps, and its pair opens its own test file.
func (w *crunW) softwareBorn() {
	w.t.Helper()
	file, err := os.ReadFile(filepath.Join(w.out, files.SoftwarePairFile))
	if err != nil {
		w.t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(w.dir, files.SoftwarePairPath("A")))
	if err != nil {
		w.t.Fatal(err)
	}
	record, err := recoverypair.ParsePair(data)
	if err != nil {
		w.t.Fatal(err)
	}
	pair, err := recoverypair.OpenSoftware([]byte(cpPassS), file, record)
	if err != nil {
		w.t.Fatal(err)
	}
	defer pair.Wipe()
	if err := pair.Test(); err != nil {
		w.t.Error(err)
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
			// one born bundle serves the refusals of its checks too
			var refusals func() map[string]error
			if o.both {
				table, restore := ceremony.CaptureCompanyBundle()
				t.Cleanup(restore)
				refusals = table
			}
			done, err := w.run(aoClock, nil)
			if err != nil {
				t.Fatalf("%v\n%s", err, w.console.String())
			}
			w.complete(done, 1)
			touches := 27
			if o.noRecovery {
				touches = 21
			}
			w.touches(touches)
			if w.plan.Touches != int64(touches) {
				t.Errorf("the plan has %d touches", w.plan.Touches)
			}
			if refusals != nil {
				got := refusals()
				for change, words := range map[string]string{
					"nothing":                     "",
					"self-signature":              "self-signature of the primary",
					"certificate":                 "the certificate of",
					"removal":                     "the removal authorisation of",
					"list":                        "the root list is not signed",
					"attestation of another key":  "is not of its key and its card",
					"attestation of another card": "is not of its key and its card",
					"no evidence":                 "is not of its key and its card",
					"no evidence of the first":    "was not read",
					"a recovery file without its attestation":  "are not whole",
					"an attestation without its recovery file": "are not whole",
				} {
					err, tried := got[change]
					if !tried || (words == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), words) {
						t.Errorf("%s: %v", change, err)
					}
				}
				if len(got) != 11 {
					t.Errorf("%d changes", len(got))
				}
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
			outside := 7
			if o.noRecovery {
				outside = 6
				if asked := slices.Contains(w.log, "new software"); asked || slices.ContainsFunc(crunNames(t, w.dir, "roots"), func(f string) bool { return strings.Contains(f, "recovery") }) {
					t.Errorf("a birth without recovery keys has a pair in software: asked %v", asked)
				}
			}
			if got := crunNames(t, w.out, "."); len(got) != outside {
				t.Errorf("outside %q", got)
			}
			if !o.noRecovery {
				w.softwareBorn()
			}
			for _, f := range crunNames(t, w.out, ".") {
				data, _ := os.ReadFile(filepath.Join(w.out, f))
				script, _ := os.ReadFile(filepath.Join(w.dir, "history", w.plan.Name, files.TranscriptFile))
				if line := files.Digest(data) + "  " + f; !strings.Contains(w.console.String(), line) || !strings.Contains(string(script), line) {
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
	// a run that showed a paper says what to do with the sheets
	if said := strings.Contains(words, crunSheets); said != (w.paper.shown > 0 && !exists(files.RecordFile)) {
		w.t.Errorf("sheets said %v with %d papers shown: %s", said, w.paper.shown, words)
	}
	w.noPaper(err)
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
	// onDisk changes the bundle once, at the first call of the run after the file of the ceremony stands.
	onDisk := func(after string, change func(w *crunW)) func(w *crunW) {
		return func(w *crunW) {
			done := false
			w.onAny = func(string, string) {
				if _, err := os.Stat(filepath.Join(w.dir, "history", w.plan.Name, after)); err == nil && !done {
					done = true
					change(w)
				}
			}
		}
	}
	write := func(name, data string) func(w *crunW) {
		return func(w *crunW) {
			p := filepath.Join(w.dir, name)
			if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte(data), 0o600)); err != nil {
				w.t.Fatal(err)
			}
		}
	}
	another := write("history/20000101T000000Z-apply/attempt.json", "{}\n")
	for name, c := range map[string]struct {
		set   func(w *crunW)
		words []string
	}{
		"look again after the attempt": {onDisk(files.AttemptFile, another), []string{"stopped at look-again", "no key was made or deleted"}},
		"look again before the record": {onDisk("transcript.txt", another), []string{"stopped at look-again", "11 signatures were made"}},
		"the check": {onDisk(files.RecordFile, write("roots/A/root.json", "{}\n")),
			[]string{"stopped at check", "the ceremony has its record"}},
		"an altered line of a journal": {func(w *crunW) {
			w.onTouch = func(n int) {
				if n != 11 {
					return
				}
				name := "history/" + w.plan.Name + "/" + files.BirthsFile
				data, err := os.ReadFile(filepath.Join(w.dir, name))
				if err != nil {
					w.t.Fatal(err)
				}
				write(name, strings.Replace(string(data), `"label":"B"`, `"label":"C"`, 1))(w)
			}
		}, []string{"stopped at journals", "births.jsonl is not what was written"}},
		"a slot of card B changed after the signatures": {func(w *crunW) {
			w.state = func(call string, s *rootcard.State) {
				if len(w.opened) == 4 && strings.HasPrefix(call, "202/") {
					for i := range s.Slots {
						if s.Slots[i].Slot == "88" {
							s.Slots[i].Key = rootcard.Yes
						}
					}
				}
			}
		}, []string{"stopped at sign", "slot 88 of the root card root-b, serial 202, changed during the signatures", "11 signatures were made",
			"no revocation file and no removal authorisation was written: those that were signed are lost with this run"}},
		"the first placeholder": {call("202/86 placeholder"), []string{"stopped at birth", "close the attempt with ritueel close "}},
		"a key":                 {call("101/87 make"), []string{"may exist in slot 87 of the card root-a", "; then make a new plan"}},
		"the recovery proof":    {call("101/89 agree"), []string{"exists in slot 89 of the card root-a", "close the attempt with ritueel close "}},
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
			var wrap func(fsx.FS) fsx.FS
			if w.onAny != nil {
				wrap = func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: &qsFSState{onAny: w.onAny}} }
			}
			done, err := w.run(aoClock, wrap)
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
		"sealed/cards": ceremony.StepSeal, "create sealed/cards": ceremony.StepSeal, "roots/B": ceremony.StepArtifacts, "trust/": ceremony.StepArtifacts,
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
			words := w.stoppedWords(err)
			// a sealed file whose write left nothing is not said to stand, so the attempt can be closed
			if part == "create sealed/cards" && (strings.Contains(words, "sealed file") || !strings.Contains(words, "close the attempt with ritueel close")) {
				t.Errorf("%s", words)
			}
		})
	}
}

// A cancelled run asks nothing more of a card, and the stop says what stands.
func TestCompanyRunStopsAtACancel(t *testing.T) {
	for name, c := range map[string]struct {
		set   func(w *crunW, cancel func())
		words []string
	}{
		// the fifth signature is the last one of card A
		"during the signatures": {func(w *crunW, cancel func()) {
			w.onTouch = func(n int) {
				if n == 5 {
					cancel()
				}
			}
		}, []string{"stopped at sign", "exists in slot 86 of the card root-b"}},
		"during the births": {func(w *crunW, cancel func()) {
			w.after = func(call string) {
				if call == "202/86 placeholder" {
					cancel()
				}
			}
		}, []string{"stopped at birth", "of the label B was made"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := crunNew(t, ckOptions{})
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			w.ctx = ctx
			asked, opened := -1, 0
			c.set(w, func() {
				asked, opened = len(w.log), len(w.opened)
				cancel()
			})
			_, err := w.run(aoClock, nil)
			words := w.stoppedWords(err)
			for _, want := range c.words {
				if !strings.Contains(words, want) {
					t.Errorf("not said: %q in %s", want, words)
				}
			}
			// the call that was running when the run was cancelled is logged already
			if asked < 0 || len(w.log) != asked || len(w.opened) != opened {
				t.Errorf("asked after the cancel: %q, opened %q", w.log[max(asked, 0):], w.opened[opened:])
			}
		})
	}
}

// A delete that failed: the run stops there and makes no key.
func TestCompanyRunStopsAtADelete(t *testing.T) {
	w := crunClosed(t)
	w.before = func(call string) error {
		if strings.HasSuffix(call, " delete") {
			return errors.New("test: the card is gone")
		}
		return nil
	}
	from := len(w.log)
	_, err := w.run(aoClock.Add(2*time.Hour), nil)
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || stop.Step != ceremony.StepCompanyDelete || len(w.asked) != 6 ||
		slices.ContainsFunc(w.log[from:], func(c string) bool { return strings.HasSuffix(c, " make") }) {
		t.Errorf("%v, %q", err, w.log[from:])
	}
	w.noSecretAnywhere(err)
	w.wipedAll()
}

// A saved plan is applied as a direct apply is. A bundle that mixes a test root with a card for real roots is refused, and no card is asked.
func TestCompanyRunAppliesASavedPlan(t *testing.T) {
	w := crunNew(t, ckOptions{both: true, noRecovery: true})
	if out := cbApply(t, w.dir, "--plan-only"); out.code != 0 {
		t.Fatalf("%d %q", out.code, out.stderr)
	}
	dir := pfOpen(t, w.dir)
	plan, err := ceremony.ReadSavedPlan(dir, "history/"+aoClock.UTC().Format("20060102T150405Z")+"-apply/plan.json")
	if err != nil {
		t.Fatal(err)
	}
	var card string
	var text []byte
	for name := range cbFiles() {
		data, err := os.ReadFile(filepath.Join(w.dir, name))
		if err == nil && bytes.Contains(data, []byte("kind: rehearsal")) {
			card, text = filepath.Join(w.dir, name), data
		}
	}
	if err := os.WriteFile(card, bytes.Replace(text, []byte("kind: rehearsal"), []byte("kind: root"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	// the plan was made by the program of the command, so that program applies it
	env := aoClockEnv()
	env.Self = func() (buildinfo.Program, error) { return plan.Program, nil }
	for _, saved := range []bool{true, false} {
		var done *ceremony.Done
		if saved {
			done, err = w.apply(env, plan, nil, true, nil)
		} else {
			done, err = w.run(aoClock, nil)
		}
		if done != nil || err == nil || !strings.Contains(err.Error(), "rehearsal") || len(w.log) != 0 {
			t.Fatalf("mixed, saved %v: %v, %q", saved, err, w.log)
		}
	}
	if err := os.WriteFile(card, text, 0o600); err != nil {
		t.Fatal(err)
	}
	done, err := w.apply(env, plan, nil, true, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	w.complete(done, 1)
	w.touches(21)
	w.wipedAll()
}

// crunClosed is a birth that stopped after its keys and was closed.
func crunClosed(t *testing.T) *crunW {
	t.Helper()
	w := crunNew(t, ckOptions{})
	w.signs["101 openpgp-primary"] = "open"
	if _, err := w.run(aoClock, nil); err == nil {
		t.Fatal("no stop")
	}
	// the sealed files of the stopped run stand, and the closing record lists them
	cbClose(t, w.dir, w.plan)
	delete(w.signs, "101 openpgp-primary")
	w.console.Reset()
	return w
}

// A birth that stopped after its keys, closed: the next run deletes the half-born keys and bears the root.
func TestCompanyRunDeletesHalfBornKeys(t *testing.T) {
	w := crunClosed(t)
	done, err := w.run(aoClock.Add(2*time.Hour), nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	// the stopped birth, its close and this birth
	w.complete(done, 2)
	// six deletes are added to the 27, and the six placeholders that stand take six away
	w.touches(27, 33)
	if len(w.asked) != 6 || w.plan.Touches != 33 {
		t.Errorf("%d asked, %d touches", len(w.asked), w.plan.Touches)
	}
}

// The folder outside the bundle must be one that holds no file of an earlier birth.
func TestCompanyRunRefusesAnOutsideFolderWithAFile(t *testing.T) {
	for _, name := range []string{strings.Repeat("a", 64) + ".removal.jws", strings.Repeat("b", 40) + ".compromised.asc", "Recovery-Software.age"} {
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

// crunGone is what a stop after the write of the file of the pair says: only the file of this run is deleted.
const crunGone = "delete only the recovery-software.age that this run wrote into the folder of --revocation-dir: it opens nothing, " +
	"and the next birth makes a new pair; a pair that you made with ritueel new recovery-pair is another file: keep that one"

// The file of the pair in software never replaces a file, and one that does not open after its write stops the run. A
// stopped run names the file that it wrote, and so does its close.
func TestCompanyRunStopsAtThePairInSoftware(t *testing.T) {
	// close cannot know whether the run wrote the file, and a run whose file did not prove itself keeps the condition
	const maybe = "if this run wrote recovery-software.age into the folder of --revocation-dir, delete that one file: it opens nothing"
	t.Run("a file stands", func(t *testing.T) {
		w := crunNew(t, ckOptions{both: true})
		path := filepath.Join(w.out, files.SoftwarePairFile)
		w.before = func(c string) error {
			if c == "101/89 agree" {
				if err := os.WriteFile(path, []byte("an earlier file"), 0o600); err != nil {
					w.t.Fatal(err)
				}
			}
			return nil
		}
		_, err := w.run(aoClock, nil)
		var stop *ceremony.StoppedError
		if !errors.As(err, &stop) || stop.Step != ceremony.StepSoftwarePair || !strings.Contains(stop.Error(), "it was not changed") {
			t.Fatalf("%v", err)
		}
		// a file that is not of this run is never said to be deleted
		if strings.Contains(stop.Error(), "delete only the") || strings.Contains(stop.Error(), "delete that one file") {
			t.Error(stop.Error())
		}
		if data, _ := os.ReadFile(path); string(data) != "an earlier file" {
			t.Errorf("the file was changed: %q", data)
		}
	})
	t.Run("it does not open", func(t *testing.T) {
		w := crunNew(t, ckOptions{both: true})
		t.Cleanup(ceremony.SetOpenSoftware(func([]byte, []byte, recoverypair.Pair) (*recoverypair.Software, error) {
			return nil, errors.New("test: it does not open")
		}))
		_, err := w.run(aoClock, nil)
		var stop *ceremony.StoppedError
		if !errors.As(err, &stop) || stop.Step != ceremony.StepSoftwarePair {
			t.Fatalf("%v", err)
		}
		// the file did not prove itself, so the words keep their condition
		if words := w.stoppedWords(err); !strings.Contains(words, maybe) || strings.Contains(words, "delete only the") ||
			len(crunNames(t, w.dir, "recovery", "roots")) != 0 {
			t.Error(words)
		}
		out := qwCLI(t, qwCall{now: aoClock.Add(time.Hour)}, "--dir", w.dir, "close", w.plan.Name, "--reason", "a test stop", "--confirm", w.plan.SHA256)
		if out.code != 0 || !strings.Contains(out.stdout+out.stderr, maybe) {
			t.Errorf("%d %q %q", out.code, out.stdout, out.stderr)
		}
		w.noSecretAnywhere(err)
	})
}

// Close lists one of the two public files of a card's pair alone, which is a normal cut. It refuses the two of them
// when they do not hold one key.
func TestCompanyRunCloseHoldsTheTwoFilesOfARecoveryKeyToEachOther(t *testing.T) {
	o := ckOptions{both: true}
	writes := ccWrites(t, o)
	at := slices.IndexFunc(writes, func(op string) bool { return strings.Contains(op, "trust/") })
	w := crunNew(t, o)
	st := &qsFSState{kind: "write", at: at + 1, err: errors.New("test: the disk is gone")}
	_, err := w.run(aoClock, func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} })
	if err == nil || at < 0 {
		t.Fatalf("no stop: %q", writes)
	}
	if words := w.stoppedWords(err); !strings.Contains(words, crunGone) {
		t.Error(words)
	}
	record := filepath.Join(w.dir, "roots", "A", "recovery-pair.json")
	other, rerr := os.ReadFile(filepath.Join(w.dir, "roots", "B", "recovery-pair.json"))
	if rerr != nil {
		t.Fatal(rerr)
	}
	if err := os.WriteFile(record, other, 0o600); err != nil {
		t.Fatal(err)
	}
	closing := func() qwOut {
		return qwCLI(t, qwCall{now: aoClock.Add(time.Hour)}, "--dir", w.dir, "close", w.plan.Name, "--reason", "a test stop", "--confirm", w.plan.SHA256)
	}
	// the public halves of the pair in software have their place under the first label only
	wrong := filepath.Join(w.dir, "roots", "B", "recovery-software-pair.json")
	if err := os.WriteFile(wrong, other, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := closing(); out.code == 0 || !strings.Contains(out.stderr, "roots/B/recovery-software-pair.json is not a file that the plan writes") {
		t.Errorf("%d %q %q", out.code, out.stdout, out.stderr)
	}
	if err := os.Remove(wrong); err != nil {
		t.Fatal(err)
	}
	before := tree(t, w.dir)
	if out := closing(); out.code == 0 || !strings.Contains(out.stderr, "roots/A/recovery.pub.pem and roots/A/recovery-pair.json do not hold the same key") {
		t.Errorf("%d %q %q", out.code, out.stdout, out.stderr)
	}
	sameTree(t, "after the refusal", before, tree(t, w.dir))
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	out := closing()
	for _, want := range []string{"roots/A/recovery.pub.pem, digest ", "roots/A/recovery-software-pair.json, digest ",
		"the files under roots/ stay", "if this run wrote recovery-software.age into the folder of --revocation-dir, delete that one file",
		"made with ritueel new recovery-pair is another file: keep that one"} {
		if out.code != 0 || !strings.Contains(out.stdout+out.stderr, want) {
			t.Errorf("no %q: %d %q %q", want, out.code, out.stdout, out.stderr)
		}
	}
}
