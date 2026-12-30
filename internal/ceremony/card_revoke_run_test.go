package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
)

// The tests of the ceremony that revokes the subkeys of a lost card. The names have CardRevocation.

// rvTyped types the first characters of the digest that the plan printed last.
type rvTyped struct {
	w    *cgW
	rest io.Reader
}

func (r *rvTyped) Read(p []byte) (int, error) {
	if r.rest == nil {
		out := r.w.console.String()
		_, after, ok := cutLast(out, "plan digest ")
		if !ok || len(after) < 8 {
			return 0, errors.New("test: no plan digest was printed")
		}
		r.rest = strings.NewReader(after[:8] + "\n")
	}
	return r.rest.Read(p)
}

func cutLast(s, sep string) (before, after string, found bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// rvRun runs the revocation of the card as the one command does. ride gives the run what the kind of key needs.
func rvRun(w *cgW, card string, ride func(*ceremony.RunIn)) (*ceremony.Done, error) {
	w.t.Helper()
	inner, err := fsx.OpenFS(w.dir())
	if err != nil {
		w.t.Fatal(err)
	}
	w.fsst.reset()
	wr := &fsx.Writer{FS: &qsFS{in: inner, st: w.fsst}}
	defer func() { _ = wr.Close() }()
	env := w.env("")
	env.In = &rvTyped{w: w}
	in := ceremony.RunIn{Writer: wr, Env: env, RevokeCard: ceremony.RevokeCardIn{Card: card, Reason: openpgp.Compromised}, Events: w.events}
	ride(&in)
	return ceremony.Run(w.ctx, in)
}

// rvPublished is a bundle in which the published key bound two subkeys on the day card.
func rvPublished(t *testing.T) *rkW {
	t.Helper()
	w := rkNew(t)
	if _, _, err := w.planRun(); err != nil {
		t.Fatalf("the binding: %v\n%s", err, w.console)
	}
	w.now = w.now.Add(time.Hour)
	w.asked, w.pinSends, w.rootSigns = nil, 0, 0
	w.console.Reset()
	w.fsst.reset()
	return w
}

func (w *rkW) lose() (*ceremony.Done, error) { return rvRun(w.cgW, rkDayCard, w.inputs) }

// rvAdopted is a bundle in which the adopted key bound a subkey on the card day-old, and the published key stands now.
func rvAdopted(t *testing.T) *mrW {
	t.Helper()
	m := mrNew(t, 1)
	m.request("old", "sign")
	m.mustRun()
	m.now = m.now.Add(time.Hour)
	if _, _, err := m.birth(); err != nil {
		t.Fatalf("the birth: %v\n%s", err, m.console)
	}
	m.now = m.now.Add(time.Hour)
	m.console.Reset()
	m.fsst.reset()
	return m
}

func (w *mrW) loseOld() (*ceremony.Done, error) {
	return rvRun(w.cgW, "day-old", func(in *ceremony.RunIn) {
		in.KeyDir, in.BundleDir, in.Passphrases = w.keyDir(), w.dir(), w.cgW
		in.OpenChangeStore = func(keyDir, bundleDir string, src software.PassphraseSource) (ceremony.ChangeStore, error) {
			return software.Open(software.Config{KeyDir: keyDir, BundleDir: bundleDir, Mode: software.ModePassphrase, Passphrases: src})
		}
	})
}

// rvNothingLeft holds that no subkey of the card is left to revoke.
func rvNothingLeft(w *cgW, serial string) {
	w.t.Helper()
	if _, err := w.state().CardSubkeys(w.fs(), serial, w.now); !errors.Is(err, personalstate.ErrNothingToRevoke) {
		w.t.Errorf("the subkeys of the card: %v", err)
	}
}

// rvNoSecret holds that the secret is in none of the console, the transcript, the plan and the record.
func rvNoSecret(w *cgW, ceremonyName string, secrets ...string) {
	w.t.Helper()
	texts := []string{w.console.String()}
	for _, f := range []string{files.PlanFile, files.TranscriptFile, files.RecordFile, files.SignaturesFile} {
		texts = append(texts, string(w.read("history/"+ceremonyName+"/"+f)))
	}
	for _, s := range secrets {
		for _, text := range texts {
			if strings.Contains(text, s) {
				w.t.Errorf("a secret stands in the output:\n%s", text)
			}
		}
	}
}

func TestACardRevocationRunUnderThePublishedKeyRevokesTwoSubkeys(t *testing.T) {
	w := rvPublished(t)
	before := w.mainCerts()
	done, err := w.lose()
	if err != nil {
		t.Fatalf("the run: %v\n%s", err, w.console)
	}
	w.clean("after the revocation")
	rvNothingLeft(w.cgW, suSerial)
	after := w.mainCerts()
	if !bytes.Equal(before["A"], after["A"]) || !bytes.Equal(before["C"], after["C"]) || bytes.Equal(before["B"], after["B"]) {
		t.Error("another certificate than that of B changed, or B's did not")
	}
	if len(w.asked) != 1 || w.rootSigns != 2 {
		t.Errorf("asked %v, %d signatures", w.asked, w.rootSigns)
	}
	rec := w.record(done.Ceremony)
	changes, err := rec.Changes()
	if err != nil || len(changes) != 2 || changes[0].Change != files.ChangeRevokeSubkey || changes[0].Object != "openpgp/B" || rec.Root.Store != files.StorePIV {
		t.Errorf("the record applied %v (%v) with the root %+v", changes, err, rec.Root)
	}
	out := w.console.String()
	w.says(out, "touch 1 of 2: touch the root card root-a", "touch 2 of 2", "to sign the revocation of the subkey", "stop being valid",
		"the encryption subkey is not revoked", "publish the changed certificate")
	rvNoSecret(w.cgW, done.Ceremony, string(w.rootPIN))
	if w.rootOpen || w.dayOpen {
		t.Error("a card was left open")
	}
	_, err = w.lose()
	cgRefused(t, "a second revocation of the card", err, ceremony.ReasonNothingToRevoke)
}

func TestACardRevocationRunUnderTheAdoptedKeyRevokesOneSubkey(t *testing.T) {
	w := rvAdopted(t)
	before := w.state().MainKeys
	done, err := w.loseOld()
	if err != nil {
		t.Fatalf("the run: %v\n%s", err, w.console)
	}
	w.clean("after the revocation by the adopted key")
	serials, err := w.state().CardSerialsOfName(w.fs(), "day-old")
	if err != nil || len(serials) != 1 {
		t.Fatalf("the serials of day-old: %v %v", serials, err)
	}
	rvNothingLeft(w.cgW, serials[0])
	for i, k := range w.state().MainKeys {
		if same := bytes.Equal(before[i].Certificate, k.Certificate); same != (k.Label != "A") {
			t.Errorf("key %s: unchanged %v", k.Label, same)
		}
	}
	if rec := w.record(done.Ceremony); rec.Root.Label != "A" || rec.Root.Store == files.StorePIV {
		t.Errorf("the root: %+v", rec.Root)
	}
	rvNoSecret(w.cgW, done.Ceremony, w.cgW.pass[0])
}

func TestACardRevocationRefusesWhatItCannotDo(t *testing.T) {
	w := rvPublished(t)
	_, err := rvRun(w.cgW, "no-card", w.inputs)
	cgRefused(t, "a card that the history does not know", err, ceremony.ReasonNoSuchCard)
	_, err = rvRun(w.cgW, rkDayCard, func(in *ceremony.RunIn) { w.inputs(in); in.Saved = true })
	if err == nil {
		t.Error("a saved run was taken")
	}
	_, err = rvRun(w.cgW, rkDayCard, func(in *ceremony.RunIn) { w.inputs(in); in.RootSign = ceremony.RootSignIn{} })
	if err == nil {
		t.Error("a run with nobody to give the PIN was taken")
	}
	_, err = rvRun(w.cgW, rkDayCard, func(in *ceremony.RunIn) { w.inputs(in); in.Env.InIsTerminal = false })
	if !errors.Is(err, ceremony.ErrNotConfirmed) {
		t.Errorf("an unconfirmed run: %v", err)
	}
	if w.rootSigns != 0 || len(w.asked) != 0 {
		t.Errorf("a refused run asked %v and signed %d times", w.asked, w.rootSigns)
	}
	w.clean("after the refusals")
}

// A run that stopped before its attempt leaves a plan folder. That plan is not run from the folder.
func TestACardRevocationRefusesAPlanFromItsFolder(t *testing.T) {
	base := rvPublished(t)
	if _, err := base.lose(); err != nil {
		t.Fatal(err)
	}
	at := 0
	for _, o := range base.fsst.ops() {
		desc, ok := strings.CutPrefix(o, "write ")
		if !ok {
			continue
		}
		at++
		if strings.Contains(desc, files.AttemptFile) {
			break
		}
	}
	w := rvPublished(t)
	w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, errors.New("test: the write was cut")
	if _, err := w.lose(); err == nil {
		t.Fatal("the run did not stop")
	}
	w.fsst.at = 0
	plans, err := filepath.Glob(filepath.Join(w.dir(), "history", "*", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, path := range plans {
		folder := filepath.Dir(path)
		if _, err := os.Stat(filepath.Join(folder, files.AttemptFile)); err == nil {
			continue
		}
		saved, err := ceremony.ReadSavedPlan(w.fs(), "history/"+filepath.Base(folder)+"/plan.json")
		if err != nil || !saved.RevokesCard() {
			continue
		}
		read++
		// the cut left the temporary file of the attempt, which a plan folder does not hold
		temps, _ := filepath.Glob(filepath.Join(folder, ".rt-*"))
		for _, temp := range temps {
			if err := os.Remove(temp); err != nil {
				t.Fatal(err)
			}
		}
		asked, signs := len(w.asked), w.rootSigns
		_, err = rvRun(w.cgW, rkDayCard, func(in *ceremony.RunIn) {
			w.inputs(in)
			in.RevokeCard, in.Plan, in.Saved = ceremony.RevokeCardIn{}, saved, true
		})
		if err == nil || !strings.Contains(err.Error(), "made and confirmed in one command") {
			t.Errorf("the plan run from its folder: %v", err)
		}
		if len(w.asked) != asked || w.rootSigns != signs {
			t.Error("the refused run asked for the PIN or signed")
		}
	}
	if read != 1 {
		t.Fatalf("%d plan folders without an attempt, want 1", read)
	}
}

// rvCancels gives the PIN and cancels the run.
type rvCancels struct {
	w      *rkW
	cancel context.CancelFunc
}

func (p rvCancels) PIN(ctx context.Context, card, serial string) ([]byte, error) {
	b, err := p.w.PIN(ctx, card, serial)
	p.cancel()
	return b, err
}

// rvSettle settles a stopped revocation as its words say, and holds that the next run revokes.
func rvSettle(w *cgW, runErr error, again func() (*ceremony.Done, error)) {
	t := w.t
	t.Helper()
	var stop *ceremony.StoppedError
	if !errors.As(runErr, &stop) {
		t.Fatalf("the run gave %v, want a stop", runErr)
	}
	text := runErr.Error()
	w.fsst.at, w.fsst.onOp = 0, nil
	w.ctx = t.Context()
	h := "history/" + stop.Ceremony + "/"
	attempt, record, set := w.exists(h+"attempt.json"), w.exists(h+"record.json"), ""
	for _, s := range w.sets() {
		if _, err := os.Stat(filepath.Join(w.dir(), "trust", s)); err == nil {
			set = s
		}
	}
	lines := 0
	if b, err := os.ReadFile(filepath.Join(w.dir(), h+"signatures.jsonl")); err == nil {
		lines = bytes.Count(b, []byte{'\n'})
	}
	if stop.Attempt != (attempt && !record) {
		t.Errorf("the stop says that an attempt is open: %v; the attempt stands: %v, the record: %v (%s)", stop.Attempt, attempt, record, set)
	}
	for words, is := range map[string]bool{
		"no attempt was written":        !attempt,
		"holds an attempt that is open": attempt && !record,
		"signed nothing":                lines == 0,
	} {
		if strings.Contains(text, words) && !is {
			t.Errorf("the stop says %q, and that is not so: %s", words, text)
		}
	}
	if m := cgJournalled.FindStringSubmatch(text); m != nil && !record {
		if said, _ := strconv.Atoi(m[1]); said != lines && !strings.Contains(text, "the line of one more may stand") {
			t.Errorf("the stop says %s signatures, and the journal holds %d: %s", m[1], lines, text)
		}
	}
	if strings.Contains(text, "ritueel apply again") {
		t.Errorf("the stop sends the person to apply: %s", text)
	}
	w.now = w.now.Add(time.Hour)
	if record {
		w.clean("a run that stopped after its record")
		return
	}
	if attempt {
		out := w.close(stop.Ceremony)
		if out.code != cgOK {
			t.Fatalf("close: (%d) %s%s", int(out.code), out.stdout, out.stderr)
		}
		w.clean("after the close")
		w.now = w.now.Add(time.Hour)
	}
	w.console.Reset()
	if _, err := again(); err != nil {
		t.Fatalf("the next run: %v\n%s", err, w.console)
	}
	w.clean("after the next run")
}

// Each cut is a whole run or two. The three tests take every third cut, so that they can run side by side.
func TestACardRevocationThatStopsAtAnyWriteIsSettled(t *testing.T) { rvStopsAtEveryThirdWrite(t, 0) }

func TestACardRevocationThatStopsAtAnyWriteIsSettledSecondThird(t *testing.T) {
	rvStopsAtEveryThirdWrite(t, 1)
}

func TestACardRevocationThatStopsAtAnyWriteIsSettledLastThird(t *testing.T) {
	rvStopsAtEveryThirdWrite(t, 2)
}

func rvStopsAtEveryThirdWrite(t *testing.T, third int) {
	base := rvPublished(t)
	if _, err := base.lose(); err != nil {
		t.Fatal(err)
	}
	var writes []string
	for _, o := range base.fsst.ops() {
		if desc, ok := strings.CutPrefix(o, "write "); ok {
			writes = append(writes, desc)
		}
	}
	if len(writes) < 20 {
		t.Fatalf("the run has %d changing calls: %v", len(writes), writes)
	}
	cuts := 0
	for at, desc := range writes {
		// Only the calls that change what stands in the bundle are cut, and each call on the journal.
		verb, _, _ := strings.Cut(desc, " ")
		if verb != "mkdir" && verb != "rename" && verb != "sync-dir" && !strings.Contains(desc, files.SignaturesFile) {
			continue
		}
		if cuts++; cuts%3 != third {
			continue
		}
		t.Run(fmt.Sprintf("%02d", at+1), func(t *testing.T) {
			w := rvPublished(t)
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", at+1, errors.New("test: the write was cut")
			_, err := w.lose()
			if w.fsst.fired == "" || err == nil {
				t.Fatalf("the cut at %s did not happen, or a failed write was taken for a good one: %v", desc, err)
			}
			rvSettle(w.cgW, err, w.lose)
			rvNothingLeft(w.cgW, suSerial)
		})
	}
}

// The set of a run by the adopted key stands whole and no record lists it: close lists it as a set of several keys.
func TestACardRevocationByTheAdoptedKeyThatStopsAfterItsSetIsSettled(t *testing.T) {
	w := rvAdopted(t)
	w.fsst.onOp = func(kind, desc string, n int) {
		if kind == "write" && strings.HasPrefix(desc, "rename trust/") && w.fsst.at == 0 {
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", n+1, errors.New("the disk is full")
		}
	}
	_, err := w.loseOld()
	if err == nil {
		t.Fatal("the run did not stop")
	}
	for _, words := range []string{"no record lists it", "revoke --card again in this bundle with the same key directory"} {
		if !strings.Contains(err.Error(), words) {
			t.Errorf("the words miss %q: %v", words, err)
		}
	}
	rvSettle(w.cgW, err, w.loseOld)
}

func TestACardRevocationThatIsCancelledIsSettled(t *testing.T) {
	for name, at := range map[string]int{"between the PIN and the first touch": 0, "between the two touches": 1} {
		t.Run(name, func(t *testing.T) {
			w := rvPublished(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			w.ctx = ctx
			if at > 0 {
				w.onSign = func(n int) {
					if n == at {
						cancel()
					}
				}
			}
			_, err := rvRun(w.cgW, rkDayCard, func(in *ceremony.RunIn) {
				w.inputs(in)
				if at == 0 {
					in.RootSign.Prompts = rvCancels{w: w, cancel: cancel}
				}
			})
			if err == nil {
				t.Fatal("a cancelled run completed")
			}
			if w.rootSigns != at {
				t.Errorf("%d signatures after the cancel", w.rootSigns)
			}
			w.onSign = nil
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) { // before the attempt nothing needs closing
				w.ctx = t.Context()
				w.clean("after a cancel before the attempt")
				w.console.Reset()
				if _, err := w.lose(); err != nil {
					t.Fatalf("the next run: %v\n%s", err, w.console)
				}
				return
			}
			rvSettle(w.cgW, err, w.lose)
		})
	}
}

// Every file that a revocation wrote is rewritten in one place, with the digests that name it, and history says so.
func TestACardRevocationThatWasRewrittenIsFoundByHistory(t *testing.T) {
	w := rvPublished(t)
	done, err := w.lose()
	if err != nil {
		t.Fatal(err)
	}
	dir := "history/" + done.Ceremony + "/"
	read := func(name string) string { return string(w.read(dir + name)) }
	orig := map[string]string{}
	for _, n := range []string{files.PlanFile, files.AttemptFile, files.RecordFile, files.SignaturesFile} {
		orig[n] = read(n)
	}
	rec := w.record(done.Ceremony)
	p, err := files.ReadPlan([]byte(orig[files.PlanFile]))
	if err != nil {
		t.Fatal(err)
	}
	r := p.CardRevocation
	sum := rec.Signatures[0].(map[string]any)["signature_sha256"].(string)
	other := strings.Repeat("0", 64)
	// forge replaces old by new in the file, and then every digest of a rewritten file in the files that name it.
	forge := func(file, old, new string) {
		now := map[string]string{}
		for n, text := range orig {
			now[n] = text
		}
		if !strings.Contains(now[file], old) {
			t.Fatalf("%s does not hold %s", file, old)
		}
		now[file] = strings.Replace(now[file], old, new, 1)
		rename := func(of string, in ...string) {
			for _, n := range in {
				now[n] = strings.ReplaceAll(now[n], files.Digest([]byte(orig[of])), files.Digest([]byte(now[of])))
			}
		}
		rename(files.PlanFile, files.AttemptFile, files.RecordFile)
		rename(files.AttemptFile, files.RecordFile)
		rename(files.SignaturesFile, files.RecordFile)
		for n, text := range now {
			w.write(dir+n, text)
		}
	}
	for _, c := range []struct{ what, file, old, new string }{
		{"the reason", files.PlanFile, `"reason":"compromised"`, `"reason":"superseded"`},
		{"the certificate that was held", files.PlanFile, `"certificate_sha256":"` + r.CertificateSHA256, `"certificate_sha256":"` + other},
		{"a subkey of the plan", files.PlanFile, `"fingerprint":"` + r.Subkeys[0].Fingerprint + `"}`, `"fingerprint":"` + strings.Repeat("1", 40) + `"}`},
		{"the change of the record", files.RecordFile, `"object":"openpgp/B"`, `"object":"openpgp/C"`},
		{"a digest of the record", files.RecordFile, sum, other},
		{"a digest of the journal", files.SignaturesFile, sum, other},
	} {
		forge(c.file, c.old, c.new)
		rep, err := history.Check(t.Context(), w.fs())
		if err != nil || rep.Clean() {
			t.Errorf("%s was rewritten and history says nothing: %v", c.what, err)
		}
		for n, text := range orig {
			w.write(dir+n, text)
		}
	}
	// the digests of the journal and of the record rewritten together: the certificate still says what was signed
	forge(files.SignaturesFile, sum, other)
	recText := strings.ReplaceAll(read(files.RecordFile), sum, other)
	w.write(dir+files.RecordFile, recText)
	rep, err := history.Check(t.Context(), w.fs())
	if err != nil || rep.Clean() || !strings.Contains(fmt.Sprint(rep.Findings), "is not the signature that the journal and the record list") {
		t.Errorf("another digest in the journal and the record: %v %v", err, rep.Findings)
	}
}
