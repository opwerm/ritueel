package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// The tests of the end of day-to-day keys that the person names. The names have EndKeys.

func ekLost(fp string) ceremony.EndKey {
	return ceremony.EndKey{Fingerprint: fp, Reason: openpgp.Compromised}
}

func ekUnused(fp string) ceremony.EndKey {
	return ceremony.EndKey{Fingerprint: fp, Reason: openpgp.Superseded}
}

func (w *crvW) judgeKeys(t *testing.T, at time.Time, keys ...ceremony.EndKey) (*ceremony.CardRevocation, error) {
	t.Helper()
	fsys, err := fsx.OpenFS(w.b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	return ceremony.JudgeNamedKeys(context.Background(), fsys, ceremony.NamedKeys{End: keys}, at)
}

func TestTheEndKeysJudgementFindsTheMainKeyOfTheNamedKeys(t *testing.T) {
	w := crvBundle(t)
	// one key of a card with two, and the key of another card, in another order than the certificate has them
	c, err := w.judgeKeys(t, crvAt, ekUnused(w.other), ekLost(w.auth))
	if err != nil {
		t.Fatal(err)
	}
	if c.UnderAdopted() || c.By.Label != "B" || !slices.Equal(crvNames(c), []string{w.auth, w.other}) {
		t.Errorf("%+v by %s", c.Subkeys, c.By.Label)
	}
	c, err = w.judgeKeys(t, crvAt, ekUnused(w.old))
	if err != nil {
		t.Fatal(err)
	}
	if !c.UnderAdopted() || c.By.Label != "A" || !slices.Equal(crvNames(c), []string{w.old}) {
		t.Errorf("%+v by %s", c.Subkeys, c.By.Label)
	}
}

func TestTheEndKeysJudgementRefuses(t *testing.T) {
	w := crvBundle(t)
	no := func(err error, says string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("want an error with %q: %v", says, err)
		}
	}
	_, err := w.judgeKeys(t, crvAt)
	no(err, "1 to 64")
	_, err = w.judgeKeys(t, crvAt, slices.Repeat([]ceremony.EndKey{ekLost(w.sign)}, files.MaxNamedKeys+1)...)
	no(err, "1 to 64")
	_, err = w.judgeKeys(t, crvAt, ekLost(w.sign), ekUnused(w.sign))
	no(err, "two reasons")
	_, err = w.judgeKeys(t, crvAt, ceremony.EndKey{Fingerprint: w.sign, Reason: openpgp.Retired})
	crvRefused(t, err, ceremony.ReasonRevocationReason, "compromised or superseded")

	_, err = w.judgeKeys(t, crvAt, ekLost(strings.Repeat("0", 40)))
	crvRefused(t, err, ceremony.ReasonNoSuchKey, "keys publish --find-older")
	_, err = w.judgeKeys(t, crvAt, ekLost(w.b.Fingerprint("B")))
	crvRefused(t, err, ceremony.ReasonNoSuchKey, "a main key is not one of them")
	_, err = w.judgeKeys(t, crvAt, ekLost("not a fingerprint\x1b"))
	crvRefused(t, err, ceremony.ReasonNoSuchKey, "")
	if err != nil && strings.Contains(err.Error(), "\x1b") {
		t.Error("a control character of the argument is in the words")
	}
	_, err = w.judgeKeys(t, crvAt, ekLost(w.sign), ekLost(w.old))
	crvRefused(t, err, ceremony.ReasonTwoMainKeys, "in a second run")
	_, err = w.judgeKeys(t, severaltest.Born, ekLost(w.sign))
	crvRefused(t, err, ceremony.ReasonTimeBeforeKey, "clock")

	w.b.Revoke("B", crvAt.Add(-time.Hour), w.sign)
	_, err = w.judgeKeys(t, crvAt, ekLost(w.sign), ekLost(w.auth))
	crvRefused(t, err, ceremony.ReasonAlreadyEnded, w.sign)
	_, err = w.judgeKeys(t, crvAt.AddDate(5, 0, 0), ekLost(w.old))
	crvRefused(t, err, ceremony.ReasonKeyExpired, "has ended")

	w.b.RevokeKey("B", openpgp.Compromised)
	_, err = w.judgeKeys(t, crvAt, ekLost(w.auth))
	crvRefused(t, err, ceremony.ReasonKeyRevoked, "is revoked")
}

// With only the key that the person brought along there is no published key yet, and a trust set of one key has another shape.
func TestTheEndKeysJudgementNeedsABornKey(t *testing.T) {
	b := severaltest.New(t)
	w := &crvW{b: b}
	b.Adopt()
	w.old = b.BindCard("A", "authenticate", "ssh", crvOld, false, severaltest.Adopted.Add(time.Hour))
	_, err := w.judgeKeys(t, crvAt, ekLost(w.old))
	crvRefused(t, err, ceremony.ReasonNoBornKey, "")
}

// ekRun ends the keys as the one command does.
func ekRun(w *cgW, ride func(*ceremony.RunIn), keys ...ceremony.EndKey) (*ceremony.Done, error) {
	w.t.Helper()
	return rvRun(w, "", func(in *ceremony.RunIn) {
		in.RevokeCard, in.Keys = ceremony.RevokeCardIn{}, ceremony.NamedKeys{End: keys}
		ride(in)
	})
}

func (w *mrW) keyFile(in *ceremony.RunIn) {
	in.KeyDir, in.BundleDir, in.Passphrases = w.keyDir(), w.dir(), w.cgW
	in.OpenChangeStore = func(keyDir, bundleDir string, src software.PassphraseSource) (ceremony.ChangeStore, error) {
		return software.Open(software.Config{KeyDir: keyDir, BundleDir: bundleDir, Mode: software.ModePassphrase, Passphrases: src})
	}
}

// ekKeys are the live subkeys of the main key with the label that may do what.
func ekKeys(w *cgW, label, what string) []string {
	w.t.Helper()
	var out []string
	for _, k := range w.state().MainKeys {
		for _, s := range k.Subkeys {
			if k.Label == label && !s.Revoked && slices.Contains(s.Capabilities, what) {
				out = append(out, s.Fingerprint)
			}
		}
	}
	return out
}

func ekOne(w *cgW, label, what string) string {
	w.t.Helper()
	keys := ekKeys(w, label, what)
	if len(keys) == 0 {
		w.t.Fatalf("the key %s has no key to %s", label, what)
	}
	return keys[0]
}

// ekCerts are the certificates of the main keys by their labels.
func ekCerts(w *cgW) map[string][]byte {
	w.t.Helper()
	out := map[string][]byte{}
	for _, k := range w.state().MainKeys {
		out[k.Label] = k.Certificate
	}
	return out
}

// ekSays holds that the console says each of words, and ekSaysNot that it says none of them.
func ekSays(w *cgW, words ...string) {
	w.t.Helper()
	for _, s := range words {
		if !strings.Contains(w.console.String(), s) {
			w.t.Errorf("the words miss %q:\n%s", s, w.console)
		}
	}
}

func ekSaysNot(w *cgW, words ...string) {
	w.t.Helper()
	for _, s := range words {
		if strings.Contains(w.console.String(), s) {
			w.t.Errorf("the words hold %q:\n%s", s, w.console)
		}
	}
}

// ekReasons are the reasons of the revoked subkeys of the certificate of the main key with the label.
func ekReasons(w *cgW, label string, before []byte) map[string]uint8 {
	w.t.Helper()
	out := map[string]uint8{}
	added, err := openpgp.AddedSubkeyRevocations(before, ekCerts(w)[label])
	if err != nil {
		w.t.Fatal(err)
	}
	for _, a := range added {
		out[strings.ToLower(a.Subkey)] = a.Reason
	}
	return out
}

func TestAnEndKeysRunGivesEachKeyItsOwnReason(t *testing.T) {
	w := rvPublished(t)
	sign, auth := ekOne(w.cgW, "B", "sign"), ekOne(w.cgW, "B", "authenticate")
	before := w.mainCerts()
	events := evOn(t, w.cgW)
	folders := evFolders(t, w.cgW)
	done, err := ekRun(w.cgW, w.inputs, ekUnused(sign), ekLost(auth))
	if err != nil {
		t.Fatalf("the run: %v\n%s", err, w.console)
	}
	w.clean("after the end of two keys")
	after := w.mainCerts()
	if !bytes.Equal(before["A"], after["A"]) || !bytes.Equal(before["C"], after["C"]) {
		t.Error("another certificate than that of B changed")
	}
	if got := ekReasons(w.cgW, "B", before["B"]); len(got) != 2 || got[sign] != openpgp.Superseded.Code || got[auth] != openpgp.Compromised.Code {
		t.Errorf("the reasons: %v", got)
	}
	if len(w.asked) != 1 || w.rootSigns != 2 {
		t.Errorf("asked %v, %d signatures", w.asked, w.rootSigns)
	}
	rec := w.record(done.Ceremony)
	changes, err := rec.Changes()
	if err != nil || len(changes) != 2 || changes[0].Change != files.ChangeRevokeSubkey || changes[1].Object != "openpgp/B" {
		t.Errorf("the record applied %v (%v)", changes, err)
	}
	ekSays(w.cgW, "ends 2 day-to-day keys of the main key B", "touch 1 of 2: touch the root card root-a", "touch 2 of 2",
		"a key is ended and never removed", "you do not use it any more (superseded)", "it is lost or stolen (compromised)",
		"has no valid key to sign with", "has no valid key to log in with", "counts the card "+rkDayCard+" as lost",
		"want/delegations/ssh.yaml", "want/delegations/work.yaml", "publish the changed certificate", "ended as compromised", "ended as superseded")
	rvNoSecret(w.cgW, done.Ceremony, string(w.rootPIN))

	p := evNewPlan(t, w.cgW, folders)
	if !p.NamesKeys() || p.RevokesCard() || p.SubkeyChanges.Label != "B" || !slices.Equal(p.SubkeyChanges.LeavesWithout, []string{"sign", "authenticate"}) {
		t.Errorf("the plan: %+v", p.SubkeyChanges)
	}
	if strings.Contains(string(w.read("history/"+done.Ceremony+"/"+files.PlanFile)), suSerial) {
		t.Error("the plan holds the serial of a day-to-day card")
	}
	lines := p.Lines()
	if len(lines) != 2 || lines[0].Code != ceremony.LineRevokeSubkey || evTouches(lines, evAny) != 2 {
		t.Errorf("the touch list: %v", evLines(lines))
	}
	events.are("the end of two keys", evWant(lines))

	// the next apply makes no ended key again, whether its delegation still stands or not
	w.now = w.now.Add(time.Hour)
	f, err := w.find()
	if err != nil {
		t.Fatalf("what is due after the end: %v", err)
	}
	if !f.Nothing() {
		t.Errorf("the next apply makes a key again: %+v", f.Applies)
	}
	_, err = ekRun(w.cgW, w.inputs, ekLost(auth))
	cgRefused(t, "a second end of a key", err, ceremony.ReasonAlreadyEnded)
}

func TestAnEndKeysRunOfOneKeyLeavesTheOtherKeyOfTheCard(t *testing.T) {
	w := rvPublished(t)
	sign, auth := ekOne(w.cgW, "B", "sign"), ekOne(w.cgW, "B", "authenticate")
	if _, err := ekRun(w.cgW, w.inputs, ekUnused(auth)); err != nil {
		t.Fatalf("the run: %v\n%s", err, w.console)
	}
	w.clean("after the end of one key")
	if got := ekKeys(w.cgW, "B", "sign"); !slices.Equal(got, []string{sign}) || len(ekKeys(w.cgW, "B", "authenticate")) != 0 {
		t.Errorf("the live keys to sign: %v", got)
	}
	ekSaysNot(w.cgW, "to sign with", "work.yaml", "lost or stolen (compromised)")
}

// The key that the person brought along ends a day-to-day key that came with it. No card file, delegation or ceremony names it.
func TestAnEndKeysRunUnderTheKeyThatWasBroughtAlong(t *testing.T) {
	w := rvAdopted(t)
	bound := w.state().SubkeyDelegations()
	old := ""
	for _, k := range w.state().MainKeys {
		for _, s := range k.Subkeys {
			if _, ok := bound[s.Fingerprint]; k.Label == "A" && !ok && !s.Revoked {
				old = s.Fingerprint
			}
		}
	}
	if old == "" {
		t.Fatal("the key A came with no day-to-day key")
	}
	before := ekCerts(w.cgW)
	done, err := ekRun(w.cgW, w.keyFile, ekUnused(old))
	if err != nil {
		t.Fatalf("the run: %v\n%s", err, w.console)
	}
	w.clean("after the end by the key that was brought along")
	if got := ekReasons(w.cgW, "A", before["A"]); len(got) != 1 || got[old] != openpgp.Superseded.Code {
		t.Errorf("the reasons: %v", got)
	}
	after := ekCerts(w.cgW)
	if !bytes.Equal(before["B"], after["B"]) || !bytes.Equal(before["C"], after["C"]) {
		t.Error("the certificate of a born key changed")
	}
	if rec := w.record(done.Ceremony); rec.Root.Label != "A" || rec.Root.Store == files.StorePIV {
		t.Errorf("the root: %+v", rec.Root)
	}
	ekSays(w.cgW, "the key A that you brought along signs with its key file", "The main key and every other key stay as they are")
	ekSaysNot(w.cgW, "counts the card", "want/delegations/")
	rvNoSecret(w.cgW, done.Ceremony, w.cgW.pass[0])
}

func TestAnEndKeysRunRefusesWhatItCannotDo(t *testing.T) {
	w := rvPublished(t)
	key := ekLost(ekOne(w.cgW, "B", "sign"))
	for name, ride := range map[string]func(*ceremony.RunIn){
		"with a card too":           func(in *ceremony.RunIn) { in.RevokeCard.Card = rkDayCard },
		"as a saved run":            func(in *ceremony.RunIn) { in.Saved = true },
		"with nobody for the PIN":   func(in *ceremony.RunIn) { in.RootSign = ceremony.RootSignIn{} },
		"with nobody to confirm it": func(in *ceremony.RunIn) { in.Env.InIsTerminal = false },
	} {
		if _, err := ekRun(w.cgW, func(in *ceremony.RunIn) { w.inputs(in); ride(in) }, key); err == nil {
			t.Errorf("a run %s was taken", name)
		}
	}
	if w.rootSigns != 0 || len(w.asked) != 0 {
		t.Errorf("a refused run asked %v and signed %d times", w.asked, w.rootSigns)
	}
	w.clean("after the refusals")
}

// The writes of the run are those of the revocation of a card, whose tests cut each of them. Here one cut stands for each
// step that a person can be left in: before the attempt, after a signature, after the set, after the record.
func TestAnEndKeysRunThatStopsIsSettledByCloseAndARunAgain(t *testing.T) {
	for name, at := range map[string]string{
		"at the attempt":   "rename history/*/" + files.AttemptFile,
		"at the journal":   files.SignaturesFile,
		"at the trust set": "rename trust/",
		"at the record":    files.RecordFile,
	} {
		t.Run(name, func(t *testing.T) {
			w := rvPublished(t)
			keys := []ceremony.EndKey{ekUnused(ekOne(w.cgW, "B", "sign")), ekLost(ekOne(w.cgW, "B", "authenticate"))}
			again := func() (*ceremony.Done, error) { return ekRun(w.cgW, w.inputs, keys...) }
			w.fsst.onOp = func(kind, desc string, n int) {
				if kind != "write" || w.fsst.at != 0 {
					return
				}
				first, rest, two := strings.Cut(at, "*")
				if strings.Contains(desc, first) && (!two || strings.Contains(desc, rest)) {
					w.fsst.kind, w.fsst.at, w.fsst.err = "write", n+1, errors.New("the disk is full")
				}
			}
			_, err := again()
			if err == nil || w.fsst.fired == "" {
				t.Fatalf("the run did not stop: %v", err)
			}
			if strings.Contains(err.Error(), "revoke --card") {
				t.Errorf("the stop names the command for a card: %v", err)
			}
			w.fsst.onOp = nil
			rvSettle(w.cgW, err, again)
			if len(ekKeys(w.cgW, "B", "sign"))+len(ekKeys(w.cgW, "B", "authenticate")) != 0 {
				t.Error("a named key is not ended")
			}
		})
	}
}

// A plan that no run finished is not run from its folder.
func TestAnEndKeysPlanIsNotRunFromItsFolder(t *testing.T) {
	w := rvPublished(t)
	key := ekLost(ekOne(w.cgW, "B", "sign"))
	done, err := ekRun(w.cgW, w.inputs, key)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := ceremony.ReadSavedPlan(w.fs(), "history/"+done.Ceremony+"/plan.json")
	if err != nil {
		t.Fatal(err)
	}
	_, err = rvRun(w.cgW, "", func(in *ceremony.RunIn) {
		w.inputs(in)
		in.RevokeCard, in.Plan, in.Saved = ceremony.RevokeCardIn{}, saved, true
	})
	if err == nil || !strings.Contains(err.Error(), "made and confirmed in one command, ritueel revoke --lost or --unused") {
		t.Errorf("the plan run from its folder: %v", err)
	}
}

// Each fact of the plan that is rewritten, with the digests that name it, is found by the history.
func TestAnEndKeysRunThatWasRewrittenIsFoundByHistory(t *testing.T) {
	w := rvPublished(t)
	sign, auth := ekOne(w.cgW, "B", "sign"), ekOne(w.cgW, "B", "authenticate")
	done, err := ekRun(w.cgW, w.inputs, ekUnused(sign), ekLost(auth))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(w.dir(), "history", done.Ceremony)
	orig := map[string]string{}
	for _, n := range []string{files.PlanFile, files.AttemptFile, files.RecordFile} {
		data, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		orig[n] = string(data)
	}
	p, err := files.ReadPlan([]byte(orig[files.PlanFile]))
	if err != nil {
		t.Fatal(err)
	}
	put := func(texts map[string]string) {
		for n, text := range texts {
			w.write("history/"+done.Ceremony+"/"+n, text)
		}
	}
	for _, c := range []struct{ what, old, new, says string }{
		{"a reason", `"reason":"superseded"`, `"reason":"compromised"`, "another reason than its plan says"},
		{"the certificate that was held", `"certificate_sha256":"` + p.SubkeyChanges.CertificateSHA256, `"certificate_sha256":"` + strings.Repeat("0", 64), ""},
		{"both places of a key", sign, strings.Repeat("1", 40), "does not revoke the subkey"},
	} {
		plan := strings.ReplaceAll(orig[files.PlanFile], c.old, c.new)
		if plan == orig[files.PlanFile] {
			t.Fatalf("%s: the plan does not hold %s", c.what, c.old)
		}
		swap := func(text, of, now string) string {
			return strings.ReplaceAll(text, files.Digest([]byte(of)), files.Digest([]byte(now)))
		}
		attempt := swap(orig[files.AttemptFile], orig[files.PlanFile], plan)
		record := swap(swap(orig[files.RecordFile], orig[files.PlanFile], plan), orig[files.AttemptFile], attempt)
		put(map[string]string{files.PlanFile: plan, files.AttemptFile: attempt, files.RecordFile: record})
		rep, err := history.Check(t.Context(), w.fs())
		found := ""
		if err == nil {
			for _, f := range rep.Findings {
				found += f.Detail + "\n"
			}
		}
		if err != nil || rep.Clean() || !strings.Contains(found, c.says) {
			t.Errorf("%s was rewritten, and history says %v %q, want %q", c.what, err, found, c.says)
		}
		put(orig)
	}
	w.clean("after the files are back")
}

// The words of an ended encryption key: what it still opens, and how a new one is asked for.
func TestTheEndKeysPlanSaysWhatAnEndedEncryptionKeyStillOpens(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	key := b.Make("B", 1, severaltest.Born.Add(time.Hour))
	w := &crvW{b: b}
	c, err := w.judgeKeys(t, crvAt, ekUnused(key.Fingerprint))
	if err != nil {
		t.Fatal(err)
	}
	if c.By.Label != "B" || len(c.Subkeys) != 1 {
		t.Errorf("%+v by %s", c.Subkeys, c.By.Label)
	}
	p := &ceremony.PlanOut{Name: "x", SHA256: strings.Repeat("0", 64), Plan: &files.Plan{Touches: 1}, SubkeyChanges: &files.SubkeyChangesPlan{
		Label: "B", Fingerprint: c.By.Fingerprint, Published: c.By.Fingerprint, RootCard: &files.RootSigner{Card: "root-a", Serial: "101"},
		Ended:         []files.EndedKey{{Fingerprint: key.Fingerprint, Reason: files.CardReasonSuperseded, Capabilities: []string{"encrypt"}}},
		LeavesWithout: []string{"encrypt"}, Writes: []string{"history/x/", "trust/2/"},
	}}
	words := strings.Join(p.Words(), "\n")
	for _, want := range []string{"still opens the old mail", "has no valid key to get encrypted mail with", "write a higher encryption_generation", "stay believed"} {
		if !strings.Contains(words, want) {
			t.Errorf("the plan does not say %q:\n%s", want, words)
		}
	}
}
