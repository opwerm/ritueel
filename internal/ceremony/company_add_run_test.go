//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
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
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/rootlist"
)

// The tests of the run that adds a root key to a company's root, on simulated cards, after a real birth: root-a and root-b
// hold the keys A and B, and root-c is the new card. The names start with az.

const (
	azPass    = "a company passphrase for the third card"
	azPIN     = "56781234"
	azKey     = "0102030405060708a1b2c3d4e5f607182930313233343536"
	azRequest = "requests/card-secrets-root-c/card-secrets-root-c.card-secrets.json"
	azAnswer  = "requests/card-secrets-root-c/card-secrets-root-c.card-secrets.age"
)

type azW struct {
	*crunW
	puk string
	// first is the folder of the files that the birth wrote outside the bundle.
	first string
	// order is what the run did, in order: "pin SERIAL", "fingerprints" and "sign SERIAL PURPOSE".
	order []string
	// noTouch is the number of the signature whose touch nobody gives, 0 for none, and signs counts them.
	noTouch, count int
}

// azNew is a company after its birth whose root_keys asks for the key C on the card root-c.
func azNew(t *testing.T) *azW {
	t.Helper()
	w := &azW{crunW: cwBorn(t).crunW}
	w.first = w.out
	w.third()
	w.wants("C", "")
	w.fresh()
	return w
}

// third gives the bundle the card root-c, with the answer that holds its secrets.
func (w *azW) third() {
	w.t.Helper()
	w.newCard("root-c", 303)
}

// newCard is [azW.third] for a card of any name and serial number.
func (w *azW) newCard(name string, number uint32) {
	t, serial := w.t, strconv.FormatUint(uint64(number), 10)
	t.Helper()
	puk, err := software.GeneratePUK(nil)
	if err != nil {
		t.Fatal(err)
	}
	w.puk = string(puk)
	key, err := hex.DecodeString(azKey)
	if err != nil {
		t.Fatal(err)
	}
	stem := strings.ReplaceAll("requests/card-secrets-NAME/card-secrets-NAME.card-secrets.", "NAME", name)
	w.cards[serial] = rootcardtest.New(t, rootcardtest.Options{Serial: number, Row: 3, PIN: azPIN, PUK: w.puk, ManagementKey: key, ManagementKeyTouch: true})
	w.pins[serial], w.pass[name], w.hand[stem+"age"] = azPIN, azPass, caHand
	request, err := (files.CardSecretsRequest{Name: "card-secrets-" + name, Card: name, Serial: serial, Generation: 1}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	answer, err := software.SealCardSecrets([]byte(caHand), &software.CardSecrets{Card: name, Serial: serial, Generation: 1, Ceremony: "20260101T000000Z-apply",
		Secrets: []software.CardSecret{software.NewCardSecret("piv", "puk", []byte(w.puk)), software.NewCardSecret("piv", "management-key", []byte(azKey))}})
	if err != nil {
		t.Fatal(err)
	}
	cbWrite(t, w.dir, stem+"json", string(request))
	cbWrite(t, w.dir, stem+"age", string(answer))
	cbWrite(t, w.dir, "want/cards/"+name+".yaml", strings.Replace(cbFiles()["want/cards/root-a.yaml"], "101", serial, 1))
}

// wants writes the entry of the new key into ritueel.yaml, with these members after its card.
func (w *azW) wants(label, more string) {
	w.t.Helper()
	const last = "  - {label: A, card: root-a}\n"
	cbWrite(w.t, w.dir, "ritueel.yaml", strings.Replace(cbSettings, last, last+"  - {label: "+label+", card: root-c"+more+"}\n", 1))
}

// fresh forgets what the runs before did, and gives the run an empty folder for the files outside the bundle.
func (w *azW) fresh() {
	w.t.Helper()
	w.out = w.t.TempDir()
	w.console.Reset()
	w.stdout.Reset()
	w.order, w.log, w.swaps, w.shown, w.asked, w.count, w.touched = nil, nil, nil, nil, nil, 0, 0
	w.given = map[string][][]byte{}
	w.plugged = map[string]bool{"101": true}
	for _, c := range w.cards {
		c.Touch()
	}
}

// PIN and Fingerprints are the answers of the person, which are part of the order.
func (w *azW) PIN(ctx context.Context, card, serial string) ([]byte, error) {
	w.order = append(w.order, "pin "+serial)
	return w.crunW.PIN(ctx, card, serial)
}

func (w *azW) Fingerprints(ctx context.Context, shown []ceremony.CompanyKeyMade) ([]byte, error) {
	w.order = append(w.order, "fingerprints")
	return w.crunW.Fingerprints(ctx, shown)
}

// sign is called while a signature waits for its touch.
func (w *azW) sign(serial, purpose string) {
	w.count++
	w.order = append(w.order, "sign "+serial+" "+purpose)
	if w.count == w.noTouch {
		w.cards[serial].NoTouch()
	}
}

type azCard struct {
	*rootcard.Card
	w               *azW
	serial, purpose string
}

func (c azCard) Unlock(ctx context.Context, pin []byte) error {
	c.w.given[c.serial] = append(c.w.given[c.serial], pin)
	return c.Card.Unlock(ctx, pin)
}

func (c azCard) Signer(ctx context.Context, spki []byte, touch func()) (crypto.Signer, error) {
	return c.Card.Signer(ctx, spki, func() {
		touch()
		c.w.sign(c.serial, c.purpose)
	})
}

func (w *azW) openOld(_ context.Context, serial uint32, _ int, purpose string) (ceremony.RootSignCard, error) {
	return w.openSign(serial, purpose)
}

func (w *azW) openNew(_ context.Context, serial uint32, _ int, purpose string) (ceremony.MainKeySignCard, error) {
	return w.openSign(serial, purpose)
}

func (w *azW) openSign(serial uint32, purpose string) (*azCard, error) {
	s := strconv.FormatUint(uint64(serial), 10)
	if !w.plugged[s] {
		return nil, rootcard.ErrNoCard
	}
	o := w.cards[s].Options(rootcard.JobSign)
	o.Purpose = purpose
	c, err := rootcard.Open(context.Background(), o)
	if err != nil {
		return nil, err
	}
	w.t.Cleanup(func() { _ = c.Close() })
	return &azCard{Card: c, w: w, serial: s, purpose: purpose}, nil
}

// add is a direct apply at the time now; fsys is in the place of the bundle of the run when it is not nil.
func (w *azW) add(now time.Time, fsys func(fsx.FS) fsx.FS) (*ceremony.Done, error) {
	w.t.Helper()
	env := cwEnv(now)
	found, plan, err := ceremony.FindCompanyAdd(ceremony.FindInput{FS: pfOpen(w.t, w.dir), Now: env.Now})
	if err != nil {
		return nil, err
	}
	if plan == nil {
		w.t.Fatalf("no adding is planned: %+v", found)
	}
	if w.plan, err = plan(env); err != nil {
		return nil, err
	}
	env.Out = ceremony.NewConsole(&w.console, &w.stdout)
	in := w.input()
	bundle := pfOpen(w.t, w.dir)
	if fsys != nil {
		bundle = fsys(bundle)
	}
	writer := &fsx.Writer{FS: bundle}
	w.t.Cleanup(func() { _ = writer.Close() })
	return ceremony.Run(w.ctx, ceremony.RunIn{Writer: writer, Env: env, Plan: w.plan, Wanted: found.Wanted, BundleDir: w.dir,
		Confirm: ceremony.Confirm{Flag: true, Digest: w.plan.SHA256},
		Company: ceremony.CompanyRunIn{Prompts: w, Management: in.Management, Open: in.Open, Sign: in.Sign, Birth: w.openBirth,
			SignKey: w.openNew, Old: w.openOld, RevocationDir: w.out}})
}

// azFiles are the bytes of the files under roots, trust, recovery and history, and of the sealed secrets.
func (w *azW) files() map[string]string {
	w.t.Helper()
	out := map[string]string{}
	for _, name := range crunNames(w.t, w.dir, "history", "recovery", "roots", "sealed", "trust") {
		data, err := os.ReadFile(filepath.Join(w.dir, filepath.FromSlash(name)))
		if err != nil {
			w.t.Fatal(err)
		}
		out[name] = string(data)
	}
	return out
}

// lostNothing holds that every file that stood before still stands with the same bytes, and that the keys of the old cards
// are where they were: each card still opens for its key and holds it.
func (w *azW) lostNothing(before map[string]string, keys map[string][]byte) {
	w.t.Helper()
	after := w.files()
	for name, data := range before {
		if after[name] != data {
			w.t.Errorf("%s is gone or changed", name)
		}
	}
	held := w.keys("101", "202")
	if len(keys) == 0 || len(held) != len(keys) {
		w.t.Errorf("the old cards hold %d keys, before %d", len(held), len(keys))
	}
	for at, spki := range held {
		if !bytes.Equal(spki, keys[at]) {
			w.t.Errorf("the key in %s is another one", at)
		}
	}
}

// keys are the public keys of the root keys on the cards, by serial and slot.
func (w *azW) keys(serials ...string) map[string][]byte {
	w.t.Helper()
	out := map[string][]byte{}
	for _, serial := range serials {
		c := w.cards[serial].Open(rootcard.JobSign)
		st, err := c.Look(context.Background())
		if err != nil {
			w.t.Fatal(err)
		}
		for _, s := range st.Slots {
			if s.Row == w.boardRow() && s.Key == rootcard.Yes {
				out[serial+" "+s.Column] = bytes.Clone(s.SPKI)
			}
		}
		_ = c.Close()
	}
	return out
}

// host asks a host that holds only the list of the birth about the list of the set.
func (w *azW) host(set string) rootlist.Verdict {
	w.t.Helper()
	read := func(name string) []byte {
		all, err := filepath.Glob(filepath.Join(w.dir, "trust", name))
		if err != nil || len(all) != 1 {
			w.t.Fatalf("%s: %q %v", name, all, err)
		}
		data, err := os.ReadFile(all[0])
		if err != nil {
			w.t.Fatal(err)
		}
		return data
	}
	held, err := rootlist.ParseHeld(read("1-*/root-list.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	return rootlist.Verify(rootlist.Signed{JSON: read(set + "-*/root-list.json"), JWS: read(set + "-*/root-list.jws")}, rootlist.HeldTrust(held), w.plan.Time)
}

// noSecrets holds that nothing of the new card is shown, in an error or in a file, beside what crunW holds.
func (w *azW) noSecrets(err error) {
	w.t.Helper()
	w.noSecretAnywhere(err)
	text := w.console.String()
	if err != nil {
		text += err.Error()
	}
	for name, data := range w.files() {
		if !strings.HasPrefix(name, "sealed/") {
			text += data
		}
	}
	for _, s := range []string{azPass, azPIN, azKey, w.puk} {
		if strings.Contains(text, s) {
			w.t.Error("a secret of the new card is shown")
		}
	}
	w.wipedAll()
}

var azAt = aoClock.AddDate(0, 3, 0)

func TestAzARootKeyIsAdded(t *testing.T) {
	w := azNew(t)
	before, keys := w.files(), w.keys("101", "202")
	done, err := w.add(azAt, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	w.lostNothing(before, keys)
	w.noSecrets(nil)
	// the plan says how many touches come, and only the new card is asked for one that is no key or signature
	said, proofs := 0, 0
	for l := range strings.Lines(w.console.String()) {
		if strings.HasPrefix(l, "touch ") {
			said++
			if want := fmt.Sprintf("touch %d of %d: touch the ", said, w.plan.Touches); !strings.HasPrefix(l, want) {
				t.Errorf("%q, want %q", l, want)
			}
			if strings.Contains(l, "to check its management key") {
				proofs++
			}
		}
	}
	if int64(said) != int64(w.plan.Touches) || proofs != 1 {
		t.Errorf("%d touches said of %d, %d for a management key", said, w.plan.Touches, proofs)
	}

	// both old cards are proven before the new one is asked, and the new keys are compared before anything signs
	proven, shown, first := slices.Index(w.order, "pin 303"), slices.Index(w.order, "fingerprints"), slices.IndexFunc(w.order, func(s string) bool { return strings.HasPrefix(s, "sign ") })
	if want := []string{"pin 101", "pin 202", "pin 303"}; proven != 2 || !slices.Equal(w.order[:3], want) || shown != 3 || first != 4 {
		t.Errorf("the order: %q", w.order)
	}
	var compared []string
	for _, k := range w.shown {
		compared = append(compared, k.Label+" "+k.Purpose)
	}
	if want := []string{"C x509-root", "C openpgp-primary", "C backup-recovery"}; !slices.Equal(compared, want) {
		t.Errorf("shown: %q", compared)
	}

	// the set, as check history and a host read it
	w.cleanHistory(2)
	if v := w.host("2"); !v.Accepted {
		t.Errorf("a host with the old list refuses the new one: check %d, %s", v.Check, v.Reason)
	}
	if !strings.HasPrefix(done.TrustSet, "trust/2-") || len(done.Roots) != 1 || done.Roots[0].Label != "C" {
		t.Errorf("done: %+v", done)
	}
	for _, name := range []string{"vouches/openpgp-C-by-A.pgp", "vouches/x509-C-by-A.pem"} {
		if _, err := os.Stat(filepath.Join(w.dir, filepath.FromSlash(done.TrustSet), filepath.FromSlash(name))); err != nil {
			t.Error(err)
		}
	}
	saSays(t, w.console.String(), "the root card root-a is proven, and nothing was changed on it", "the root card root-b is proven, and nothing was changed on it",
		"every host and user that trusts the company root", "ritueel verify root-list")
	saNotSaid(t, w.console.String(), files.SoftwarePairFile, "birth")
	if names := crunNames(t, w.out, "."); len(names) == 0 || slices.Contains(names, files.SoftwarePairFile) {
		t.Errorf("outside the bundle: %q", names)
	}
}

// stopped are the words of a stop. They name every sealed file that the run left.
func (w *azW) stopped(err error, before map[string]string) string {
	w.t.Helper()
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) {
		w.t.Fatalf("no stop: %v", err)
	}
	words := stop.Error()
	saNotSaid(w.t, words, "next birth", "a birth")
	for name := range w.files() {
		if _, old := before[name]; !old && strings.HasPrefix(name, "sealed/") && !strings.Contains(words, name) {
			w.t.Errorf("%s stands and is not named: %s", name, words)
		}
	}
	return words
}

// cleanHistory holds that check history has nothing to say of the bundle.
func (w *azW) cleanHistory(records int) {
	w.t.Helper()
	(&cwW{crunW: w.crunW}).clean(records)
}

// A stop at any signature leaves the keys of the company and its files as they were. close understands what stands, and the
// next adding, with a label that no key had, deletes what the stopped one left on the new card and ends.
func TestAzAStopAtAnyTouch(t *testing.T) {
	w := azNew(t)
	before, keys := w.files(), w.keys("101", "202")
	now, records := azAt, 1
	label := byte('C')
	for n := 1; ; n++ {
		w.fresh()
		w.wants(string(label), "")
		w.noTouch = n
		_, err := w.add(now, nil)
		if err == nil {
			// no signature has this number: every one was tried
			if n != w.count+1 || n < 9 {
				t.Errorf("%d signatures were tried of %d", n-1, w.count)
			}
			break
		}
		saSays(t, w.stopped(err, before), "stopped at sign", "the root keys A and B lost nothing", "a label is never used again", "of the card root-c")
		w.lostNothing(before, keys)
		w.noSecrets(err)
		if w.count != n {
			t.Errorf("signature %d: %d were asked", n, w.count)
		}
		// a second signature on the root list exists from the last one of the vouches on, and close is told by the attempt
		now = now.Add(time.Hour)
		out := qwCLI(t, qwCall{now: now}, "--dir", w.dir, "close", w.plan.Name, "--reason", "a test stop", "--confirm", w.plan.SHA256)
		if out.code != 0 {
			t.Fatalf("close after signature %d: %d %q %q", n, out.code, out.stdout, out.stderr)
		}
		records++
		w.cleanHistory(records)
		before = w.files()
		now = now.Add(time.Hour)
		if label++; label > 'Z' {
			t.Fatal("too many signatures")
		}
	}
	w.lostNothing(before, keys)
	w.cleanHistory(records + 1)
	if len(w.asked) == 0 {
		t.Error("nobody was asked for the delete of the keys that the stopped runs left")
	}
}

// A write that fails stops the run at every kind of file, and close understands what stands.
func TestAzAStopAtAFailedWrite(t *testing.T) {
	w := azNew(t)
	before, keys := w.files(), w.keys("101", "202")
	now, records, label := azAt, 1, byte('C')
	for _, x := range []struct{ part, step string }{
		{"attempt.json", ceremony.StepAttempt}, {"births.jsonl", ceremony.StepAttempt}, {"sealed/cards", ceremony.StepSeal},
		{"roots/", ceremony.StepArtifacts}, {"recovery-pair.json", ceremony.StepArtifacts}, {"trust/", ceremony.StepArtifacts}, {"transcript.txt", ceremony.StepTranscript},
		{"record.json", ceremony.StepRecord},
	} {
		w.fresh()
		w.wants(string(label), "")
		fail := azFault(x.part)
		_, err := w.add(now, func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: fail} })
		var stop *ceremony.StoppedError
		if !errors.As(err, &stop) || stop.Step != x.step || fail.fired == "" {
			t.Fatalf("%s: %v, at %q", x.part, err, fail.fired)
		}
		w.stopped(err, before)
		w.lostNothing(before, keys)
		w.noSecrets(err)
		now = now.Add(time.Hour)
		if stop.Attempt {
			out := qwCLI(t, qwCall{now: now}, "--dir", w.dir, "close", w.plan.Name, "--reason", "a test stop", "--confirm", w.plan.SHA256)
			if out.code != 0 {
				t.Fatalf("%s: close: %d %q %q", x.part, out.code, out.stdout, out.stderr)
			}
			records++
			label++
		}
		w.cleanHistory(records)
		before = w.files()
		now = now.Add(time.Hour)
	}
}

// azFault fails the first write of the run to a path that has the part.
func azFault(part string) *qsFSState {
	st := &qsFSState{kind: "write", err: errors.New("test: the disk is gone")}
	st.onAny = func(kind, desc string) {
		st.mu.Lock()
		defer st.mu.Unlock()
		// the plan folder holds copies of files of the bundle, under history/<name>/wanted
		if st.at == 0 && kind == "write" && strings.Contains(desc, part) && !strings.Contains(desc, "/wanted/") {
			st.at = st.writes + 1
		}
	}
	return st
}

// Every root key of the company signs the next list, so a card that does not come stops the run before anything is written.
func TestAzACardThatDoesNotCome(t *testing.T) {
	w := azNew(t)
	before := w.files()
	w.swapDoes = func(ask ceremony.CompanySwap) error {
		if ask.Serial != "202" {
			w.plugged = map[string]bool{ask.Serial: true}
		}
		return nil // the person says that it is in, and it is not
	}
	_, err := w.add(azAt, nil)
	var r *ceremony.RefusedError
	if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonRootAbsent}) {
		t.Fatalf("%v", err)
	}
	saSays(t, r.Msg, "the card of the key B", "revoke its key first", "nothing was written")
	if after := w.files(); len(after) != len(before) {
		t.Errorf("%d files, and %d before", len(after), len(before))
	}
	if len(w.shown) != 0 || w.count != 0 {
		t.Errorf("the run went on: %q", w.order)
	}
	w.noSecrets(err)
}

// The person says that the new keys are not those of the card: nothing vouches for them.
func TestAzNoVouchForAKeyThatIsNotCompared(t *testing.T) {
	w := azNew(t)
	before, keys := w.files(), w.keys("101", "202")
	w.typed = "no"
	_, err := w.add(azAt, nil)
	saSays(t, w.stopped(err, before), "the root keys A and B lost nothing")
	if w.count != 0 {
		t.Errorf("signed: %q", w.order)
	}
	w.lostNothing(before, keys)
	w.noSecrets(err)
}

// A wrong PIN of an old card costs one try and stops the run before anything of the new key is asked for.
func TestAzAWrongPINOfAnOldCard(t *testing.T) {
	w := azNew(t)
	before := w.files()
	w.pins["202"] = "00000000"
	_, err := w.add(azAt, nil)
	if err == nil || !strings.Contains(err.Error(), "nothing was written") {
		t.Fatalf("%v", err)
	}
	if after := w.files(); len(after) != len(before) || slices.Contains(w.order, "pin 303") {
		t.Errorf("the run went on: %q", w.order)
	}
	w.noSecrets(err)
}

// The old keys sign with the purposes that the plan names, and never make a key.
func TestAzTheOldCardsOnlySign(t *testing.T) {
	w := azNew(t)
	w.calls = nil // those of the birth of A and B
	if _, err := w.add(azAt, nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range w.calls {
		if !strings.HasPrefix(c, "303/") && c != "fingerprints" {
			t.Errorf("a birth was tried on an old card: %s", c)
		}
	}
	signed := map[string]int{}
	for _, o := range w.order {
		if s, ok := strings.CutPrefix(o, "sign "); ok {
			signed[s]++
		}
	}
	// A vouches twice, signs its next CRL and the root list; B signs the root list
	if signed["101 "+port.PurposeOpenPGPPrimary] != 1 || signed["202 "+port.PurposeOpenPGPPrimary] != 0 || signed["202 "+port.PurposeX509Root] != 1 {
		t.Errorf("signatures: %v", signed)
	}
}
