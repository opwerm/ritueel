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
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The tests of the first main keys of a person who had no key before (record 0027), on simulated cards: both root cards are adopted, both keys are born,
// and the bundle lives on without any key directory. The names have FirstBirth.

// fbNew is the bundle of such a person before anything ran, with the two root cards.
func fbNew(t *testing.T) *mrW {
	t.Helper()
	w := cgAt(t, t.TempDir())
	w.write("ritueel.yaml", strings.Replace(string(w.read("ritueel.yaml")), "software]", "piv]", 1))
	w.write("want/roots/openpgp.yaml", neRoot(""))
	w.rcCard("root-a", "101", "")
	w.rcCard("root-b", "202", "")
	m := &mrW{cgW: w, revDir: t.TempDir(), pass: rrPass, pins: slices.Clone(mmkPINs), answer: "yes", calls: &mmkRun{t: t}}
	for i, serial := range []uint32{101, 202} {
		m.cards = append(m.cards, rootcardtest.New(t, rootcardtest.Options{Serial: serial, PIN: string(mmkPINs[i])}))
	}
	return m
}

// fbAdopt adopts the root card that is due, which is the card number i.
func (m *mrW) fbAdopt(i int) *ceremony.Done {
	m.t.Helper()
	_, done, err := (&rrW{cgW: m.cgW, card: m.cards[i], otp: &rrOTP{serial: []uint32{101, 202}[i]}}).adopt(rrSomeone())
	if err != nil {
		m.t.Fatalf("the adoption of root card %d: %v\n%s", i, err, m.console)
	}
	m.clean("after the adoption of a root card")
	return done
}

// fbCards is [fbNew] with both root cards adopted: the birth is due.
func fbCards(t *testing.T) *mrW {
	t.Helper()
	m := fbNew(t)
	m.fbAdopt(0)
	m.fbAdopt(1)
	m.now = m.now.Add(time.Hour)
	m.ride = m.fbInput
	m.console.Reset()
	return m
}

// fbInput gives the run what the command gives it for such a person: no key directory and nobody who knows a passphrase of a key file.
func (m *mrW) fbInput(in *ceremony.RunIn) {
	in.KeyDir, in.Passphrases = "", nil // the revocation folder is judged against the folder of the bundle
	in.MainKeys = m.input()
}

// fbWords fails the test when a text speaks to such a person of an adoption of a key, or of an old key.
func fbWords(t testing.TB, what, text string) {
	t.Helper()
	// close says of every birth what it did not look at
	text = strings.ReplaceAll(text, "this command did not look at any card or key directory", "")
	for _, s := range []string{"adopted key", "old key", "adoption of the key", "the adoption", "key directory", "key file", "--key-dir"} {
		if strings.Contains(text, s) {
			t.Errorf("%s: the words say %q:\n%s", what, s, text)
		}
	}
}

// fbKeys are the main keys of the state with their roles.
func fbKeys(st *personalstate.State) string {
	var out []string
	for _, k := range st.MainKeys {
		out = append(out, k.Label+" "+string(k.Role))
	}
	return strings.Join(out, ", ")
}

func TestTheFirstBirthOfAPersonWithNoKeyBefore(t *testing.T) {
	m := fbNew(t)
	found := m.suFind()
	if !found.AdoptsCard() || found.Adopted() || found.BearsMainKeys() {
		t.Fatalf("the first ceremony is not the adoption of a root card: %v, notes %v", found.Applies, found.Notes)
	}
	first := m.fbAdopt(0)
	if rec := m.record(first.Ceremony); rec.PrevRecordSHA256 != "" || rec.Version != 1 || rec.NoEarlierKey {
		t.Errorf("the record of the first root card: version %d, prev %q, no_earlier_key %t", rec.Version, rec.PrevRecordSHA256, rec.NoEarlierKey)
	}
	m.fbAdopt(1)
	fbWords(t, "the root cards", m.console.String())
	m.console.Reset()
	m.now = m.now.Add(time.Hour)
	m.ride = m.fbInput

	p, done, err := m.birth()
	if err != nil {
		t.Fatalf("the birth: %v\n%s", err, m.console)
	}
	m.clean("after the birth")
	m.noSecret(nil)
	fbWords(t, "the birth", m.console.String())
	if !slices.Equal(m.asked, []string{"sealed", "sealed", "pin root-a", "pin root-b", "yes"}) {
		t.Errorf("asked %v", m.asked)
	}
	b := p.MainKeyBirth
	if !b.NoEarlierKey || b.Adopted != nil || b.Certifier != nil || b.OverlapUntil != "" || len(b.Keys) != 2 {
		t.Errorf("the plan of the birth: %+v", b)
	}
	rec := m.record(p.Name)
	if rec.Version != 2 || !rec.NoEarlierKey || rec.OverlapUntil != "" || len(rec.Revocations) != 4 || rec.TrustSequence != 1 {
		t.Errorf("the record: version %d, no_earlier_key %t, overlap %q, %d revocations, sequence %d", rec.Version, rec.NoEarlierKey, rec.OverlapUntil, len(rec.Revocations), rec.TrustSequence)
	}
	if len(done.Roots) != 2 || !strings.HasPrefix(done.TrustSet, "trust/1-") {
		t.Errorf("roots %+v, set %q", done.Roots, done.TrustSet)
	}
	// only a file that says no_earlier_key is of version 2 (record 0033, rule 5)
	m.fbVersions(p, 2, map[string]int64{"B": 2, "C": 1})
	st := m.state()
	if !st.NoEarlierKey || fbKeys(st) != "B published, C standby" {
		t.Errorf("the state: no earlier key %t, %s", st.NoEarlierKey, fbKeys(st))
	}
	if f := m.suFind(); len(f.Applies) != 0 || !f.Adopted() {
		t.Errorf("something is due after the birth: %v, notes %v", f.Applies, f.Notes)
	}
	for _, args := range [][]string{{"status"}, {"check", "history"}} {
		if out := m.cli("", args...); out.code != 0 {
			t.Errorf("%v: %d %s %s", args, out.code, out.stdout, out.stderr)
		}
	}
}

// fbVersions wants the plan that the ceremony kept, and the root.json of each key, in the version.
func (m *mrW) fbVersions(p *ceremony.PlanOut, plan int64, roots map[string]int64) {
	m.t.Helper()
	kept, err := files.ReadPlan(m.read("history/" + p.Name + "/" + files.PlanFile))
	if err != nil || kept.Version != plan {
		m.t.Errorf("the plan of %s: %+v, %v, want version %d", p.Name, kept, err, plan)
	}
	for label, want := range roots {
		if r, err := files.ReadRootJSON(m.read("roots/" + label + "/" + files.RootJSONFile)); err != nil || r.Version != want {
			m.t.Errorf("the root.json of %s: %+v, %v, want version %d", label, r, err, want)
		}
	}
}

// fbAgain closes a stopped birth and bears both keys, with new labels when the birth left files of its keys.
func (m *mrW) fbAgain(p *ceremony.PlanOut) {
	m.t.Helper()
	if out := m.close(p.Name); out.code != 0 {
		m.t.Fatalf("close: %d %s %s", out.code, out.stdout, out.stderr)
	} else {
		fbWords(m.t, "close", out.stdout+out.stderr)
	}
	m.clean("after the close")
	if m.exists("roots/B") || m.exists("roots/C") {
		if _, err := m.find(); err == nil || !slices.Contains(rrReasons(err), ceremony.ReasonBirthStopped) {
			m.t.Fatalf("labels with files of a closed birth are not refused: %v", err)
		}
		m.mkyRoot("label: B", "label: D")
		m.mkyRoot("label: C", "label: E")
	}
	m.answer, m.onSigns, m.onYes, m.birthErr, m.signErr, m.lineHook, m.fsst.onOp = "yes", nil, nil, nil, nil, nil, nil
	m.fsst.onAny, m.fsst.at = nil, 0
	for _, c := range m.cards {
		c.Touch()
		c.Insert()
	}
	m.now = m.now.Add(time.Hour)
	m.revDir = m.t.TempDir()
	m.console.Reset()
	_, done, err := m.birth()
	if err != nil {
		m.t.Fatalf("the birth after the close: %v\n%s", err, m.console)
	}
	fbWords(m.t, "the birth after the close", m.console.String())
	m.clean("after the second birth")
	if st := m.state(); !st.NoEarlierKey || len(st.MainKeys) != 2 || len(done.Roots) != 2 {
		m.t.Errorf("the state after the second birth: %d keys", len(st.MainKeys))
	}
}

func TestTheFirstBirthIsRunAgainAfterEveryStop(t *testing.T) {
	missed := func(at int) func(m *mrW) {
		return func(m *mrW) {
			m.onSigns = func(n int) {
				if n == at {
					m.cards[0].NoTouch()
					m.cards[1].NoTouch()
				}
			}
		}
	}
	cases := map[string]struct {
		change func(m *mrW)
		step   string
	}{
		"the first card is pulled before its key": {func(m *mrW) {
			m.cards[0].PullBefore(rootcardtest.Point{Command: rootcardtest.GenerateKey})
		}, ceremony.StepMainKeyBirth},
		"the second card is pulled after its key": {func(m *mrW) {
			m.cards[1].PullAfter(rootcardtest.Point{Command: rootcardtest.GenerateKey})
		}, ceremony.StepMainKeyBirth},
		"no at the fingerprints":           {func(m *mrW) { m.answer = "no" }, ceremony.StepMainKeyShow},
		"a missed touch, first signature":  {missed(3), ceremony.StepMainKeySign},
		"a missed touch, fourth signature": {missed(4), ceremony.StepMainKeySign},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			m := fbCards(t)
			c.change(m)
			p, msg := m.stopped(c.step)
			fbWords(t, "the stop", msg)
			m.fbAgain(p)
		})
	}
}

// Each touch of the birth that is missed is a stop that tells its line. Before the first key nothing is to be closed; after it, the attempt is closed
// and both keys are born again.
func TestTheFirstBirthIsRunAgainAfterAStopAtEachTouch(t *testing.T) {
	x := evBirthOf(fbCards(t))
	p, err := x.run()
	if err != nil {
		t.Fatalf("%v\n%s", err, x.w.console)
	}
	evIs(t, p, p.Plan.Touches,
		"check-management-key|root-a|B||0-0|1", "check-management-key|root-b|C||0-0|1",
		"write-placeholder|root-a|B||0-0|1", "make-key|root-a|B||0-0|1", "write-placeholder|root-b|C||0-0|1", "make-key|root-b|C||0-0|1",
		"sign-own-names|root-a|B||1-1|1", "sign-end-notices|root-a|B||2-3|2", "sign-own-names|root-b|C||4-4|1", "sign-end-notices|root-b|C||5-6|2",
		"certify-key|root-a|B|C|7-7|1")
	touches := int(p.Plan.Touches)
	for n := 1; n <= touches; n++ {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			m := fbCards(t)
			x := evBirthOf(m)
			e := evOn(t, x.w)
			e.missAt, e.miss = n, x.miss
			p, err := x.run()
			if err == nil {
				t.Fatalf("the run went on without the touch %d", n)
			}
			e.are("stopped", evStop(p.Lines(), n))
			fbWords(t, "the stop", err.Error())
			m.events = nil
			if !m.exists("history/" + p.Name + "/attempt.json") {
				if n > 2 {
					t.Error("a key was made and there is no attempt")
				}
				for _, c := range m.cards {
					c.Touch()
				}
				m.now = m.now.Add(time.Hour)
				if _, _, err := m.birth(); err != nil {
					t.Fatalf("the birth after a touch that nothing followed: %v", err)
				}
				return
			}
			m.fbAgain(p)
		})
	}
}

// The first root card is the first record of the bundle. Its stopped adoption is closed and finished, with the same secrets.
func TestTheFirstRootCardOfAPersonWithNoKeyBeforeIsFinishedAfterAStop(t *testing.T) {
	m := fbNew(t)
	w := &rrW{cgW: m.cgW, card: m.cards[0], otp: &rrOTP{serial: 101}}
	w.card.PullAfter(rootcardtest.Point{Command: rootcardtest.ChangeReference})
	p, _, err := w.adopt(rrSomeone())
	w.stopped("the card is pulled", err, ceremony.StepSetPUK, "ritueel close "+p.Name)
	fbWords(t, "the stop", err.Error())
	w.card.Insert()
	if out := m.cli("", "status"); !strings.Contains(out.stdout, p.Name) {
		t.Errorf("status does not name the open attempt: %s", out.stdout)
	}
	w.finish("the first root card", p.Name, rrSomeone())
	fbWords(t, "the root card", m.console.String())
	if out := m.cli("", "status"); out.code != 0 || !strings.Contains(out.stdout, "holds no main key yet") {
		t.Errorf("status after it: %d %s %s", out.code, out.stdout, out.stderr)
	}
	m.fbAdopt(1)
	if !m.suFind().BearsMainKeys() {
		t.Error("the birth is not due after both root cards")
	}
}

// What a stopped birth left: a file that nobody listed is refused, and the adoption of a key in this bundle too, since its first trust set stands.
func TestWhatAStoppedFirstBirthLeavesInTheBundle(t *testing.T) {
	m := fbCards(t)
	mrFailWrite(m, "record.json")
	p, _, err := m.birth()
	if err == nil {
		t.Fatal("the birth did not stop")
	}
	m.fsst.onAny, m.fsst.at = nil, 0
	if out := m.close(p.Name); out.code != 0 {
		t.Fatalf("close: %d %s %s", out.code, out.stdout, out.stderr)
	}
	m.mkyRoot("label: B", "label: D")
	m.mkyRoot("label: C", "label: E")
	if !m.suFind().BearsMainKeys() {
		t.Fatal("the birth is not due with new labels")
	}
	if out := m.cli("", "status"); out.code != 0 || !strings.Contains(out.stdout, "ritueel does not use them") {
		t.Errorf("status: %d %s %s", out.code, out.stdout, out.stderr)
	} else {
		fbWords(t, "status", out.stdout)
	}
	born := string(m.read("want/roots/openpgp.yaml"))
	m.write("want/roots/openpgp.yaml", "version: 1\nkind: openpgp\nencryption: false\nkeys:\n  - {label: A, role: adopted, fingerprint: \""+strings.Repeat("a1", 20)+"\", valid_until: \"2028-01-02\"}\n")
	if found, err := m.find(); !slices.Contains(rrReasons(err), ceremony.ReasonFilesStand) || !strings.Contains(err.Error(), "adopt your key in a new bundle") {
		t.Errorf("the adoption of a key: %+v, %v", found, err)
	}
	m.write("want/roots/openpgp.yaml", born)
	m.write("roots/X/root.json", "{}")
	if found, err := m.find(); !slices.Contains(rrReasons(err), ceremony.ReasonFilesStand) || !strings.Contains(err.Error(), "roots/X") {
		t.Errorf("a file that no record lists: %+v, %v", found, err)
	}
}

// A write that fails, in the root files, in the trust set and at the record: the bundle is closed and the keys are born again.
func TestTheFirstBirthIsRunAgainAfterAWriteThatFailed(t *testing.T) {
	for _, part := range []string{"roots/", "trust/", "record.json"} {
		t.Run(part, func(t *testing.T) {
			m := fbCards(t)
			mrFailWrite(m, part)
			p, _, err := m.birth()
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) {
				t.Fatalf("no stop: %v", err)
			}
			fbWords(t, "the stop", stop.Msg)
			m.fbAgain(p)
		})
	}
}

// A bundle in which the birth of the first keys was lost is not a bundle in which it never was.
func TestTheFirstBirthThatIsMissingIsNotANewStart(t *testing.T) {
	m := fbCards(t)
	p, _, err := m.birth()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(m.dir(), "history", p.Name)); err != nil {
		t.Fatal(err)
	}
	if found, err := m.find(); err == nil {
		t.Errorf("a bundle that lost its birth is planned: %v", found.Applies)
	}
}

// fbLife is the bundle after the birth, with what the kit of a binding under the published key needs.
func fbLife(t *testing.T) *rkW {
	t.Helper()
	m := fbCards(t)
	if _, _, err := m.birth(); err != nil {
		t.Fatalf("the birth: %v\n%s", err, m.console)
	}
	return &rkW{mrW: m, rootPIN: bytes.Clone(mmkPINs[0])}
}

// fbDaily sets up a new day card, binds two daily keys on it, makes the encryption key that the root file asks for and loads it. It returns the time
// of the binding.
func (w *rkW) fbDaily(card, serial, suffix string) time.Time {
	w.t.Helper()
	w.suCard(card, serial, "")
	w.day = cdNewCard(w.t, w.now, openpgpcardtest.Options{Serial: serial, AdminPIN: "12345678"})
	number, err := strconv.ParseInt(serial, 10, 64)
	if err != nil {
		w.t.Fatal(err)
	}
	w.day.proof = func(f attesttest.CardFields) attesttest.CardFields {
		return f.With(attesttest.CardSerial, attesttest.Integer(w.t, number))
	}
	w.ride, w.asNew = nil, true
	if _, _, err := w.suRun(&suHand{card: w.day.card}, suPerson()); err != nil {
		w.t.Fatalf("the set-up of the card %s: %v\n%s", card, err, w.console)
	}
	w.fbSaid("the set-up")
	w.day.sealed = []string{suPass}
	for name, capability := range map[string]string{"ssh": "authenticate", "work": "sign"} {
		w.write("want/delegations/"+name+suffix+".yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: "+capability+"\ncard: "+card+"\ntouch: on\n")
	}
	w.ride = w.inputs
	p, _, err := w.planRun()
	if err != nil {
		w.t.Fatalf("the binding on the card %s: %v\n%s", card, err, w.console)
	}
	bound := w.now
	if rec := w.record(p.Name); rec.Version != 1 || rec.NoEarlierKey {
		w.t.Errorf("the record of the binding: version %d, no_earlier_key %t", rec.Version, rec.NoEarlierKey)
	}
	w.fbSaid("the binding")

	w.cgW.again = true
	w.ekMakeOnce()
	w.fbSaid("the encryption key")
	if _, _, err := w.ldRun(&suHand{card: w.day.card}, ldPerson()); err != nil {
		w.t.Fatalf("the load on the card %s: %v\n%s", card, err, w.console)
	}
	w.ride = w.inputs
	w.fbSaid("the load")
	if found := w.suFind(); len(found.Applies) != 0 {
		w.t.Errorf("something is due after the load: %v, %v", found.Applies, found.Notes)
	}
	return bound
}

// ekMakeOnce makes the encryption key that is due.
func (w *rkW) ekMakeOnce() {
	w.t.Helper()
	if _, _, err := w.ekMake(mkPerson()); err != nil {
		w.t.Fatalf("the encryption key: %v\n%s", err, w.console)
	}
}

// fbSaid ends one step of the life: the history is clean, and the words of the step fit such a person.
func (w *rkW) fbSaid(what string) {
	w.t.Helper()
	w.clean("after " + what)
	fbWords(w.t, what, w.console.String())
	w.console.Reset()
}

func TestTheFirstBirthAndTheWholeLifeAfterIt(t *testing.T) {
	w := fbLife(t)
	w.write("want/roots/openpgp.yaml", strings.Replace(neRoot(""), "encryption: false", "encryption: true", 1))
	bound := w.fbDaily(rkDayCard, suSerial, "")

	// the renewal, ten months later
	w.now = bound.AddDate(0, 10, 0)
	rn := &rnW{rkW: w, bound: bound}
	rp, rfound := rn.plan()
	if _, err := rn.renew(rp, rfound); err != nil {
		t.Fatalf("the renewal: %v\n%s", err, w.console)
	}
	w.fbSaid("the renewal")

	// the published root card is lost: B is revoked, and the standby C takes over
	w.fbTakeover()

	// the daily keys and the encryption key are made again, under C, on a new day card
	w.rootPIN, w.rootAt = bytes.Clone(mmkPINs[1]), 1
	w.fbDaily("day-two", "23456789", "-two")

	// D is born behind C
	w.rootPIN = nil
	w.fbStandby()
	if found := w.suFind(); len(found.Applies) != 0 {
		t.Errorf("something is due at the end: %v, %v", found.Applies, found.Notes)
	}
	for _, args := range [][]string{{"status"}, {"check", "history"}} {
		out := w.cli("", args...)
		if out.code != 0 {
			t.Errorf("%v: %d %s %s", args, out.code, out.stdout, out.stderr)
		}
		fbWords(t, strings.Join(args, " "), out.stdout+out.stderr)
	}
}

// fbRootC is the root file after the takeover, as the words of the revoke ask for it, with one more entry.
func fbRootC(more string) string {
	return "version: 1\nkind: openpgp\nencryption: true\nencryption_generation: 2\nkeys:\n" +
		"  - {label: C, role: published, card: root-b, replaces: none, user_ids: [quokka@example.org]}\n" + more
}

// fbTakeover revokes B with its file and has C take over.
func (w *rkW) fbTakeover() {
	t := w.t
	t.Helper()
	b := w.state().Published()
	file, err := os.ReadFile(filepath.Join(w.revDir, b.Fingerprint+".compromised.asc"))
	if err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(time.Hour)
	if _, err := ceremony.Revoke(context.Background(), ceremony.RevokeIn{Writer: &fsx.Writer{FS: w.fs()}, Env: w.env(b.Fingerprint[:8]), Label: "B", Reason: openpgp.Compromised, File: file}); err != nil {
		t.Fatalf("revoke: %v\n%s", err, w.console)
	}
	for _, s := range []string{"take the entry of key B out of keys, give key C role: published with replaces: none,", "due: a new standby key behind key C"} {
		if !strings.Contains(w.console.String(), s) {
			t.Errorf("the words of the revoke miss %q:\n%s", s, w.console)
		}
	}
	w.fbSaid("the revoke")
	w.write("want/roots/openpgp.yaml", fbRootC(""))
}

// fbStandby adopts a third root card and bears the new standby D on it, which C certifies.
func (w *rkW) fbStandby() {
	t := w.t
	t.Helper()
	third := rootcardtest.New(t.(*testing.T), rootcardtest.Options{Serial: 303, PIN: string(mmoPIN)})
	w.rcCard("root-c", "303", "")
	w.write("want/roots/openpgp.yaml", fbRootC(msrEntryD))
	if _, _, err := (&rrW{cgW: w.cgW, card: third, otp: &rrOTP{serial: 303}}).adopt(rrSomeone()); err != nil {
		t.Fatalf("the adoption of root-c: %v\n%s", err, w.console)
	}
	w.fbSaid("the adoption of the third root card")
	w.now = w.now.Add(time.Hour)
	s := &msrW{mrW: w.mrW, label: "D", published: 202, cards: map[uint32]*rootcardtest.Card{101: w.cards[0], 202: w.cards[1], 303: third}}
	w.revDir = t.TempDir()
	w.ride = func(in *ceremony.RunIn) {
		in.KeyDir, in.Passphrases = "", nil
		in.MainKeys = s.input()
	}
	p, done, err := s.bear()
	if err != nil {
		t.Fatalf("the new standby: %v\n%s", err, w.console)
	}
	rec := w.record(p.Name)
	if len(done.Roots) != 1 || rec.Version != 1 || rec.NoEarlierKey || !p.MainKeyBirth.NoEarlierKey {
		t.Errorf("the birth of the standby: roots %+v, version %d", done.Roots, rec.Version)
	}
	w.fbVersions(p, 2, map[string]int64{"D": 1})
	w.fbSaid("the new standby")
	if st := w.state(); !strings.Contains(fbKeys(st), "C published") || !strings.Contains(fbKeys(st), "D standby") || st.StandbyDue() {
		t.Errorf("the state after the takeover: %s", fbKeys(st))
	}
}
