package ceremony_test

// A person replaces their main keys (record 0035) on simulated cards: B is the published key and C its standby. One ceremony bears D and E on two
// more root cards, and B certifies both on its own card. A stop at any touch or write is closed, and the birth runs again. The names start with np.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

var (
	npPINs = [][]byte{[]byte("66442200"), []byte("99118822")}
	npKeys = [][]byte{bytes.Repeat([]byte{0x31, 0x7b, 0xd4}, 8), bytes.Repeat([]byte{0x6c, 0x08, 0xe2}, 8)}
)

const (
	npD, npE = uint32(404), uint32(505) // the serial numbers of root-d and root-e
	npUntil  = "2027-01-31"
	npTouch  = 15
)

// npW is a bundle whose new pair is due, with the card of the published key and the two new root cards.
type npW struct {
	*mrW
	cards  map[uint32]*rootcardtest.Card // 101 is root-a with the key B
	tree0  []qwEntry
	now0   time.Time
	first  string // the label of the new published key
	second string
	onLine func(console string)
	wrong  string // the card for which a wrong PIN is typed
}

// npRoot is the root file that asks for the pair. old is the entry of the key B, which may stay.
func npRoot(first, second, until, old string) string {
	return "version: 1\nkind: openpgp\nencryption: false\nkeys:\n" + old +
		"  - {label: " + first + ", role: published, card: root-d, replaces: B, overlap_until: \"" + until + "\", user_ids: [quokka@example.org]}\n" +
		"  - {label: " + second + ", role: standby, card: root-e, user_ids: [quokka@example.org]}\n"
}

// npAdopt writes the history of the adoption of a root card with its sealed file under mrPass.
func (m *mrW) npAdopt(card, serial string, key []byte) {
	m.t.Helper()
	folder := m.now.Add(time.Hour).UTC().Format("20060102T150405Z") + "-apply"
	data := mrSealed(m.t, card, serial, folder, 1, key)
	ref := files.FileRef{Path: files.SealedCardPath(card, files.Digest(data)), SHA256: files.Digest(data)}
	m.rcCard(card, serial, "")
	m.rcWrite(rcAdoption{card: card, serial: serial, gen: 1, file: &ref, dirty: true})
	m.write(ref.Path, string(data))
	m.clean("the adoption of " + card)
}

// npOf makes the pair due in a bundle whose published key B is on the first card of m.
func npOf(m *mrW) *npW {
	m.t.Helper()
	w := &npW{mrW: m, first: "D", second: "E"}
	m.npAdopt("root-d", "404", npKeys[0])
	m.npAdopt("root-e", "505", npKeys[1])
	w.write("want/roots/openpgp.yaml", npRoot("D", "E", npUntil, ""))
	m.now = m.now.Add(time.Hour)
	m.pass = mrPass
	m.ride = func(in *ceremony.RunIn) {
		in.KeyDir, in.Passphrases = "", nil // a new pair needs no key file
		in.MainKeys = w.input()
	}
	m.lineHook = func() error {
		if w.onLine != nil {
			w.onLine(m.console.String())
		}
		return nil
	}
	w.tree0, w.now0 = qwSnapshot(m.t, m.root), m.now
	w.fresh()
	return w
}

// npNew is the bundle of a person who had no key before the first birth, with the new pair due.
func npNew(t *testing.T) *npW {
	t.Helper()
	m := fbCards(t)
	if _, _, err := m.birth(); err != nil {
		t.Fatalf("the first birth: %v\n%s", err, m.console)
	}
	return npOf(m)
}

// fresh takes two new root cards out of their boxes and forgets what was asked.
func (w *npW) fresh() {
	t := w.t
	t.Helper()
	w.cards = map[uint32]*rootcardtest.Card{101: w.mrW.cards[0]}
	for i, serial := range []uint32{npD, npE} {
		w.cards[serial] = rootcardtest.New(t.(*testing.T), rootcardtest.Options{Serial: serial, PIN: string(npPINs[i]), PUK: "87654321", ManagementKey: npKeys[i], ManagementKeyTouch: true})
	}
	w.calm()
	w.asked, w.calls.log, w.deletes = nil, nil, nil
	w.revDir = t.TempDir()
	w.console.Reset()
}

// calm takes away what a test did to stop a run.
func (w *npW) calm() {
	w.onLine, w.answer, w.onYes, w.wrong = nil, "yes", nil, ""
	w.fsst.onOp, w.fsst.onAny, w.fsst.at = nil, nil, 0
	for _, c := range w.cards {
		c.Insert()
		c.Touch()
	}
}

// restore puts the bundle and the two new cards back as they were before the birth.
func (w *npW) restore() {
	w.t.Helper()
	w.root, w.now, w.first, w.second = qwRestore(w.t, w.tree0), w.now0, "D", "E"
	w.fresh()
}

func (w *npW) input() ceremony.MainKeysIn {
	in := w.mrW.input()
	open := func(serial uint32, job rootcard.Job) (*mmkCard, error) {
		c, err := rootcard.Open(context.Background(), w.cards[serial].Options(job))
		if err != nil {
			return nil, err
		}
		w.t.Cleanup(func() { _ = c.Close() })
		return &mmkCard{r: w.calls, label: map[uint32]string{101: "B", npD: w.first, npE: w.second}[serial], c: c}, nil
	}
	in.Prompts = w
	in.Ports = func() ([]string, error) {
		if w.usb != nil {
			return w.usb.ports()
		}
		return []string{"3-1", "3-2", "3-3"}, nil
	}
	in.Management = func(_ context.Context, serial openpgpapp.Serial) (ceremony.ManagementSession, error) {
		if w.usb != nil {
			if err := w.usb.find(fmt.Sprint(uint32(serial))); err != nil {
				return nil, err
			}
		}
		return rrSession{o: &rrOTP{}, info: mgmtapp.Info{Serial: serial, USB: mgmtapp.Interface{Enabled: mgmtapp.AppPIV}}}, nil
	}
	in.Birth = func(_ context.Context, serial uint32, _ int) (ceremony.MainKeyBirthCard, error) {
		c, err := open(serial, rootcard.JobBirth)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	in.Sign = func(_ context.Context, serial uint32, _ int) (ceremony.MainKeySignCard, error) {
		c, err := open(serial, rootcard.JobSign)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	return in
}

func (w *npW) PIN(_ context.Context, card, _ string) ([]byte, error) {
	w.asked = append(w.asked, "pin "+card)
	if card == w.wrong {
		return []byte("13572468"), nil
	}
	return bytes.Clone(map[string][]byte{"root-a": mmkPINs[0], "root-d": npPINs[0], "root-e": npPINs[1]}[card]), nil
}

// npSetFiles are the files of a trust set by their names below it.
func (w *npW) npSetFiles(dir string) map[string][]byte {
	w.t.Helper()
	out := map[string][]byte{}
	for _, e := range qwSnapshot(w.t, w.root) {
		if _, name, ok := strings.Cut(filepath.ToSlash(e.rel), dir+"/"); ok && !e.dir {
			out[name] = e.data
		}
	}
	return out
}

// held holds a birth that ended: D is the published key, B the one that it replaces, and E the standby of D; every file of the old set is in the new
// one, and nothing was changed on the card of B.
func (w *npW) held(what string, p *ceremony.PlanOut, done *ceremony.Done, old map[string][]byte, writesOfB int) {
	t := w.t
	t.Helper()
	w.clean(what)
	w.noSecret(nil)
	st := w.state()
	pub, was, standby := st.Published(), st.Replaced(), st.LiveStandby()
	if pub == nil || pub.Label != w.first || was == nil || was.Label != "B" || standby == nil || standby.Label != w.second || st.StandbyDue() {
		t.Fatalf("%s: the keys are %s, a standby due %t", what, fbKeys(st), st.StandbyDue())
	}
	if day := pub.OverlapUntil.Format(time.DateOnly); day != npUntil {
		t.Errorf("%s: the overlap ends on %q", what, day)
	}
	now := w.npSetFiles(done.TrustSet)
	for name, data := range old {
		if !bytes.Equal(now[name], data) {
			t.Errorf("%s: the file %s of the old set changed", what, name)
		}
	}
	// two certificates in two forms, and three certifications
	if len(now) != len(old)+7 {
		t.Errorf("%s: the new set has %d files, the old one %d", what, len(now), len(old))
	}
	for _, v := range []string{w.first + "-by-B", w.second + "-by-B", w.second + "-by-" + w.first} {
		if now["vouches/openpgp-"+v+".pgp"] == nil {
			t.Errorf("%s: no certification %s", what, v)
		}
	}
	if n := writesTo(w.cards[101]); n != writesOfB {
		t.Errorf("%s: the card of B was written: %d, before %d", what, n, writesOfB)
	}
	if n := len(w.revocations()); n != 4 {
		t.Errorf("%s: %d revocation files", what, n)
	}
	rec := w.record(p.Name)
	if rec.Version != 2 || rec.OverlapUntil != npUntil || len(rec.Revocations) != 4 || rec.NoEarlierKey {
		t.Errorf("%s: the record: version %d, overlap %q, %d revocations", what, rec.Version, rec.OverlapUntil, len(rec.Revocations))
	}
	if found := w.suFind(); len(found.Applies) != 0 {
		t.Errorf("%s: due after the birth: %v, %q", what, found.Applies, found.Notes)
	}
}

func TestTheBirthOfANewPair(t *testing.T) {
	w := npNew(t)
	old, before := w.npSetFiles(w.state().SetDir), writesTo(w.cards[101])
	p, done, err := w.birth()
	if err != nil {
		t.Fatalf("the birth: %v\n%s", err, w.console)
	}
	w.held("after the birth", p, done, old, before)
	if want := []string{"sealed", "sealed", "pin root-a", "pin root-d", "pin root-e", "yes"}; !slices.Equal(w.asked, want) {
		t.Errorf("asked %v", w.asked)
	}
	b := p.MainKeyBirth
	if p.Plan.Version != 2 || b.NoEarlierKey || b.Adopted != nil || b.Certifier == nil || b.Certifier.Label != "B" || b.OverlapUntil != npUntil {
		t.Errorf("the plan: version %d, %+v", p.Plan.Version, b)
	}
	signs := map[string]int{}
	for _, s := range p.MainKeySignatures {
		signs[s.Key]++
	}
	if p.Touches != npTouch || len(p.MainKeySignatures) != 9 || signs["D"] != 4 || signs["E"] != 3 || signs["B"] != 2 {
		t.Errorf("%d touches, %d signatures: %v", p.Touches, len(p.MainKeySignatures), signs)
	}
	words := strings.Join(p.Words(), "\n")
	for _, s := range []string{
		"they replace your published key B", "the three root cards are plugged in at the same time", "the root card root-a, serial 101, and its PIN",
		"card root-a: 2, for signatures only; nothing on it is changed", "card root-d: 7, of them 3 to set up the key", "card root-e: 6, of them 3 to set up the key",
		"the key B is ended only after that day, and only when signing, sign-in and encryption work under the new key", "the overlap ends on " + npUntil,
	} {
		if !strings.Contains(words, s) {
			t.Errorf("the plan misses %q:\n%s", s, words)
		}
	}
	for _, s := range []string{
		"this apply needs the 3 root cards root-a, root-d and root-e, all plugged in at the same time", "touch 15 of 15", "your key B certifies both, and D certifies E",
		"publish the keys B and D together", "keep the root card root-a until then",
	} {
		if !strings.Contains(w.console.String(), s) {
			t.Errorf("the run misses %q:\n%s", s, w.console)
		}
	}
	fbWords(t, "the plan", words)
	fbWords(t, "the run", w.console.String())
	for _, args := range [][]string{{"status"}, {"check", "history"}} {
		if out := w.cli("", args...); out.code != 0 {
			t.Errorf("%v: %d %s %s", args, out.code, out.stdout, out.stderr)
		}
	}
}

// The plan of a birth is the same when the root file still lists the key that the pair replaces.
func TestTheBirthOfANewPairWithTheOldEntry(t *testing.T) {
	w := npNew(t)
	w.write("want/roots/openpgp.yaml", npRoot("D", "E", npUntil, "  - {label: B, role: published, card: root-a, replaces: none, user_ids: [quokka@example.org]}\n"))
	old, before := w.npSetFiles(w.state().SetDir), writesTo(w.cards[101])
	p, done, err := w.birth()
	if err != nil {
		t.Fatalf("the birth: %v\n%s", err, w.console)
	}
	w.held("after the birth", p, done, old, before)
}

func TestTheBirthOfANewPairRefusesBeforeTheAttempt(t *testing.T) {
	w := npNew(t)
	blank := func(serial uint32, pin, key []byte) *rootcardtest.Card {
		return rootcardtest.New(t, rootcardtest.Options{Serial: serial, PIN: string(pin), PUK: "87654321", ManagementKey: key, ManagementKeyTouch: true})
	}
	for name, c := range map[string]struct {
		change func()
		says   string
	}{
		"the card of B in place of that of D":  {func() { w.cards[npD] = w.cards[101] }, "is not the card of the plan"},
		"the card of D in place of that of E":  {func() { w.cards[npE] = w.cards[npD] }, "is not the card of the plan"},
		"a card without B in place of its own": {func() { w.cards[101] = blank(101, mmkPINs[0], mmkKeys[0]) }, "does not hold the published key"},
		"a wrong PIN of B":                     {func() { w.wrong = "root-a" }, "PIN"},
		"a wrong PIN of E":                     {func() { w.wrong = "root-e" }, "PIN"},
		"a fourth card":                        {func() { w.usb = &mrUSB{cards: []string{"101", "404", "505", "606"}} }, ""},
		"a card that is missing":               {func() { w.usb = &mrUSB{cards: []string{"101", "404"}} }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			w.restore()
			w.usb = nil
			p, found := w.mkyPlan()
			c.change()
			w.refused(p, found, c.says)
			if n := w.cards[npE].Received(rootcardtest.GenerateKey); n != 0 {
				t.Errorf("a key was made")
			}
		})
	}
}

// A plan that was made before another ceremony, or for another day, is stale.
func TestTheBirthOfANewPairRefusesAStalePlan(t *testing.T) {
	w := npNew(t)
	p, found := w.mkyPlan()
	w.write("want/roots/openpgp.yaml", npRoot("D", "E", "2027-02-01", ""))
	w.refused(p, found)

	w.restore()
	p, found = w.mkyPlan()
	w.npAdopt("root-f", "606", npKeys[0])
	w.refused(p, found)

	w.restore()
	p, found = w.mkyPlan()
	w.now = w.now.AddDate(0, 3, 0) // the day of the overlap is over
	w.refused(p, found)
}

// What the root file asks for and what the bundle holds decide whether the pair is due.
func TestWhenANewPairIsDue(t *testing.T) {
	w := npNew(t)
	keyB := "  - {label: B, role: published, card: root-a, replaces: none, user_ids: [quokka@example.org]}\n"
	for name, c := range map[string]struct {
		root string
		note string // why it is not due
		err  string // why the file is refused
	}{
		"no standby":              {root: strings.Split(npRoot("D", "E", npUntil, ""), "  - {label: E")[0], note: "the root file lists no key of the role standby"},
		"a day that is over":      {root: npRoot("D", "E", "2026-01-31", ""), note: "that day is not after this ceremony"},
		"a day after the end":     {root: npRoot("D", "E", "2031-01-31", ""), note: "write an earlier day in overlap_until"},
		"the standby C":           {root: strings.Replace(npRoot("D", "C", npUntil, ""), "root-e", "root-b", 1), err: "a new pair has a standby of its own"},
		"B on another card":       {root: npRoot("D", "E", npUntil, strings.Replace(keyB, "root-a", "root-b", 1)), err: "does not name the root card that holds that key"},
		"D on the card of B":      {root: strings.Replace(npRoot("D", "E", npUntil, ""), "root-d", "root-a", 1), err: "holds the key B, which is not revoked"},
		"E on the card of C":      {root: strings.Replace(npRoot("D", "E", npUntil, ""), "root-e", "root-b", 1), err: "holds the key C, which is not revoked"},
		"a key that is not there": {root: strings.Replace(npRoot("D", "E", npUntil, ""), "replaces: B", "replaces: C", 1), err: "C"},
	} {
		t.Run(name, func(t *testing.T) {
			w.write("want/roots/openpgp.yaml", c.root)
			found, err := w.find()
			switch {
			case c.err != "":
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Errorf("want %q: %v", c.err, err)
				}
			case err != nil:
				t.Errorf("find: %v", err)
			case found.BearsMainKeys() || !strings.Contains(strings.Join(found.Notes, "\n"), c.note):
				t.Errorf("due %t, notes %q", found.BearsMainKeys(), found.Notes)
			}
		})
	}
	// a root card that is not adopted comes first
	w.write("want/roots/openpgp.yaml", strings.Replace(npRoot("D", "E", npUntil, ""), "root-e", "root-f", 1))
	w.rcCard("root-f", "606", "")
	found := w.suFind()
	if !found.AdoptsCard() || found.BearsMainKeys() || !strings.Contains(strings.Join(found.Notes, "\n"), "the root card root-f is not adopted") {
		t.Errorf("applies %v, notes %q", found.Applies, found.Notes)
	}
}

// npRootFiles are the finished files that stand under roots/ of the labels, in order. A write that was cut may leave a temporary file, which is none.
func (w *npW) npRootFiles(labels ...string) (out []string) {
	w.t.Helper()
	for _, label := range labels {
		err := filepath.WalkDir(filepath.Join(w.dir(), "roots", label), func(path string, d os.DirEntry, err error) error {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if err != nil || d.IsDir() || strings.HasPrefix(d.Name(), ".rt-") {
				return err
			}
			rel, err := filepath.Rel(w.dir(), path)
			out = append(out, filepath.ToSlash(rel))
			return err
		})
		if err != nil {
			w.t.Fatal(err)
		}
	}
	slices.Sort(out)
	return out
}

// npClosedRootFiles are the files under roots/ that the closing record of the ceremony lists. That record stands in a folder of its own, <time>-close-<digest>.
func (w *npW) npClosedRootFiles(name string) (out []string) {
	w.t.Helper()
	found, err := filepath.Glob(filepath.Join(w.dir(), "history", "*-close-*", "record.json"))
	if err != nil || len(found) != 1 {
		w.t.Fatalf("the closing records: %v %v", found, err)
	}
	rec := w.record(filepath.Base(filepath.Dir(found[0])))
	if rec.Closes == nil || rec.Closes.Ceremony != name {
		w.t.Fatalf("the closing record is not that of %s: %+v", name, rec.Closes)
	}
	for _, a := range rec.Artifacts {
		if strings.HasPrefix(a.Path, "roots/") {
			out = append(out, a.Path)
		}
	}
	slices.Sort(out)
	return out
}

// again closes the attempt of a stopped birth, if one is open, and bears the pair: under new labels when finished files of the stopped one stand under
// roots/, and under the same labels when it left only a folder there.
func (w *npW) again(p *ceremony.PlanOut, old map[string][]byte, writesOfB int, stopped error) {
	t := w.t
	t.Helper()
	w.noSecret(stopped)
	w.calm()
	h := "history/" + p.Name + "/"
	if w.exists(h + "record.json") {
		w.clean(fmt.Sprintf("after a stop that left the record: %v", stopped))
		return
	}
	taken := false
	if w.exists(h + "attempt.json") {
		w.noStaleWords(stopped.Error())
		if out := w.close(p.Name); out.code != 0 {
			t.Fatalf("after %v: close: %d %s%s", stopped, out.code, out.stdout, out.stderr)
		} else if said := out.stdout + out.stderr; !strings.Contains(said, "the attempt is of the birth of two new main keys, D to publish and E as its standby, which the published key B was to certify") ||
			strings.Contains(said, "new standby main key") {
			t.Errorf("after %v: the words of close:\n%s", stopped, said)
		}
		if _, err := w.run(p, nil); err == nil {
			t.Fatalf("after %v: the closed plan ran again", stopped)
		}
		stand := w.npRootFiles("D", "E")
		if taken = len(stand) > 0; !slices.Equal(w.npClosedRootFiles(p.Name), stand) {
			t.Errorf("after %v: the closing record lists %v, and %v stand", stopped, w.npClosedRootFiles(p.Name), stand)
		}
	}
	w.clean(fmt.Sprintf("after the stop and the close: %v", stopped))
	if taken {
		if _, err := w.find(); err == nil || !slices.Contains(rrReasons(err), ceremony.ReasonBirthStopped) {
			t.Fatalf("after %v: labels with files of a closed birth: %v", stopped, err)
		}
		w.first, w.second = "F", "G"
		w.write("want/roots/openpgp.yaml", npRoot("F", "G", npUntil, ""))
	}
	w.now = w.now.Add(time.Hour)
	w.revDir = t.TempDir()
	w.console.Reset()
	p2, done, err := w.birth()
	if err != nil {
		t.Fatalf("after %v: the next birth: %v\n%s", stopped, err, w.console)
	}
	w.held("after the next birth", p2, done, old, writesOfB)
}

func TestTheBirthOfANewPairStopsAtEveryTouch(t *testing.T) {
	w := npNew(t)
	for i := 3; i <= npTouch; i++ { // touches 1 and 2 come before the attempt
		w.restore()
		old, before := w.npSetFiles(w.state().SetDir), writesTo(w.cards[101])
		// the hook runs before a line is written, so the line before the touch arms it
		line := fmt.Sprintf("touch %d of %d:", i-1, npTouch)
		w.onLine = func(out string) {
			if strings.Contains(out, line) {
				w.onLine = nil
				for _, c := range w.cards {
					c.NoTouch()
				}
			}
		}
		p, _, err := w.birth()
		var stop *ceremony.StoppedError
		if !errors.As(err, &stop) || !strings.Contains(w.console.String(), fmt.Sprintf("touch %d of %d:", i, npTouch)) ||
			strings.Contains(w.console.String(), fmt.Sprintf("touch %d of %d:", i+1, npTouch)) {
			t.Fatalf("touch %d: %v\n%s", i, err, w.console)
		}
		w.again(p, old, before, err)
	}
}

func TestTheBirthOfANewPairStopsAtTheFingerprintsAndTheRevocationFolder(t *testing.T) {
	w := npNew(t)
	old, before := w.npSetFiles(w.state().SetDir), writesTo(w.cards[101])
	w.answer = "no"
	p, _, err := w.birth()
	if err == nil {
		t.Fatal("the birth went on without a yes")
	}
	w.again(p, old, before, err)
	if len(w.deletes) != 2 {
		t.Errorf("the deletes that were asked: %+v", w.deletes)
	}

	w.restore()
	dir := w.revDir
	w.onYes = func() {
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	}
	if p, _, err = w.birth(); err == nil {
		t.Fatal("the birth went on without its revocation files")
	}
	w.again(p, old, before, err)
}

const npSweepParts = 4

func TestTheBirthOfANewPairStopsAtEveryWrite0(t *testing.T) { npSweep(t, 0) }
func TestTheBirthOfANewPairStopsAtEveryWrite1(t *testing.T) { npSweep(t, 1) }
func TestTheBirthOfANewPairStopsAtEveryWrite2(t *testing.T) { npSweep(t, 2) }
func TestTheBirthOfANewPairStopsAtEveryWrite3(t *testing.T) { npSweep(t, 3) }

// npSweep fails each write of the birth, one at a time: alone, and with every write after it, as a program that was killed there.
func npSweep(t *testing.T, part int) {
	t.Helper()
	w := npNew(t)
	old, before := w.npSetFiles(w.state().SetDir), writesTo(w.cards[101])
	p, done, err := w.birth()
	if err != nil {
		t.Fatalf("the birth: %v\n%s", err, w.console)
	}
	w.held("without a stop", p, done, old, before)
	writes := w.fsst.writes
	if writes < 20 {
		t.Fatalf("%d writes", writes)
	}
	full := errors.New("the disk is full")
	for _, kill := range []bool{false, true} {
		for at := 1 + part; at <= writes; at += npSweepParts {
			w.restore()
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, full
			if kill {
				w.fsst.onOp = func(kind, _ string, n int) {
					if kind == "write" && n >= at {
						w.fsst.mu.Lock()
						w.fsst.at, w.fsst.fired = n+1, ""
						w.fsst.mu.Unlock()
					}
				}
			}
			p, _, err := w.birth()
			if err == nil {
				w.calm()
				w.clean(fmt.Sprintf("write %d of %d failed and the run went on", at, writes))
				continue
			}
			w.again(p, old, before, fmt.Errorf("write %d of %d, kill %v: %w", at, writes, kill, err))
			if t.Failed() {
				t.Fatalf("write %d of %d, kill %v", at, writes, kill)
			}
		}
	}
}

// npSetName is the form of the name of a trust set.
var npSetName = regexp.MustCompile(`^trust/[0-9]+-[0-9a-f]{8}$`)

// The set is named by the certificate of the new published key, as every set is.
func TestTheSetOfANewPairIsNamedByItsPublishedKey(t *testing.T) {
	w := npNew(t)
	was := w.state().SetDir
	if _, _, err := w.birth(); err != nil {
		t.Fatalf("the birth: %v\n%s", err, w.console)
	}
	st := w.state()
	if !npSetName.MatchString(st.SetDir) || st.SetDir == was || !slices.ContainsFunc(st.MainKeys, func(k personalstate.MainKey) bool { return k.Label == "C" && !k.Revoked }) {
		t.Errorf("the set %s after %s, keys %s", st.SetDir, was, fbKeys(st))
	}
}
