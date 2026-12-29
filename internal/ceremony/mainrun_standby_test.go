package ceremony_test

import (
	"bytes"
	"context"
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
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// The tests of the run of the birth of one new standby, D on the card root-c, after a real first birth. The names have
// MainKeyStandbyRun.

// msrW is a bundle after a takeover or after a revoked standby, whose new standby is due, with the three cards.
type msrW struct {
	*mrW
	cards map[uint32]*rootcardtest.Card // 101 root-a, 202 root-b, 303 root-c
	// published is the serial of the card of the published key.
	published uint32
	label     string // of the new standby
	onLine    func(console string)
	wrongPIN  string // the card for which a wrong PIN is typed
}

const (
	msrEntryB = "  - {label: B, role: published, card: root-a, replaces: A, overlap_until: \"2027-05-26\", user_ids: [quokka@example.org]}\n"
	msrEntryC = "  - {label: C, role: standby, card: root-b, user_ids: [quokka@example.org]}\n"
	msrEntryD = "  - {label: D, role: standby, card: root-c, user_ids: [quokka@example.org]}\n"
)

// msrNew makes the first birth, revokes the key revoked (B for a takeover, C for a lost standby), adopts root-c and
// writes the root file that asks for D.
func msrNew(t *testing.T, revoked string) *msrW {
	t.Helper()
	return msrNewAfter(t, revoked, nil)
}

// msrNewAfter is [msrNew] with what after does to the bundle right after the first birth.
func msrNewAfter(t *testing.T, revoked string, after func(*mrW)) *msrW {
	t.Helper()
	m := mrNew(t, 1)
	_, done, err := m.birth()
	if err != nil {
		t.Fatalf("the first birth: %v", err)
	}
	if after != nil {
		after(m)
	}
	s := &msrW{mrW: m, label: "D", published: map[string]uint32{"B": 202, "C": 101}[revoked],
		cards: map[uint32]*rootcardtest.Card{101: m.cards[0], 202: m.cards[1]}}
	s.cards[303] = rootcardtest.New(t, rootcardtest.Options{Serial: 303, PIN: string(mmoPIN), PUK: "87654321", ManagementKey: mmoKey, ManagementKeyTouch: true})

	i := slices.Index([]string{"B", "C"}, revoked)
	fp := done.Roots[i].OpenPGPFingerprint
	file, err := os.ReadFile(filepath.Join(m.revDir, fp+".compromised.asc"))
	if err != nil {
		t.Fatal(err)
	}
	m.now = m.now.Add(time.Hour)
	if _, err := ceremony.Revoke(context.Background(), ceremony.RevokeIn{Writer: &fsx.Writer{FS: m.fs()}, Env: m.env(fp[:8]), Label: revoked, Reason: openpgp.Compromised, File: file}); err != nil {
		t.Fatalf("revoke: %v\n%s", err, m.console)
	}
	folder := m.now.Add(time.Hour).UTC().Format("20060102T150405Z") + "-apply"
	data := mrSealed(t, "root-c", "303", folder, 1, mmoKey)
	ref := files.FileRef{Path: files.SealedCardPath("root-c", files.Digest(data)), SHA256: files.Digest(data)}
	m.rcCard("root-c", "303", "")
	m.rcWrite(rcAdoption{card: "root-c", serial: "303", gen: 1, file: &ref, dirty: true})
	m.write(ref.Path, string(data))
	m.clean("the adoption of root-c")
	if revoked == "B" {
		m.mkyRoot(msrEntryB, "")
		m.mkyRoot(msrEntryC, strings.Replace(msrEntryB, "label: B, role: published, card: root-a", "label: C, role: published, card: root-b", 1)+msrEntryD)
	} else {
		m.mkyRoot(msrEntryC, msrEntryD)
	}
	m.now = m.now.Add(time.Hour)
	m.revDir = t.TempDir()
	m.ride = func(in *ceremony.RunIn) { in.MainKeys = s.input() }
	m.lineHook = func() error {
		if s.onLine != nil {
			s.onLine(m.console.String())
		}
		return nil
	}
	m.asked, m.calls.log = nil, nil
	m.console.Reset()
	return s
}

func (s *msrW) input() ceremony.MainKeysIn {
	in := s.mrW.input()
	open := func(serial uint32, job rootcard.Job) (*mmkCard, error) {
		c, err := rootcard.Open(context.Background(), s.cards[serial].Options(job))
		if err != nil {
			return nil, err
		}
		s.t.Cleanup(func() { _ = c.Close() })
		return &mmkCard{r: s.calls, label: map[uint32]string{101: "B", 202: "C", 303: "D"}[serial], c: c}, nil
	}
	in.Prompts = s
	in.Management = func(_ context.Context, serial openpgpapp.Serial) (ceremony.ManagementSession, error) {
		if s.usb != nil {
			if err := s.usb.find(fmt.Sprint(uint32(serial))); err != nil {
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

func (s *msrW) PIN(_ context.Context, card, _ string) ([]byte, error) {
	s.asked = append(s.asked, "pin "+card)
	if s.onPIN != nil {
		s.onPIN()
	}
	if card == s.wrongPIN {
		return []byte("13572468"), nil
	}
	return bytes.Clone(map[string][]byte{"root-a": mmkPINs[0], "root-b": mmkPINs[1], "root-c": mmoPIN}[card]), nil
}

// bear plans and runs the birth of the new standby.
func (s *msrW) bear() (*ceremony.PlanOut, *ceremony.Done, error) {
	s.t.Helper()
	p, found := s.mkyPlan()
	done, err := s.run(p, found)
	return p, done, err
}

// held holds a birth that ended: the history is clean, no standby is due, the card of the published key was never
// changed, and the touches and signatures are those of the plan.
func (s *msrW) held(p *ceremony.PlanOut, done *ceremony.Done, writesOfP int) {
	s.t.Helper()
	s.clean("after the standby")
	s.noSecret(nil)
	st := s.state()
	if st.StandbyDue() || len(done.Roots) != 1 || done.Roots[0].Label != s.label {
		s.t.Errorf("standby due %t, roots %+v", st.StandbyDue(), done.Roots)
	}
	out := s.cli("", "status")
	for _, want := range []string{"the birth of a new standby main key"} {
		if !strings.Contains(out.stdout+out.stderr, want) {
			s.t.Errorf("status misses %q: %s%s", want, out.stdout, out.stderr)
		}
	}
	if strings.Contains(out.stdout+out.stderr, "standby-due") {
		s.t.Errorf("status says that a standby is due: %s", out.stdout)
	}
	if o := s.cli("", "check", "history"); o.code != 0 {
		s.t.Errorf("check history: %s%s", o.stdout, o.stderr)
	}
	if n := writesTo(s.cards[s.published]); n != writesOfP {
		s.t.Errorf("the card of the published key was written: %d, before %d", n, writesOfP)
	}
	if got := strings.Count(string(s.read("history/"+p.Name+"/signatures.jsonl")), "\n"); got != len(p.MainKeySignatures) {
		s.t.Errorf("%d signatures, the plan has %d", got, len(p.MainKeySignatures))
	}
	if n := len(s.record(p.Name).Revocations); n != 2 {
		s.t.Errorf("%d revocations", n)
	}
}

func writesTo(c *rootcardtest.Card) (n int) {
	for _, cmd := range []rootcardtest.Command{rootcardtest.GenerateKey, rootcardtest.PutData, rootcardtest.DeleteKey,
		rootcardtest.SetManagementKey, rootcardtest.ChangeReference} {
		n += c.Received(cmd)
	}
	return n
}

func TestTheMainKeyStandbyRunAfterATakeover(t *testing.T) { msrRuns(t, "B") }

func TestTheMainKeyStandbyRunAfterARevokedStandby(t *testing.T) { msrRuns(t, "C") }

func msrRuns(t *testing.T, revoked string) {
	t.Helper()
	s := msrNew(t, revoked)
	before := writesTo(s.cards[s.published])
	old := s.state().SetDir
	p, done, err := s.bear()
	if err != nil {
		t.Fatalf("%v\n%s", err, s.console)
	}
	s.held(p, done, before)
	certifier := p.MainKeyBirth.Certifier.Card
	if want := []string{"sealed", "pin " + certifier, "pin root-c", "yes"}; !slices.Equal(s.asked, want) {
		t.Errorf("asked %v", s.asked)
	}
	// 6 on D and 1 on the card of the published key; each PIN goes to its card at the proof and at the open for signatures
	calls := func(line string) (n int) {
		for _, l := range s.calls.log {
			if l == line {
				n++
			}
		}
		return n
	}
	label := map[uint32]string{101: "B", 202: "C"}[s.published]
	if p.Touches != 7 || !strings.Contains(s.console.String(), "touch 7 of 7") || strings.Contains(s.console.String(), "of the card "+certifier+" is") ||
		calls(label+":unlock") != 2 || calls("D:unlock") != 2 || calls(label+":sign") != 1 {
		t.Errorf("%d touches; PIN %d and %d, signatures of %s %d\n%s", p.Touches, calls(label+":unlock"), calls("D:unlock"), label, calls(label+":sign"), s.console)
	}
	// every file of the old set stands unchanged in the new one
	ents, err := filepath.Glob(filepath.Join(s.dir(), filepath.FromSlash(old), "*"))
	if err != nil || len(ents) == 0 {
		t.Fatalf("the old set %s: %v", old, err)
	}
	vouches, _ := filepath.Glob(filepath.Join(s.dir(), filepath.FromSlash(old), "vouches", "*"))
	for _, e := range append(ents, vouches...) {
		if fi, _ := os.Stat(e); fi.IsDir() {
			continue
		}
		rel, _ := filepath.Rel(filepath.Join(s.dir(), filepath.FromSlash(old)), e)
		a, _ := os.ReadFile(e)
		if b := s.read(done.TrustSet + "/" + filepath.ToSlash(rel)); !bytes.Equal(a, b) {
			t.Errorf("%s changed", rel)
		}
	}
	if len(s.revocations()) != 2 {
		t.Errorf("revocation files %v", s.revocations())
	}
	for _, words := range []string{"do not read them with gpg --import", "sha256sum", "run ritueel status for what is due next"} {
		if !strings.Contains(s.console.String(), words) {
			t.Errorf("the words miss %q", words)
		}
	}
}

// close settles the stopped run, the root file gets the label next, and the next birth runs to its end. next is the
// label of the stopped birth, unless files of it stand under roots/: then that label is refused.
func (s *msrW) closeAndBear(p *ceremony.PlanOut, stopped error, next string) {
	t := s.t
	t.Helper()
	if stopped == nil {
		t.Fatalf("the run did not stop:\n%s", s.console)
	}
	s.noSecret(stopped)
	s.noStaleWords(stopped.Error())
	s.onLine, s.answer = nil, "yes"
	for _, c := range s.cards {
		c.Insert()
		c.Touch()
	}
	s.console.Reset()
	o := s.cli("", "close", p.Name, "--reason", "stopped in a test", "--confirm", p.SHA256)
	if o.code != 0 {
		t.Fatalf("close after %v: %d %s%s", stopped, o.code, o.stdout, o.stderr)
	}
	way := "the labels in the root file can stay as they are"
	if next != s.label {
		way = "give the new standby a new label"
	}
	if !strings.Contains(o.stderr, way) || !strings.Contains(o.stderr, "deletes the key of this one") {
		t.Errorf("the way on: %s", o.stderr)
	}
	s.clean("after the close")
	if next != s.label {
		if _, err := s.find(); err == nil || !strings.Contains(err.Error(), "give the new standby a new label") {
			t.Errorf("the label with files under roots/: %v", err)
		}
	}
	s.mkyRoot("label: "+s.label+",", "label: "+next+",")
	s.label = next
	s.now = s.now.Add(time.Minute)
	s.revDir = t.TempDir()
	before := writesTo(s.cards[s.published])
	// the card of the published key is in the reader by mistake, while D's card still holds the half-born key
	p2, found := s.mkyPlan()
	own := s.cards[303]
	s.cards[303] = s.cards[s.published]
	s.refused(p2, found, "is not the card of the plan")
	s.cards[303] = own
	s.now = s.now.Add(time.Minute)
	s.calls.log, s.asked = nil, nil
	p2, done, err := s.bear()
	if err != nil {
		t.Fatalf("the next birth: %v\n%s", err, s.console)
	}
	s.held(p2, done, before)
}

func TestTheMainKeyStandbyRunStopsAtEachTouch(t *testing.T) {
	// 1 to 6 are of D's card, 7 of the card of the published key; 1 comes before the attempt, see TestTheMainKeyCardsOfAStandby
	for i := 2; i <= 7; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			s := msrNew(t, "B")
			card := s.cards[303]
			if i == 7 {
				card = s.cards[s.published]
			}
			hit := false
			// the hook runs before a line is written, so the line before the touch arms it
			before := fmt.Sprintf("touch %d of 7:", i-1)
			s.onLine = func(out string) {
				if !hit && strings.Contains(out, before) {
					hit = true
					card.NoTouch()
				}
			}
			p, _, err := s.bear()
			if err != nil && !strings.Contains(s.console.String(), fmt.Sprintf("touch %d of 7:", i)) {
				t.Errorf("stopped before touch %d: %v", i, err)
			}
			if err != nil && i < 7 && strings.Contains(s.console.String(), fmt.Sprintf("touch %d of 7:", i+1)) {
				t.Errorf("stopped after touch %d: %v", i, err)
			}
			s.closeAndBear(p, err, "D")
		})
	}
}

func TestTheMainKeyStandbyRunStopsAtTheFingerprintAndTheRevocationFolder(t *testing.T) {
	t.Run("the fingerprint", func(t *testing.T) {
		s := msrNew(t, "B")
		s.answer = "no"
		p, _, err := s.bear()
		s.closeAndBear(p, err, "D")
		if len(s.deletes) != 1 || s.deletes[0].Label != "D" {
			t.Errorf("the delete that was asked: %+v", s.deletes)
		}
	})
	t.Run("the revocation folder", func(t *testing.T) {
		s := msrNew(t, "C")
		dir := s.revDir
		s.onYes = func() {
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		}
		p, _, err := s.bear()
		s.onYes = nil
		s.closeAndBear(p, err, "D")
	})
}

// A stop while the files of the bundle are written leaves a part of the trust set, with copied vouch files in it: close
// lists them.
func TestTheMainKeyStandbyRunStopsAtTheFiles(t *testing.T) {
	s := msrNew(t, "B")
	var blocked string
	// a directory takes the place of the last vouch file as that file is about to be written
	set := regexp.MustCompile(`trust/[0-9]+-[0-9a-f]+/vouches/`)
	s.fsst.onAny = func(_, desc string) {
		if dir := set.FindString(desc); dir != "" && strings.Contains(desc, "openpgp-D-by-C.pgp") && blocked == "" {
			blocked = filepath.Join(s.dir(), filepath.FromSlash(dir), "openpgp-D-by-C.pgp")
			if err := os.MkdirAll(blocked, 0o755); err != nil {
				t.Error(err)
			}
		}
	}
	p, _, err := s.bear()
	s.fsst.onAny = nil
	if err == nil || blocked == "" {
		t.Fatalf("no stop: %v", err)
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(blocked), "openpgp-C-by-B.pgp")); err != nil {
		t.Fatal("no copied vouch file stands, so the case says nothing")
	}
	s.closeAndBear(p, err, "E")
}

// Refusals before the attempt: a wrong PIN of the published key, its card in place of D's, and a key of the bundle in
// the slot that is to be emptied.
func TestTheMainKeyStandbyRunRefusesBeforeTheAttempt(t *testing.T) {
	t.Run("the card of the published key is in place of D's", func(t *testing.T) {
		s := msrNew(t, "B")
		p, found := s.mkyPlan()
		s.cards[303] = s.cards[s.published]
		s.refused(p, found, "is not the card of the plan")
	})
	t.Run("the card of the published key does not hold it", func(t *testing.T) {
		s := msrNew(t, "B")
		p, found := s.mkyPlan()
		s.cards[s.published] = rootcardtest.New(t, rootcardtest.Options{Serial: s.published, PIN: string(mmkPINs[1]), PUK: "87654321", ManagementKey: mmkKeys[1], ManagementKeyTouch: true})
		s.refused(p, found, "does not hold the published key")
	})
	t.Run("a wrong PIN of the published key", func(t *testing.T) {
		s := msrNew(t, "B")
		p, found := s.mkyPlan()
		s.wrongPIN = "root-b"
		s.refused(p, found, "PIN")
	})
}

// The card of a key that was born and then revoked keeps that key: nothing deletes it for the next standby.
func TestTheMainKeyStandbyRunNeverDeletesARevokedKey(t *testing.T) {
	s := msrNew(t, "B")
	_, done, err := s.bear()
	if err != nil {
		t.Fatalf("%v\n%s", err, s.console)
	}
	fp := done.Roots[0].OpenPGPFingerprint
	file, err := os.ReadFile(filepath.Join(s.revDir, fp+".compromised.asc"))
	if err != nil {
		t.Fatal(err)
	}
	s.now = s.now.Add(time.Hour)
	if _, err := ceremony.Revoke(context.Background(), ceremony.RevokeIn{Writer: &fsx.Writer{FS: s.fs()}, Env: s.env(fp[:8]), Label: "D", Reason: openpgp.Compromised, File: file}); err != nil {
		t.Fatalf("revoke: %v\n%s", err, s.console)
	}
	s.mkyRoot(msrEntryD, strings.Replace(msrEntryD, "label: D", "label: E", 1))
	s.now, s.revDir, s.deletes = s.now.Add(time.Hour), t.TempDir(), nil
	// it is refused before there is a plan, so no run reaches the card
	if _, err := s.find(); err == nil || !strings.Contains(err.Error(), "holds the key D in the history: name another root card") {
		t.Errorf("err %v", err)
	}
}
