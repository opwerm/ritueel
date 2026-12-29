package ceremony_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// The tests of the run of the birth of main keys, on two simulated root cards. The names have MainKeyRun.

const (
	mrPass = "a passphrase of the sealed files only"
	mrPUK  = "abcdefg2" // the PUK of the sealed files
)

var mrSealedFiles sync.Map

// mrSealed is a sealed file of a root card with its management key, under mrPass.
func mrSealed(t testing.TB, card, serial, ceremonyName string, gen int, key []byte) []byte {
	t.Helper()
	once, _ := mrSealedFiles.LoadOrStore(fmt.Sprint(card, serial, ceremonyName, gen), sync.OnceValues(func() ([]byte, error) {
		return software.SealCardSecrets([]byte(mrPass), &software.CardSecrets{Card: card, Serial: serial, Generation: gen, Ceremony: ceremonyName,
			Secrets: []software.CardSecret{
				software.NewCardSecret(software.ApplicationPIV, software.SecretPUK, []byte(mrPUK)),
				software.NewCardSecret(software.ApplicationPIV, software.SecretManagementKey, []byte(hex.EncodeToString(key))),
			}})
	}))
	data, err := once.(func() ([]byte, error))()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// mrW is a bundle whose birth is due, with both cards, the folder of the revocation files and the person.
type mrW struct {
	*cgW
	cards   []*rootcardtest.Card
	calls   *mmkRun // what was asked of the cards
	revDir  string
	pass    string   // the answer for the sealed files
	pins    [][]byte // the answers for the PIN of each card
	answer  string   // the answer at the fingerprints
	asked   []string
	otpOn   bool
	absent  string // a serial that no card answers for
	onSigns func(n int)
	signs   int
	onYes   func()
	yesErr  error
	onPIN   func()
	births  int // the openings of a card for the birth
	// deletes is what the person was shown of the keys to delete, and deleteAnswer what they type.
	deletes      []ceremony.MainKeyHalfBorn
	deleteAnswer string
	// birthErr and signErr, when they are not nil, are what the opening of a card gives at the number.
	birthErr, signErr func(n int) error
	// usb is what the computer has at its ports. With nil it has the cards of the plan.
	usb *mrUSB
	// changes is what the person was asked to change of the connected cards, and onCards what they do then.
	changes []ceremony.MainKeyCards
	onCards func(n int) error
}

// mrUSB is a computer with one card at each port, by serial number. A card of held is held by another program.
type mrUSB struct{ cards, held []string }

func (u *mrUSB) ports() (out []string, _ error) {
	for i := range u.cards {
		out = append(out, fmt.Sprintf("3-%d", i+1))
	}
	return out, nil
}

// find is the search for a card by its serial number.
func (u *mrUSB) find(serial string) error {
	unread := ""
	for i, c := range u.cards {
		switch {
		case slices.Contains(u.held, c):
			unread = fmt.Sprintf("USB port 3-%d: another program may hold the card there", i+1)
		case c == serial:
			return nil
		}
	}
	if unread == "" {
		return openpgpapp.ErrWrongSerial
	}
	return &ceremony.CardUnreadPortsError{Ports: unread, Err: &ceremony.BackendError{Reasons: []string{"card-held"}, Msg: "test: held"}}
}

// plug puts a card into a free port, and unplug takes one out.
func (u *mrUSB) plug(serial string) { u.cards = append(u.cards, serial) }

func (u *mrUSB) unplug(serial string) {
	u.cards = slices.DeleteFunc(slices.Clone(u.cards), func(c string) bool { return c == serial })
}

func mrNew(t *testing.T, userIDs int) *mrW {
	t.Helper()
	return mrNewWith(t, userIDs, nil)
}

// mrNewWith is mrNew with another content of the sealed file of a card, as alter changes it.
func mrNewWith(t *testing.T, userIDs int, alter func(card string, ceremonyName *string, gen *int)) *mrW {
	t.Helper()
	w, _, _ := mkyNewWith(t, func(w *cgW, card, serial string, key []byte) files.FileRef {
		folder, gen := w.now.Add(time.Hour).UTC().Format("20060102T150405Z")+"-apply", 1
		if alter != nil {
			alter(card, &folder, &gen)
		}
		data := mrSealed(w.t, card, serial, folder, gen, key)
		digest := files.Digest(data)
		ref := files.FileRef{Path: files.SealedCardPath(card, digest), SHA256: digest}
		w.rcWrite(rcAdoption{card: card, serial: serial, gen: 1, file: &ref, dirty: true})
		w.write(ref.Path, string(data))
		w.clean("the adoption of a root card with its sealed file")
		return ref
	})
	if userIDs == 1 {
		for range 2 {
			w.mkyRoot("user_ids: [quokka@example.org, newer@example.org]}", "user_ids: [quokka@example.org]}")
		}
	}
	m := &mrW{cgW: w, revDir: t.TempDir(), pass: mrPass, pins: slices.Clone(mmkPINs), answer: "yes", calls: &mmkRun{t: t}}
	for i, serial := range []uint32{101, 202} {
		m.cards = append(m.cards, rootcardtest.New(t, rootcardtest.Options{Serial: serial, PIN: string(mmkPINs[i]), PUK: "87654321",
			ManagementKey: mmkKeys[i], ManagementKeyTouch: true}))
	}
	m.ride = func(in *ceremony.RunIn) { in.MainKeys = m.input() }
	return m
}

func (m *mrW) index(serial uint32) int { return map[uint32]int{101: 0, 202: 1, 303: 1}[serial] } // 303 replaces 202

func (m *mrW) open(serial uint32, job rootcard.Job) (*mmkCard, error) {
	c, err := rootcard.Open(context.Background(), m.cards[m.index(serial)].Options(job))
	if err != nil {
		return nil, err
	}
	m.t.Cleanup(func() { _ = c.Close() })
	return &mmkCard{r: m.calls, label: []string{"B", "C"}[m.index(serial)], c: c}, nil
}

func (m *mrW) ports() ([]string, error) {
	if m.usb == nil {
		return []string{"3-1", "3-2"}, nil
	}
	return m.usb.ports()
}

func (m *mrW) input() ceremony.MainKeysIn {
	return ceremony.MainKeysIn{
		Prompts: m, RevocationDir: m.revDir, Ports: m.ports,
		Management: func(_ context.Context, serial openpgpapp.Serial) (ceremony.ManagementSession, error) {
			if fmt.Sprint(uint32(serial)) == m.absent {
				return nil, openpgpapp.ErrWrongSerial
			}
			if m.usb != nil {
				if err := m.usb.find(fmt.Sprint(uint32(serial))); err != nil {
					return nil, err
				}
			}
			apps := mgmtapp.AppPIV
			if m.otpOn {
				apps |= mgmtapp.AppOTP
			}
			return rrSession{o: &rrOTP{}, info: mgmtapp.Info{Serial: serial, USB: mgmtapp.Interface{Enabled: apps}}}, nil
		},
		Birth: func(_ context.Context, serial uint32, _ int) (ceremony.MainKeyBirthCard, error) {
			m.births++
			if m.birthErr != nil {
				if err := m.birthErr(m.births); err != nil {
					return nil, err
				}
			}
			c, err := m.open(serial, rootcard.JobBirth)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		Sign: func(_ context.Context, serial uint32, _ int) (ceremony.MainKeySignCard, error) {
			c, err := m.open(serial, rootcard.JobSign)
			if err != nil {
				return nil, err
			}
			m.signs++
			if m.onSigns != nil {
				m.onSigns(m.signs)
			}
			if m.signErr != nil {
				if err := m.signErr(m.signs); err != nil {
					return nil, err
				}
			}
			return c, nil
		},
	}
}

func (m *mrW) SealedPassphrase(context.Context, string, bool) ([]byte, error) {
	m.asked = append(m.asked, "sealed")
	return []byte(m.pass), nil
}

func (m *mrW) PIN(_ context.Context, card, _ string) ([]byte, error) {
	m.asked = append(m.asked, "pin "+card)
	if m.onPIN != nil {
		m.onPIN()
	}
	return bytes.Clone(m.pins[map[string]int{"root-a": 0, "root-b": 1}[card]]), nil
}

func (m *mrW) Cards(_ context.Context, ask ceremony.MainKeyCards) error {
	m.asked = append(m.asked, "cards")
	m.changes = append(m.changes, ask)
	if m.onCards != nil {
		return m.onCards(len(m.changes))
	}
	return nil
}

func (m *mrW) Deletes(_ context.Context, keys []ceremony.MainKeyHalfBorn) ([]byte, error) {
	m.asked = append(m.asked, "delete")
	m.deletes = keys
	if m.deleteAnswer == "" { // the person who means it types what is asked for
		return []byte(ceremony.DeleteAnswer(keys)), nil
	}
	return []byte(m.deleteAnswer), nil
}

func (m *mrW) Fingerprints(context.Context, []ceremony.MainKeyShown) ([]byte, error) {
	m.asked = append(m.asked, "yes")
	if m.onYes != nil {
		m.onYes()
	}
	return []byte(m.answer), m.yesErr
}

// mrStale are words that are not true once the attempt exists.
var mrStale = []string{"nothing was written", "no card was changed", "run apply again"}

func (m *mrW) noStaleWords(msg string) {
	m.t.Helper()
	for _, s := range mrStale {
		if strings.Contains(msg, s) {
			m.t.Errorf("after the attempt the words say %q: %s", s, msg)
		}
	}
}

// birth plans what is due and runs it, in the direct form.
func (m *mrW) birth() (*ceremony.PlanOut, *ceremony.Done, error) {
	m.t.Helper()
	p, found := m.mkyPlan()
	done, err := m.run(p, found)
	return p, done, err
}

// writes is the number of commands that change a card that both cards received.
func (m *mrW) writes() (n int) {
	for _, c := range m.cards {
		for _, cmd := range []rootcardtest.Command{rootcardtest.GenerateKey, rootcardtest.PutData, rootcardtest.DeleteKey,
			rootcardtest.SetManagementKey, rootcardtest.ChangeReference} {
			n += c.Received(cmd)
		}
	}
	return n
}

// tree is every file of the bundle and of the revocation folder, by its path, with its bytes.
func (m *mrW) tree() map[string]string {
	m.t.Helper()
	out := map[string]string{}
	for _, root := range []string{m.dir(), m.revDir} {
		if err := filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			b, err := os.ReadFile(path)
			out[path] = string(b)
			return err
		}); err != nil && !errors.Is(err, fs.ErrNotExist) {
			m.t.Fatal(err)
		}
	}
	return out
}

func (m *mrW) revocations() (out []string) {
	ents, err := os.ReadDir(m.revDir)
	if err != nil {
		m.t.Fatal(err)
	}
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// noSecret searches every output, every file and the error for every secret, as bytes and in hex.
func (m *mrW) noSecret(err error) {
	m.t.Helper()
	texts := m.tree()
	texts["standard error"], texts["standard output"] = m.console.String(), m.out.String()
	texts["the calls"] = fmt.Sprint(m.calls.log)
	if err != nil {
		texts["the error"] = fmt.Sprintf("%v %+v", err, err)
	}
	var secrets []string
	for _, s := range slices.Concat(mmkPINs, mmkKeys, [][]byte{[]byte(mrPass), []byte(mgNewPass), []byte("87654321"), []byte(mrPUK)}) {
		secrets = append(secrets, string(s), hex.EncodeToString(s), strings.ToUpper(hex.EncodeToString(s)))
	}
	for name, text := range texts {
		for _, s := range secrets {
			if strings.Contains(text, s) {
				m.t.Errorf("%s holds a secret", name)
			}
		}
	}
}

func TestTheMainKeyRunBearsBothKeysWithOneUserID(t *testing.T) { mrBears(t, 1) }

func TestTheMainKeyRunBearsBothKeysWithTwoUserIDs(t *testing.T) { mrBears(t, 2) }

func mrBears(t *testing.T, userIDs int) {
	t.Helper()
	m := mrNew(t, userIDs)
	p, done, err := m.birth()
	if err != nil {
		t.Fatalf("the run: %v\n%s", err, m.console)
	}
	m.noSecret(nil)
	names := m.revocations()
	if len(names) != 4 || done.TrustSet == "" || len(done.Roots) != 2 {
		t.Fatalf("revocation files %v, set %q, roots %v", names, done.TrustSet, done.Roots)
	}
	for _, n := range names {
		fi, err := os.Stat(filepath.Join(m.revDir, n))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v", n, err)
		}
		data, _ := os.ReadFile(filepath.Join(m.revDir, n))
		line := files.Digest(data) + "  " + n
		if strings.Count(m.console.String(), line) != 2 || !strings.Contains(string(m.read("history/"+p.Name+"/transcript.txt")), line) {
			t.Errorf("the digest of %s is not printed twice and kept in the transcript", n)
		}
	}
	rec := m.record(p.Name)
	if rec.OverlapUntil != "2027-05-26" || len(rec.Revocations) != 4 || rec.Root != nil || len(rec.Artifacts) == 0 {
		t.Errorf("the record: overlap %q, %d revocations", rec.OverlapUntil, len(rec.Revocations))
	}
	if attempt := string(m.read("history/" + p.Name + "/attempt.json")); strings.Contains(attempt, `"root"`) {
		t.Errorf("the attempt names a root: %s", attempt)
	}
	m.clean("after the birth")
	r, err := m.state().RetirementAt(m.now)
	if err != nil || r == nil || r.OverlapEnds.Format(time.RFC3339) != "2027-05-27T00:00:00Z" || r.Over {
		t.Errorf("the retirement: %+v %v", r, err)
	}
	for _, args := range [][]string{{"status"}, {"check", "history"}} {
		if out := m.cli("", args...); out.code != 0 {
			t.Errorf("%v: %d %s %s", args, out.code, out.stdout, out.stderr)
		}
	}
	for _, words := range []string{
		"the two root cards root-a and root-b, both plugged in, and no other YubiKey", "do not read them with gpg --import", "touch 1 of " + fmt.Sprint(p.Touches),
		fmt.Sprintf("touch %d of %d", p.Touches, p.Touches), "nothing is signed yet", "is retired only after 2027-05-26",
		"primary-revocation (compromised) of B by the key B", "primary-revocation (superseded) of B by the key B",
	} {
		if !strings.Contains(m.console.String(), words) {
			t.Errorf("the words miss %q:\n%s", words, m.console)
		}
	}
	if want := []string{"sealed", "sealed", "pin root-a", "pin root-b", "yes"}; !slices.Equal(m.asked, want) {
		t.Errorf("asked %v", m.asked)
	}
	if m.writes() == 0 {
		t.Error("the count of the writing commands does not count")
	}
}

// refused runs the birth and holds it to a refusal before the attempt: no card changed, no file written or changed.
func (m *mrW) refused(p *ceremony.PlanOut, found *ceremony.Found, says ...string) {
	m.t.Helper()
	before, writes := m.tree(), m.writes()
	_, err := m.run(p, found)
	if err == nil {
		m.t.Fatalf("the run went through")
	}
	var stopped *ceremony.StoppedError
	if errors.As(err, &stopped) {
		m.t.Errorf("an attempt was made: %v", err)
	}
	for _, s := range says {
		if !strings.Contains(err.Error()+"\n"+m.console.String(), s) {
			m.t.Errorf("the refusal misses %q: %v", s, err)
		}
	}
	if m.writes() != writes {
		m.t.Errorf("a writing command was sent to a card: %v", err)
	}
	after := m.tree()
	for path, data := range after {
		// the plan folder of the direct form is written before the last judgement
		if old, ok := before[path]; (!ok && !strings.Contains(path, "/history/"+p.Name+"/")) || ok && old != data {
			m.t.Errorf("%s was written or changed: %v", path, err)
		}
	}
	if m.exists("history/" + p.Name + "/attempt.json") {
		m.t.Errorf("an attempt stands: %v", err)
	}
	m.noSecret(err)
}

type mrRefusal struct {
	change func(t *testing.T, m *mrW)
	says   string
}

func mrRefuses(t *testing.T, cases map[string]mrRefusal) {
	t.Helper()
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			m := mrNew(t, 1)
			p, found := m.mkyPlan()
			c.change(t, m)
			m.refused(p, found, c.says)
		})
	}
}

func TestTheMainKeyRunRefusesThePlanAndTheFolder(t *testing.T) {
	mrRefuses(t, map[string]mrRefusal{
		"a clock before the plan":        {func(_ *testing.T, m *mrW) { m.now = m.now.Add(-time.Minute) }, "before the ceremony time"},
		"a plan older than a day":        {func(_ *testing.T, m *mrW) { m.now = m.now.Add(25 * time.Hour) }, "24"},
		"no revocation folder":           {func(_ *testing.T, m *mrW) { m.revDir = "" }, "--revocation-dir"},
		"a revocation folder that lacks": {func(_ *testing.T, m *mrW) { m.revDir = filepath.Join(m.revDir, "none") }, "the revocation folder"},
		"a revocation folder inside":     {func(_ *testing.T, m *mrW) { m.revDir = m.dir() }, "the revocation folder"},
		"a revocation file in the way": {func(t *testing.T, m *mrW) {
			if err := os.WriteFile(filepath.Join(m.revDir, strings.Repeat("A1", 20)+".superseded.asc"), []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "never written over"},
	})
}

func TestTheMainKeyRunRefusesACard(t *testing.T) {
	mrRefuses(t, map[string]mrRefusal{
		"the second card is not there": {func(_ *testing.T, m *mrW) { m.absent = "202" }, "root-b, serial 202, was not found"},
		"old firmware": {func(_ *testing.T, m *mrW) {
			m.calls.look = func(_ string, s *rootcard.State) { s.Firmware = "5.4.3" }
		}, "firmware"},
		"another serial": {func(_ *testing.T, m *mrW) {
			m.calls.look = func(_ string, s *rootcard.State) { s.Serial = 999 }
		}, "not the card of the plan"},
		"a slot that is not empty": {func(_ *testing.T, m *mrW) {
			m.calls.look = func(label string, s *rootcard.State) {
				for i := range s.Slots {
					if label == "C" && s.Slots[i].Slot == "83" {
						s.Slots[i].Key = rootcard.Yes
					}
				}
			}
		}, "is not empty"},
		"the factory PIN": {func(t *testing.T, m *mrW) {
			m.cards[1] = rootcardtest.New(t, rootcardtest.Options{Serial: 202, ManagementKey: mmkKeys[1], ManagementKeyTouch: true})
		}, "the factory PIN"},
		"one try of the PIN left": {func(t *testing.T, m *mrW) {
			card := m.cards[1].Open(rootcard.JobSign)
			_ = card.Unlock(context.Background(), []byte("999999"))
			_ = card.Close()
		}, "tries of its PIN left"},
		"the OTP application on": {func(_ *testing.T, m *mrW) { m.otpOn = true }, "(OTP)"},
	})
}

func TestTheMainKeyRunRefusesAnAnswer(t *testing.T) {
	mrRefuses(t, map[string]mrRefusal{
		"a wrong passphrase of A":           {func(_ *testing.T, m *mrW) { m.cgW.pass = []string{"not the passphrase at all"} }, "passphrase"},
		"a wrong sealed passphrase":         {func(_ *testing.T, m *mrW) { m.pass = "not the passphrase at all" }, "passphrase"},
		"a mistyped PIN of the second card": {func(_ *testing.T, m *mrW) { m.pins[1] = []byte("999999") }, "did not take the PIN, and one try of the PIN was used; tries of its PIN left: 2"},
		"a PIN of the wrong form":           {func(_ *testing.T, m *mrW) { m.pins[0] = []byte("12") }, "was not sent"},
	})
}

func TestTheMainKeyRunNeverUsesTheLastPINTry(t *testing.T) {
	m := mrNew(t, 1)
	m.pins[1] = []byte("999999")
	p, found := m.mkyPlan()
	m.refused(p, found, "did not take the PIN", "so it does not ask again")
	m.console.Reset()
	// the next run finds two tries and sends no PIN
	p, found = m.mkyPlan()
	m.pins = slices.Clone(mmkPINs)
	// what one reading of the card sends, the reading of the counter of its PIN among it
	before := m.cards[1].Received(rootcardtest.Verify)
	card := m.cards[1].Open(rootcard.JobBirth)
	if _, err := card.Look(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := card.Close(); err != nil {
		t.Fatal(err)
	}
	reading := m.cards[1].Received(rootcardtest.Verify) - before
	before = m.cards[1].Received(rootcardtest.Verify)
	m.asked = nil
	m.refused(p, found, "tries of its PIN left")
	if len(m.asked) != 0 {
		t.Errorf("asked %v", m.asked)
	}
	if sent := m.cards[1].Received(rootcardtest.Verify) - before; sent != reading {
		t.Errorf("%d commands of the PIN, and one reading sends %d: a PIN was sent", sent, reading)
	}
	s, err := m.cards[1].Open(rootcard.JobSign).Look(context.Background())
	if err != nil || s.PIN.TriesLeft != 2 {
		t.Errorf("tries %+v %v", s.PIN, err)
	}
}

// stopped runs the birth and holds it to a stop at the step, with an attempt that names no root and no record.
func (m *mrW) stopped(step string, says ...string) (*ceremony.PlanOut, string) {
	m.t.Helper()
	p, _, err := m.birth()
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || stop.Step != step || !stop.Attempt {
		m.t.Fatalf("want a stop at %s: %v\n%s", step, err, m.console)
	}
	m.noStaleWords(stop.Msg)
	for _, s := range append(says, "do not delete anything by hand", "ritueel close "+p.Name, "nothing is published") {
		if !strings.Contains(stop.Msg, s) {
			m.t.Errorf("the words of the stop miss %q: %s", s, stop.Msg)
		}
	}
	if m.exists("history/" + p.Name + "/record.json") {
		m.t.Errorf("a record stands: %s", stop.Msg)
	}
	if attempt := string(m.read("history/" + p.Name + "/attempt.json")); strings.Contains(attempt, `"root"`) {
		m.t.Errorf("the attempt names a root: %s", attempt)
	}
	// every revocation file that exists is named in the words
	for _, n := range m.revocations() {
		data, _ := os.ReadFile(filepath.Join(m.revDir, n))
		if strings.HasPrefix(n, ".rt-") && !strings.Contains(stop.Msg, "each may hold a revocation") {
			m.t.Errorf("the words do not say that a temporary file stands: %s", stop.Msg)
		}
		if string(data) != "planted" && !strings.Contains(stop.Msg, n) {
			m.t.Errorf("the words do not name the file %s: %s", n, stop.Msg)
		}
	}
	m.noSecret(err)
	return p, stop.Msg
}

func TestTheMainKeyRunStopsAtTheCards(t *testing.T) {
	t.Run("the first card pulled before its key", func(t *testing.T) {
		m := mrNew(t, 1)
		m.cards[0].PullBefore(rootcardtest.Point{Command: rootcardtest.GenerateKey})
		m.stopped(ceremony.StepMainKeyBirth, "it is not known whether this happened")
		if len(m.revocations()) != 0 {
			t.Error("revocation files")
		}
	})
	t.Run("the second card pulled after its key was made", func(t *testing.T) {
		m := mrNew(t, 1)
		m.cards[1].PullAfter(rootcardtest.Point{Command: rootcardtest.GenerateKey})
		p, msg := m.stopped(ceremony.StepMainKeyBirth, "a key B may exist on the card root-a, slot 83, public key SHA-256 ", "a key C may exist on the card root-b")
		if !strings.Contains(msg, "public key not read") || bytes.Count(m.read("history/"+p.Name+"/births.jsonl"), []byte("\n")) == 0 {
			t.Errorf("%s", msg)
		}
	})
	t.Run("no at the fingerprints", func(t *testing.T) {
		m := mrNew(t, 1)
		m.answer = "no"
		p, msg := m.stopped(ceremony.StepMainKeyShow, "a key B may exist", "a key C may exist", "nothing was signed")
		if strings.Contains(msg, "signature was made") || m.signs != 2 || len(m.revocations()) != 0 || m.exists("history/"+p.Name+"/signatures.jsonl") && len(m.read("history/"+p.Name+"/signatures.jsonl")) != 0 {
			t.Errorf("signed after no: %s", msg)
		}
	})
	t.Run("a missed touch at a signature", func(t *testing.T) {
		m := mrNew(t, 1)
		m.onSigns = func(n int) {
			if n == 3 {
				m.cards[0].NoTouch()
				m.cards[1].NoTouch()
			}
		}
		m.stopped(ceremony.StepMainKeySign, "a key B may exist", "a key C may exist")
	})
	t.Run("a card pulled at a signature", func(t *testing.T) {
		m := mrNew(t, 1)
		m.onSigns = func(n int) {
			if n == 3 {
				m.cards[0].PullBefore(rootcardtest.Point{Command: rootcardtest.Authenticate})
				m.cards[1].PullBefore(rootcardtest.Point{Command: rootcardtest.Authenticate})
			}
		}
		m.stopped(ceremony.StepMainKeySign, "a key B may exist")
	})
}

func TestTheMainKeyRunDoesNotWriteOverARevocationFile(t *testing.T) {
	m := mrNew(t, 1)
	planted := ""
	m.onYes = func() {
		fp := regexp.MustCompile(`key B, on the card root-a: ([0-9A-Fa-f]{40})`).FindStringSubmatch(m.console.String())
		if fp == nil {
			t.Fatalf("no fingerprint: %s", m.console)
		}
		planted = fp[1] + ".superseded.asc"
		if err := os.WriteFile(filepath.Join(m.revDir, planted), []byte("planted"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, msg := m.stopped(ceremony.StepRevocationFiles, "stands in the revocation folder already")
	if data, err := os.ReadFile(filepath.Join(m.revDir, planted)); err != nil || string(data) != "planted" {
		t.Errorf("the file was changed: %q %v", data, err)
	}
	if strings.Contains(msg, "files stand in the revocation folder and are of a birth that did not finish: "+planted) {
		t.Errorf("the planted file is named as one of this run: %s", msg)
	}
}

func TestTheMainKeyRunStopsWhenTheDiskIsFull(t *testing.T) {
	for file, step := range map[string]string{
		"births.jsonl": ceremony.StepAttempt,
		"roots/B/":     ceremony.StepArtifacts,
		"roots/C/":     ceremony.StepArtifacts,
		"trust/":       ceremony.StepArtifacts,
		"/transcript":  ceremony.StepTranscript,
		"/record.json": ceremony.StepRecord,
	} {
		t.Run(file, func(t *testing.T) {
			m := mrNew(t, 1)
			m.fsst.kind, m.fsst.err = "write", errors.New("the disk is full")
			m.fsst.onAny = func(kind, desc string) {
				if kind == "write" && m.fsst.at == 0 && m.fsst.armed && strings.Contains(desc, file) {
					m.fsst.at = m.fsst.writes + 1
				}
			}
			says := []string{"the disk is full"}
			want := 4
			if step == ceremony.StepAttempt {
				says, want = append(says, "no key was made"), 0
			} else {
				says = append(says, "these revocation files stand in the revocation folder and are of a birth that did not finish", "a key B may exist")
			}
			m.stopped(step, says...)
			if n := len(m.revocations()); n != want {
				t.Errorf("%d revocation files, want %d", n, want)
			}
		})
	}
}

// The status of a bundle counts the overlap from the record.
func TestTheMainKeyRunOverlapIsReadFromTheRecord(t *testing.T) {
	m := mrNew(t, 1)
	m.mkyRoot("2027-05-26", "2027-02-01")
	if _, _, err := m.birth(); err != nil {
		t.Fatal(err)
	}
	st, err := personalstate.Read(context.Background(), m.fs())
	if err != nil {
		t.Fatal(err)
	}
	r, err := st.RetirementAt(m.now)
	if err != nil || r.OverlapEnds.Format(time.RFC3339) != "2027-02-02T00:00:00Z" {
		t.Errorf("%+v %v", r, err)
	}
}
