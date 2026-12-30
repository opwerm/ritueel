//go:build linux

package cli

import (
	"context"
	"crypto"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// A takeover from the first birth to the keys under the standby, through the command, on simulated cards. The names start with to.

// toSerial is the serial of the new day-to-day card, and toCard the name of its card file.
const (
	toSerial = "12345678"
	toCard   = "spare"
)

// standbyRoot opens the simulated root card of the standby, and fails the test for that of the revoked key.
func (m *mkbRig) standbyRoot(e *Env) {
	e.RootSignOpener = func(ctx context.Context, serial uint32, row int) (ceremony.RootSignCard, error) {
		if serial != 202 {
			m.k.c.t.Errorf("the root card %d was opened to sign", serial)
		}
		o := m.cards[serial].Options(rootcard.JobSign)
		o.Serial, o.Row = serial, row
		card, err := rootcard.Open(ctx, o)
		if err != nil {
			return nil, err
		}
		m.k.c.t.Cleanup(func() { _ = card.Close() })
		return card, nil
	}
}

// toState is the state of the bundle in dir.
func toState(t *testing.T, dir string) *personalstate.State {
	t.Helper()
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	st, err := personalstate.Read(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// toRun plans what is due, a second later than the run before, and runs the saved plan at a terminal that gives the lines. port names the port of a day
// card, which a run that has none does not take.
func toRun(c *acCase, k *crCard, root func(e *Env), port bool, lines ...string) string {
	c.t.Helper()
	c.now = c.now.Add(time.Second)
	path, digest := pkPlan(c, k)
	term := crTerm(lines...)
	args := []string{"apply", path, "--confirm", digest}
	if port {
		args = append(args, "--card-port", crPort)
	}
	r := crDo(c, k, term, root, args...)
	if r.code != ExitOK || term.asked != len(lines) {
		c.t.Fatalf("%v: (%d, %q), %d entries: %q", lines, int(r.code), r.stderr, term.asked, term.written)
	}
	// no key directory is given, so no run here can sign with the adopted key; this holds that none asks for it either
	if strings.Contains(term.written, "passphrase of the key file") || strings.Contains(r.stderr, "key directory") {
		c.t.Errorf("the run asks for the adopted key: %q %q", term.written, r.stderr)
	}
	return term.written
}

func toReplace(c *acCase, rel, old, new string) {
	c.t.Helper()
	data, err := os.ReadFile(filepath.Join(c.bundle, filepath.FromSlash(rel)))
	if err != nil {
		c.t.Fatal(err)
	}
	if !strings.Contains(string(data), old) {
		c.t.Fatalf("no %q in %s: %s", old, rel, data)
	}
	c.put(rel, strings.Replace(string(data), old, new, 1))
}

// The two lines that revoke prints after a takeover. The labels of the edit below are read from the first.
var toRootStep = regexp.MustCompile(`(?m)^  in the root file: take the entry of key ([A-Z]) out of keys, give key ([A-Z]) role: published with replaces: ` +
	`(?:([A-Z]) and the same overlap_until|(none)), keep its card and user_ids; with encryption: true, raise encryption_generation in the same edit$`)

const toCardStep = "  add a card file for a new day-to-day card and delegations with new names, then run ritueel apply until it says nothing to apply\n"

// toEditRoot makes the edit of the root file that the printed line asks for, all but the number of the encryption key.
func toEditRoot(c *acCase, rel, printed string) {
	c.t.Helper()
	m := toRootStep.FindStringSubmatch(printed)
	if m == nil || !strings.Contains(printed, toCardStep) {
		c.t.Fatalf("the steps after the takeover are not printed:\n%s", printed)
	}
	data, err := os.ReadFile(filepath.Join(c.bundle, filepath.FromSlash(rel)))
	if err != nil {
		c.t.Fatal(err)
	}
	entry := func(label string) string {
		line := regexp.MustCompile(`(?m)^  - \{label: ` + label + `,.*\n`).FindString(string(data))
		if line == "" {
			c.t.Fatalf("no key %s in %s: %s", label, rel, data)
		}
		return line
	}
	gone, next := entry(m[1]), entry(m[2])
	replaces := "replaces: " + m[3] + ", " + regexp.MustCompile(`overlap_until: "[^"]*"`).FindString(gone)
	if m[4] != "" { // a person who had no key before has no overlap
		replaces = "replaces: " + m[4]
	}
	toReplace(c, rel, gone, "")
	toReplace(c, rel, next, strings.Replace(next, "role: standby,", "role: published, "+replaces+",", 1))
}

func toDelegation(c *acCase, name, capability, card string) {
	c.put("want/delegations/"+name+".yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: "+capability+"\ncard: "+card+"\ntouch: on\n")
}

// toCut is a root card that is pulled out when it is to sign.
type toCut struct{ ceremony.RootSignCard }

func (c toCut) Signer(ctx context.Context, attested []byte, touch func()) (crypto.Signer, error) {
	s, err := c.RootSignCard.Signer(ctx, attested, touch)
	return toNoSign{s}, err
}

type toNoSign struct{ crypto.Signer }

func (toNoSign) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("test: the root card was pulled out")
}

// The day card was set up under B and used for no key, so it is not old and C binds a key of it.
func TestATakeoverRunThatStoppedIsClosedAndRunAgain(t *testing.T) {
	const root = "want/roots/openpgp.yaml"
	m, k := pkNew(t)
	c := m.k.c

	b := toState(t, c.bundle).Published().Fingerprint
	c.now = c.now.Add(time.Second)
	r := crDo(c, k, nil, func(e *Env) { e.Stdin, e.StdinIsTerminal = strings.NewReader(b[:8]+"\n"), true },
		"revoke", "B", "--reason", "compromised", "--material", filepath.Join(m.revDir, b+".compromised.asc"))
	if r.code != ExitOK {
		t.Fatalf("revoke: (%d, %q)", int(r.code), r.stderr)
	}
	// the delegation was never bound, and its card is not old
	if strings.Contains(r.stderr, "take out delegations/") {
		t.Errorf("revoke asks to take a delegation out:\n%s", r.stderr)
	}
	toEditRoot(c, root, r.stderr)
	signsOfB := m.cards[101].Received(rootcardtest.Authenticate)

	c.now = c.now.Add(time.Second)
	path, digest := pkPlan(c, k)
	name := filepath.Base(filepath.Dir(path))
	term := crTerm(mkbPIN, stPass, crUserPIN)
	r = crDo(c, k, term, func(e *Env) {
		m.standbyRoot(e)
		open := e.RootSignOpener
		e.RootSignOpener = func(ctx context.Context, serial uint32, row int) (ceremony.RootSignCard, error) {
			card, err := open(ctx, serial, row)
			return toCut{card}, err
		}
	}, "apply", path, "--confirm", digest, "--card-port", crPort)
	if r.code != ExitFailure || !strings.Contains(r.stderr, "the root card was pulled out") || !strings.Contains(r.stderr, "ritueel close "+name) {
		t.Fatalf("the stop: (%d, %q)", int(r.code), r.stderr)
	}
	for file, stands := range map[string]bool{"attempt.json": true, "record.json": false} {
		if _, err := os.Stat(filepath.Join(c.bundle, "history", name, file)); (err == nil) != stands {
			t.Errorf("%s after the stop: %v", file, err)
		}
	}

	c.now = c.now.Add(time.Second)
	if r = crDo(c, k, nil, nil, "close", name, "--reason", "the root card was pulled out", "--confirm", digest); r.code != ExitOK {
		t.Fatalf("close: (%d, %q)", int(r.code), r.stderr)
	}
	c.now = c.now.Add(time.Minute)
	// the request of the key that the stopped run made stands, so C signs it and no day card is used
	opens := k.opens
	toRun(c, k, m.standbyRoot, false, mkbPIN)
	if k.opens != opens {
		t.Errorf("the day card was opened %d times", k.opens-opens)
	}

	st := toState(t, c.bundle)
	if p := st.Published(); p.Label != "C" || !slices.Contains(p.Delegations, "delegations/daily") || len(p.Subkeys) != 1 {
		t.Errorf("under C: %+v", p)
	}
	if m.cards[101].Received(rootcardtest.Authenticate) != signsOfB {
		t.Error("the card of B was asked to sign after the takeover")
	}
	if h := m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}

func TestATakeoverThroughTheCommandsEndsWithANewStandbyDue(t *testing.T) {
	const root = "want/roots/openpgp.yaml"
	m, k := pkNew(t)
	c := m.k.c

	// under B: the daily signing key and the encryption key
	toRun(c, k, m.root, true, rcaPIN, stPass, crUserPIN)
	toReplace(c, root, "encryption: false", "encryption: true\nencryption_generation: 1")
	toRun(c, k, m.root, false, rcaPIN, ekPass, ekPass)

	// a plan under B that is saved and not run
	toDelegation(c, "later", "authenticate", "day")
	c.now = c.now.Add(time.Second)
	stalePath, staleDigest := pkPlan(c, k)

	b := toState(t, c.bundle).Published().Fingerprint
	files, err := filepath.Glob(filepath.Join(m.revDir, b+".compromised.asc"))
	if err != nil || len(files) != 1 {
		t.Fatalf("the revocation file of B: %v, %v", files, err)
	}
	c.now = c.now.Add(time.Second)
	r := crDo(c, k, nil, func(e *Env) { e.Stdin, e.StdinIsTerminal = strings.NewReader(b[:8]+"\n"), true },
		"revoke", "B", "--reason", "compromised", "--material", files[0])
	if r.code != ExitOK {
		t.Fatalf("revoke: (%d, %q)", int(r.code), r.stderr)
	}

	printed := r.stderr
	// the files of the trust set that revoke wrote, to hold them to those of the set at the end
	revoked := toState(t, c.bundle)
	set := rvSnapshot(t, filepath.Join(c.bundle, filepath.FromSlash(revoked.SetDir)))

	// the saved plan is stale, and the root file as it was is refused: nothing is asked and nothing is written
	before := rvSnapshot(t, c.bundle)
	opens, verifies := k.opens, k.verifies()
	term := crTerm()
	r = crDo(c, k, term, m.standbyRoot, "apply", stalePath, "--confirm", staleDigest, "--card-port", crPort)
	if r.code != ExitRefused || !strings.Contains(r.stderr, "was made against") {
		t.Errorf("the saved plan of B: (%d, %q)", int(r.code), r.stderr)
	}
	r = crDo(c, k, term, m.standbyRoot, "apply", "--plan-only")
	for _, want := range []string{"key B is revoked, and key C is the published key now", "Give key C role: published, card: root-b, replaces: A and overlap_until: \"2027-05-26\""} {
		if r.code == ExitOK || !strings.Contains(r.stderr, want) {
			t.Errorf("the root file as it was: (%d), no %q in %q", int(r.code), want, r.stderr)
		}
	}
	if term.asked != 0 || term.written != "" || k.opens != opens || k.verifies() != verifies {
		t.Errorf("%d entries, %q, the day card was used", term.asked, term.written)
	}
	if after := rvSnapshot(t, c.bundle); !maps.Equal(before, after) {
		t.Error("a refusal wrote into the bundle")
	}

	// the edited files. No signature is asked of the card of B from here on.
	signsOfB := m.cards[101].Received(rootcardtest.Authenticate)
	if signsOfB == 0 {
		t.Fatal("the card of B signed nothing before the takeover, so the count says nothing")
	}
	toEditRoot(c, root, printed)
	// later was never bound and names the old card: the steps ask to take it out. A second run asks so too, and no
	// longer for the edit of the root file that is made.
	const takeOut = "  take out delegations/later: it was never bound and names an old card, so apply refuses it\n"
	if !strings.Contains(printed, takeOut) || strings.Contains(printed, "take out delegations/daily") {
		t.Errorf("the steps of the takeover:\n%s", printed)
	}
	r = crDo(c, k, nil, func(e *Env) { e.Stdin, e.StdinIsTerminal = strings.NewReader(""), true },
		"revoke", "B", "--reason", "compromised", "--material", files[0])
	if r.code != ExitRefused || !strings.Contains(r.stderr, takeOut) || !strings.Contains(r.stderr, toCardStep) || toRootStep.MatchString(r.stderr) {
		t.Errorf("a second revoke after the edit: (%d, %q)", int(r.code), r.stderr)
	}
	if err := os.Remove(filepath.Join(c.bundle, "want", "delegations", "later.yaml")); err != nil {
		t.Fatal(err)
	}
	c.put("want/cards/"+toCard+".yaml", "version: 1\nserial: \""+toSerial+"\"\nkind: day-to-day\napplications: [openpgp]\n")
	toDelegation(c, "sign-c", "sign", toCard)
	toDelegation(c, "auth-c", "authenticate", toCard)
	c.now = c.now.Add(time.Second)
	k2 := crNewCard(t, c.now, openpgpcardtest.Options{Serial: toSerial, AdminPIN: stFactory})
	k2.number = 12345678

	// the encryption key of B was of generation 1, so the file must ask for a higher one before anything is planned
	r = crDo(c, k2, nil, nil, "apply", "--plan-only")
	if r.code == ExitOK || !strings.Contains(r.stderr, "write 2") {
		t.Errorf("generation 1 after the takeover: (%d, %q)", int(r.code), r.stderr)
	}
	toReplace(c, root, "encryption_generation: 1", "encryption_generation: 2")

	// under a published key the questions for a new passphrase name no key file
	const ofItsOwn = "Choose one of its own: one that opens nothing else. Write it down"
	if said := toRun(c, k2, m.standbyRoot, true, stPass, stPass, ""); !strings.Contains(said, ofItsOwn) {
		t.Errorf("the set-up under C asks: %q", said)
	}
	c.now = c.now.Add(time.Minute)
	k2.maker = useMadeUpMaker(t, c.now)
	toRun(c, k2, m.standbyRoot, true, mkbPIN, stPass, crUserPIN)
	if said := toRun(c, k2, m.standbyRoot, false, mkbPIN, ekPass, ekPass); !strings.Contains(said, "ritueel does not compare it with another") {
		t.Errorf("the make under C asks: %q", said)
	}
	toRun(c, k2, m.standbyRoot, true, ekPass, stPass)

	if m.cards[101].Received(rootcardtest.Authenticate) != signsOfB {
		t.Error("the card of B was asked to sign after the takeover")
	}
	st := toState(t, c.bundle)
	if p := st.Published(); p.Label != "C" || len(p.Delegations) != 2 || !st.NothingMissingUnderPublished(c.now) || st.EncryptionOf(p).Current == nil || st.EncryptionOf(p).Current.Generation != 2 {
		t.Errorf("under C: %+v", p)
	}
	// the last printed step: run apply until it says this
	if r = crDo(c, k2, nil, nil, "apply", "--plan-only"); r.code != ExitOK || !strings.Contains(r.stdout, nothingToApply) {
		t.Errorf("after the last run: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	// only the certificate of the new published key was added to (record 0008, rule 29)
	last := rvSnapshot(t, filepath.Join(c.bundle, filepath.FromSlash(st.SetDir)))
	own := st.Published().Fingerprint
	if len(last) != len(set) {
		t.Errorf("the trust set has %d entries, and had %d after the revoke", len(last), len(set))
	}
	for path, data := range set {
		rel := strings.TrimPrefix(path, filepath.Join(c.bundle, filepath.FromSlash(revoked.SetDir)))
		now, ok := last[filepath.Join(c.bundle, filepath.FromSlash(st.SetDir))+rel]
		if !ok || (now != data) != (strings.HasPrefix(rel, "/"+own+".")) {
			t.Errorf("%s of the trust set: there %v, changed %v", rel, ok, now != data)
		}
	}
	if h := m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	s := m.k.do(nil, nil, "--output", "json", "status")
	if s.code != ExitAlert || !strings.Contains(s.stdout, `"findings":[{"level":"alert","kind":"root","name":"standby-due"}]}`) {
		t.Errorf("status: (%d)\n%s", int(s.code), s.stdout)
	}
}
