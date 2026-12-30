//go:build linux

package cli

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/verifier"
)

// The life of the main keys through the command, as a person lives it, on simulated cards. After each step the history is
// clean, status says what is due and the next plan is the next step. The names start with le.

const leRoot = "want/roots/openpgp.yaml"

// leRig is the bundle and the cards of one life. day is the day-to-day card in use, pub the serial of the root card of the published key.
type leRig struct {
	m   *mkbRig
	c   *acCase
	day *crCard
	pub uint32
	// revDirs are the folders of the revocation files of the births before the newest one.
	revDirs []string
}

func leNew(t *testing.T) *leRig {
	t.Helper()
	m := mkbNew(t)
	return &leRig{m: m, c: m.k.c, pub: 101}
}

// root opens the root card of the published key.
func (l *leRig) root(e *Env) {
	e.RootSignOpener = func(ctx context.Context, serial uint32, row int) (ceremony.RootSignCard, error) {
		if serial != l.pub {
			l.c.t.Errorf("the root card %d was opened to sign, and %d holds the published key", serial, l.pub)
		}
		o := l.m.cards[serial].Options(rootcard.JobSign)
		o.Serial, o.Row = serial, row
		card, err := rootcard.Open(ctx, o)
		if err != nil {
			return nil, err
		}
		l.c.t.Cleanup(func() { _ = card.Close() })
		return card, nil
	}
}

// The words of a plan that say which step is next, and the tags of the lines of status that say what is missing.
var (
	leSteps = regexp.MustCompile(`nothing to apply|makes two new main keys|makes your first two main keys|makes one new standby main key, [A-Z]|adopts the root card [a-z-]+|` +
		`sets up the card [a-z]+|adds 2 subkeys to the published key [A-Z]|makes the encryption key of generation \d+|loads the encryption key on the card [a-z]+|` +
		`key [A-Z, ]+ is revoked|encryption_generation is \d+, and the published key has no live encryption key`)
	leDue = []struct {
		tag  string
		line *regexp.Regexp
	}{
		{"sign", regexp.MustCompile(`(?m)^due under key [A-Z]: a subkey to sign;`)},
		{"auth", regexp.MustCompile(`(?m)^due under key [A-Z]: a subkey to authenticate;`)},
		{"enc", regexp.MustCompile(`(?m)^due under key [A-Z]: (?:a new encryption key;|an encryption key$)`)},
		{"standby", regexp.MustCompile(`(?m)^due under key [A-Z]: a new standby key$`)},
		{"former", regexp.MustCompile(`(?m)^critical: root former-key-revoked:`)},
		{"standby-due", regexp.MustCompile(`(?m)^alert: root standby-due:`)},
		{"unloaded", regexp.MustCompile(`(?m)^card \w+, serial \d+, has no load`)},
		{"nothing", regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(nothingDueLine) + `$`)},
	}
)

// after holds the bundle to what a step left: the history is clean, status has exactly the tags of due, every line of
// due names the published key, and the next plan is the step plan and no other.
func (l *leRig) after(step, due, plan string) {
	t := l.c.t
	t.Helper()
	l.c.now = l.c.now.Add(time.Second)
	if h := l.m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
		t.Fatalf("%s: check history: (%d, %q, %q)", step, int(h.code), h.stdout, h.stderr)
	}
	s := l.m.k.do(nil, nil, "status")
	var tags []string
	for _, d := range leDue {
		if d.line.MatchString(s.stdout) {
			tags = append(tags, d.tag)
		}
	}
	if got := strings.Join(tags, " "); got != due {
		t.Errorf("%s: status says %q, want %q:\n%s", step, got, due, s.stdout)
	}
	// before the birth, a person who had no key before has no state to read
	if under := regexp.MustCompile(`due under key ([A-Z])`).FindAllStringSubmatch(s.stdout, -1); len(under) > 0 {
		p := toState(t, l.c.bundle).Published()
		for _, m := range under {
			if m[1] != p.Label {
				t.Errorf("%s: status says that something is due under key %s, and %s is published", step, m[1], p.Label)
			}
		}
	}
	r := l.m.k.do(nil, nil, "apply", "--plan-only")
	if got := strings.Join(leSteps.FindAllString(r.stdout+r.stderr, -1), ", "); got != plan {
		t.Errorf("%s: the next plan is %q, want %q:\n%s%s", step, got, plan, r.stdout, r.stderr)
	}
	if l.c.keys == "" {
		neWords(t, step+": status", s.stdout+s.stderr)
		neWords(t, step+": the plan", r.stdout+r.stderr)
	}
}

// run plans and runs the next step with the day card in use.
func (l *leRig) run(port bool, lines ...string) {
	l.c.t.Helper()
	toRun(l.c, l.day, l.root, port, lines...)
}

// born is the birth of B and C.
func (l *leRig) born() {
	l.c.t.Helper()
	// status reads the history, so it does not know yet that the root file asks for two new keys
	due, plan := "nothing", "makes two new main keys"
	if l.c.keys == "" {
		// status does not say "nothing" to a person who still waits for the first keys: its information line says what comes
		due, plan = "", "makes your first two main keys"
	}
	l.after("the adoption of the two root cards", due, plan)
	l.c.now = l.c.now.Add(time.Second)
	l.m.path, l.m.digest = l.m.k.plan()
	if r := l.m.run(l.m.straight(), nil, l.m.flags()...); r.code != ExitOK {
		l.c.t.Fatalf("the birth: (%d, %q)", int(r.code), r.stderr)
	}
	l.after("the birth of B and C", "sign auth enc", "nothing to apply")
}

// dayCard puts a new day-to-day card in use: its card file, two delegations, its set-up and the two daily keys under the published key. before and
// after are what status says before the daily keys are made, and after it.
func (l *leRig) dayCard(name, serial string, number int64, suffix, pin, before, after string) {
	c := l.c
	c.t.Helper()
	published := toState(c.t, c.bundle).Published().Label
	c.put("want/cards/"+name+".yaml", "version: 1\nserial: \""+serial+"\"\nkind: day-to-day\napplications: [openpgp]\n")
	toDelegation(c, "sign-"+suffix, "sign", name)
	toDelegation(c, "auth-"+suffix, "authenticate", name)
	c.now = c.now.Add(time.Minute)
	l.day = crNewCard(c.t, c.now, openpgpcardtest.Options{Serial: serial, AdminPIN: stFactory})
	l.day.number = number
	l.after("the files of the card "+name, before, "sets up the card "+name)
	l.run(true, stPass, stPass, "")
	l.after("the set-up of the card "+name, before, "adds 2 subkeys to the published key "+published)
	c.now = c.now.Add(time.Minute)
	l.day.maker = useMadeUpMaker(c.t, c.now)
	l.run(true, pin, stPass, crUserPIN)
	next := "nothing to apply"
	if data, err := os.ReadFile(filepath.Join(c.bundle, leRoot)); err != nil {
		c.t.Fatal(err)
	} else if g := regexp.MustCompile(`encryption_generation: (\d+)`).FindSubmatch(data); g != nil {
		next = "makes the encryption key of generation " + string(g[1])
	}
	l.after("the daily keys on the card "+name, after, next)
}

// encrypt makes the encryption key that is due and loads it onto the day card. made and loaded are what status says.
func (l *leRig) encrypt(pin, card, made, loaded string) {
	l.c.t.Helper()
	l.run(false, pin, ekPass, ekPass)
	l.after("the make of the encryption key", made, "loads the encryption key on the card "+card)
	l.run(true, ekPass, stPass)
	l.after("the load of the encryption key", loaded, "nothing to apply")
}

// revocationFile is the compromised revocation file of the key with the fingerprint, made at its birth.
func (l *leRig) revocationFile(fingerprint string) string {
	l.c.t.Helper()
	for _, dir := range append(slices.Clone(l.revDirs), l.m.revDir) {
		path := filepath.Join(dir, fingerprint+".compromised.asc")
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	l.c.t.Fatalf("no revocation file of %s", fingerprint)
	return ""
}

// revoke revokes the published key with its file, and makes the edit of the root file that the command prints. due is what status says then, and
// plan the step that is next after the edit.
func (l *leRig) revoke(label string, next uint32, due, plan string) {
	c := l.c
	c.t.Helper()
	p := toState(c.t, c.bundle).Published()
	if p.Label != label {
		c.t.Fatalf("the published key is %s, not %s", p.Label, label)
	}
	c.now = c.now.Add(time.Second)
	r := crDo(c, l.day, nil, func(e *Env) { e.Stdin, e.StdinIsTerminal = strings.NewReader(p.Fingerprint[:8]+"\n"), true },
		"revoke", label, "--reason", "compromised", "--material", l.revocationFile(p.Fingerprint))
	if r.code != ExitOK {
		c.t.Fatalf("revoke %s: (%d, %q)", label, int(r.code), r.stderr)
	}
	l.pub = next
	revoked := "key B is revoked"
	if label == "C" {
		revoked = "key B, C is revoked"
	}
	l.after("revoke "+label, due, revoked)
	toEditRoot(c, leRoot, r.stderr)
	l.after("the edit of the root file for "+label, due, plan)
}

// standby adopts a third root card and births the standby D on it. pin is that of the card of the published key, due what status says before the
// birth and after what it says when D is born.
func (l *leRig) standby(pin, due, after string) {
	c, m := l.c, l.m
	c.t.Helper()
	c.put("want/cards/root-c.yaml", "version: 1\nserial: \"303\"\nkind: root\napplications: [piv]\n")
	toReplace(c, leRoot, "keys:\n", "keys:\n  - {label: D, role: standby, card: root-c, user_ids: [quokka@example.org]}\n")
	m.k.card = rootcardtest.New(c.t, rootcardtest.Options{Serial: 303, PIN: mkbPINNew})
	m.k.mg = mgmtcardtest.New(mgmtcardtest.Options{Serial: 303})
	m.cards[303], m.mg[303] = m.k.card, m.k.mg
	l.after("the files of the card root-c and of D", due, "adopts the root card root-c")
	c.now = c.now.Add(time.Second)
	path, digest := m.k.plan()
	if r := m.k.do(crTerm(rcaPass, rcaPass, "", ""), nil, "apply", path, "--confirm", digest); r.code != ExitOK {
		c.t.Fatalf("the adoption of 303: (%d, %q)", int(r.code), r.stderr)
	}
	l.after("the adoption of root-c", due, "makes one new standby main key, D")
	m.ports, m.cardsPlugged = map[string]uint32{"1-1": l.pub, "1-2": 303}, []string{"1-1", "1-2"}
	// the folder of the revocation files of a birth is empty
	l.revDirs = append(l.revDirs, m.revDir)
	m.revDir = c.t.TempDir()
	c.now = c.now.Add(time.Second)
	m.path, m.digest = m.k.plan()
	term := crTerm(rcaPass, pin, mkbPINNew, adNewPass, "yes")
	if c.keys == "" {
		term = crTerm(rcaPass, pin, mkbPINNew, "yes")
	}
	if r := m.run(term, nil, m.flags()...); r.code != ExitOK {
		c.t.Fatalf("the birth of D: (%d, %q) %q", int(r.code), r.stderr, term.written)
	}
	l.after("the birth of D", after, "nothing to apply")
}

// gnuPG imports the certificates of the newest trust set into an empty home and holds each main key to its state: revoked or not, and certified by the
// keys of by.
func (l *leRig) gnuPG(revoked string, by map[string]string) {
	t := l.c.t
	t.Helper()
	st := toState(t, l.c.bundle)
	files, err := filepath.Glob(filepath.Join(l.c.bundle, filepath.FromSlash(st.SetDir), "*.asc"))
	if err != nil || len(files) != len(st.MainKeys) {
		t.Fatalf("%d certificates for %d keys: %v", len(files), len(st.MainKeys), err)
	}
	h := verifier.NewGPGHome(t)
	// the clock of the ceremonies, so that no certification ends with the passing of real time
	at := "--faked-system-time=" + l.c.now.UTC().Format("20060102T150405") + "!"
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, status, err := h.Run(data, at, "--import"); err != nil {
			t.Fatalf("import: %v: %s", err, status)
		}
	}
	ids := map[string]string{}
	for _, k := range st.MainKeys {
		ids[k.Label] = strings.ToUpper(k.Fingerprint[len(k.Fingerprint)-16:])
	}
	for _, k := range st.MainKeys {
		out, status, err := h.Run(nil, at, "--with-colons", "--check-signatures", k.Fingerprint)
		if err != nil {
			t.Fatalf("list %s: %v: %s", k.Label, err, status)
		}
		validity, good := "", map[string]bool{}
		for line := range strings.Lines(string(out)) {
			switch f := strings.Split(line, ":"); {
			case f[0] == "pub":
				validity = f[1]
			case f[0] == "sig" && f[1] == "!" && len(f) > 10 && strings.HasPrefix(f[10], "1") && f[4] != ids[k.Label]:
				for label, id := range ids {
					if f[4] == id {
						good[label] = true
					}
				}
			}
		}
		var issuers []string
		for label := range good {
			issuers = append(issuers, label)
		}
		slices.Sort(issuers)
		if (validity == "r") != strings.Contains(revoked, k.Label) || strings.Join(issuers, "") != by[k.Label] {
			t.Errorf("GnuPG: key %s: validity %q, certified by %q, want by %q:\n%s", k.Label, validity, issuers, by[k.Label], out)
		}
	}
}

// Daily keys and the encryption key under B, a takeover by C, keys under C and a new standby D.
func TestTheLifeOfTheMainKeysUnderTheFirstAndTheSecondKey(t *testing.T) {
	l := leNew(t)
	l.born()
	l.dayCard("day", crSerial, 0, "b", rcaPIN, "sign auth enc", "enc")
	toReplace(l.c, leRoot, "encryption: false", "encryption: true\nencryption_generation: 1")
	l.after("encryption: true", "enc", "makes the encryption key of generation 1")
	// a card that has no load yet waits for the key, so status does not say that nothing is due
	l.encrypt(rcaPIN, "day", "unloaded", "nothing")
	const takenOver = "sign auth enc standby former standby-due"
	l.revoke("B", 202, takenOver, "encryption_generation is 1, and the published key has no live encryption key")
	toReplace(l.c, leRoot, "encryption_generation: 1", "encryption_generation: 2")
	l.dayCard(toCard, toSerial, 12345678, "c", mkbPIN, takenOver, "enc standby former standby-due")
	l.encrypt(mkbPIN, toCard, "standby standby-due unloaded", "standby standby-due")
	l.standby(mkbPIN, "standby standby-due", "nothing")
	l.gnuPG("B", map[string]string{"B": "A", "C": "AB", "D": "AC"})
}

// A takeover before any daily key, a new standby D, a second takeover by D and daily keys under D.
func TestTheLifeOfTheMainKeysThroughTwoTakeovers(t *testing.T) {
	l := leNew(t)
	l.born()
	l.day = crNewCard(t, l.c.now, openpgpcardtest.Options{AdminPIN: stFactory})
	const takenOver = "sign auth enc standby former standby-due"
	l.revoke("B", 202, takenOver, "nothing to apply")
	l.standby(mkbPIN, takenOver, "sign auth enc former")
	l.revoke("C", 303, takenOver, "nothing to apply")
	l.dayCard(toCard, toSerial, 12345678, "d", mkbPINNew, takenOver, "enc standby former standby-due")
	l.gnuPG("BC", map[string]string{"B": "A", "C": "AB", "D": "AC"})
}
