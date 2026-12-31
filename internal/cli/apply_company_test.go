//go:build linux

package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/recoverypair"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The birth of a company's root through the command, on two simulated root cards and a pseudo terminal. No device is listed or opened. The names
// hold CompanyRootThroughTheCommand.

const (
	coHandA = "hand over words for the first card"
	coHandB = "hand over words for the second card"
	coPassA = "company sealed words for the first card"
	coPassB = "company sealed words for the second card"
	coPassS = "company words for the pair in software"
	// the card of a root key that is added after the birth
	coHandC = "hand over words for the third card"
	coPassC = "company sealed words for the third card"
)

// coRig is a company bundle that asks for its root, beside the personal bundle that adopted both cards and was born.
type coRig struct {
	m      *mkbRig
	dir    string
	revDir string
	// sheets are the lines of every paper that was shown, and typed is what the person typed at a question.
	sheets, typed []string
}

func coEdit(t *testing.T, dir, rel, old, to string) {
	t.Helper()
	path := filepath.Join(dir, rel)
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	text := string(b) + to
	if old != "" {
		text = strings.Replace(string(b), old, to, 1)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func coCopy(t *testing.T, from, to, pattern string) {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(from, pattern))
	if err != nil || len(found) == 0 {
		t.Fatalf("nothing to copy at %s: %v", pattern, err)
	}
	for _, path := range found {
		rel, err := filepath.Rel(from, path)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		coEdit(t, to, rel, "", string(b))
	}
}

// coNew makes the company bundle from the template and brings it to where its plan can be made: the requests are written, the personal bundle
// answered each, and the answers are back.
func coNew(t *testing.T) *coRig { return coNewOf(t, "root") }

// coNewOf is coNew with root cards of the kind in their card files.
func coNewOf(t *testing.T, kind string) *coRig {
	t.Helper()
	m := mkbNew(t)
	if r := m.run(m.straight(), nil, m.flags()...); r.code != ExitOK {
		t.Fatalf("the birth of the person's keys: (%d, %q)", int(r.code), r.stderr)
	}
	k := &coRig{m: m, dir: filepath.Join(t.TempDir(), "company"), revDir: t.TempDir()}
	starter := []string{"new", k.dir}
	if kind == "rehearsal" { // a test root is born on such cards only
		starter = []string{"new", "--test-root", k.dir}
	}
	if r := adRun(t, nil, starter...); r.code != ExitOK {
		t.Fatalf("new: (%d, %q)", int(r.code), r.stderr)
	}
	coEdit(t, k.dir, "ritueel.yaml", "", "root_keys:\n  - {label: A, card: root-a}\n  - {label: B, card: root-b}\nbackup_recovery: true\n")
	for name, serial := range map[string]string{"root-a": "101", "root-b": "202"} {
		coEdit(t, k.dir, "want/cards/"+name+".yaml", "", "version: 1\nserial: \""+serial+"\"\nkind: "+kind+"\napplications: [piv]\nother_rows: [2]\n")
	}
	m.k.c.now = m.k.c.now.Add(time.Second)
	if r := k.do(nil, "apply"); r.code != ExitOK {
		t.Fatalf("the requests: (%d, %q)", int(r.code), r.stderr)
	}
	for _, a := range [][2]string{{"root-a", coHandA}, {"root-b", coHandB}} {
		coCopy(t, k.dir, m.k.c.bundle, "requests/card-secrets-"+a[0]+"/*.json")
		m.k.c.now = m.k.c.now.Add(time.Second)
		path, digest := m.k.plan()
		if r := m.k.do(crTerm(rcaPass, a[1], a[1]), nil, "apply", path, "--confirm", digest); r.code != ExitOK {
			t.Fatalf("the answer for %s: (%d, %q)", a[0], int(r.code), r.stderr)
		}
		coCopy(t, m.k.c.bundle, k.dir, "requests/card-secrets-"+a[0]+"/*.age")
	}
	return k
}

// wire gives the run both simulated cards.
func (k *coRig) wire(e *Env) {
	k.m.env(e)
	e.Now = func() time.Time { return k.m.k.c.now }
	open := func(ctx context.Context, serial uint32, row int, job rootcard.Job, purpose string) (*rootcard.Card, error) {
		o := k.m.cards[serial].Options(job)
		o.Serial, o.Row = serial, row
		if purpose != "" {
			o.Purpose = purpose
		}
		card, err := rootcard.Open(ctx, o)
		if err == nil {
			k.m.k.c.t.Cleanup(func() { _ = card.Close() })
		}
		return card, err
	}
	e.RootCardOpener = func(ctx context.Context, serial uint32, row int) (ceremony.RootCard, error) {
		c, err := open(ctx, serial, row, rootcard.JobAdopt, "")
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	e.CompanyBirthOpener = func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.CompanyBirthCard, error) {
		c, err := open(ctx, serial, row, rootcard.JobBirth, purpose)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	e.CompanyRenewOpener = func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.RootSignCard, error) {
		c, err := open(ctx, serial, row, rootcard.JobSign, purpose)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	e.CompanyKeyOpener = func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.MainKeySignCard, error) {
		c, err := open(ctx, serial, row, rootcard.JobSign, purpose)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
}

// do runs a command on the company bundle with a scripted terminal.
func (k *coRig) do(term *rcTerm, args ...string) result {
	k.m.k.c.t.Helper()
	return adRun(k.m.k.c.t, func(e *Env) {
		k.wire(e)
		if term != nil {
			e.Terminal = term
		}
	}, append([]string{"--dir", k.dir}, args...)...)
}

func (k *coRig) plan() (path, digest string) {
	t := k.m.k.c.t
	t.Helper()
	k.m.k.c.now = k.m.k.c.now.Add(time.Second)
	p := k.do(nil, "--output", "json", "apply", "--plan-only")
	if p.code != ExitOK {
		t.Fatalf("the plan: (%d, %q)", int(p.code), p.stderr)
	}
	plan := apObject(t, p.stdout)["plan"].(map[string]any)
	return plan["path"].(string), plan["sha256"].(string)
}

var (
	coSheetLine = regexp.MustCompile(`(?m)^([1-8])  ([^\r\n]+)\r?$`)
	coAsked     = []struct {
		question *regexp.Regexp
		answer   string
	}{
		{regexp.MustCompile(`hand-over passphrase of the answer for the root card root-a[^:]*[\s\S]*?\.card-secrets\.age: `), coHandA},
		{regexp.MustCompile(`hand-over passphrase of the answer for the root card root-b[^:]*[\s\S]*?\.card-secrets\.age: `), coHandB},
		{regexp.MustCompile(`new passphrase for the sealed file of the root card root-a[\s\S]*?characters: `), coPassA},
		{regexp.MustCompile(`new passphrase for the sealed file of the root card root-b[\s\S]*?characters: `), coPassB},
		{regexp.MustCompile(`hand-over passphrase of the answer for the root card root-c[^:]*[\s\S]*?\.card-secrets\.age: `), coHandC},
		{regexp.MustCompile(`new passphrase for the sealed file of the root card root-c[\s\S]*?characters: `), coPassC},
		{regexp.MustCompile(`The PIN of the root card root-c[\s\S]*?three tries: `), mkbPINNew},
		{regexp.MustCompile(`new passphrase for the file of the backup recovery pair in software[\s\S]*?characters: `), coPassS},
		{regexp.MustCompile(`The PIN of the root card root-a[\s\S]*?three tries: `), rcaPIN},
		{regexp.MustCompile(`The PIN of the root card root-b[\s\S]*?three tries: `), mkbPIN},
		{regexp.MustCompile(`Type the word delete to go on\.[\s\S]*?\(it is not shown\): `), "delete"},
		{regexp.MustCompile(`Press Enter to see it: `), ""},
		{regexp.MustCompile(`The paper is not shown again: `), ""},
		{regexp.MustCompile(`type yes in small letters[\s\S]*?\(it is not shown\): `), "yes"},
	}
	coAgain = regexp.MustCompile(`The same passphrase again \(it is not shown\): `)
	coLine  = regexp.MustCompile(`line ([1-8]): `)
)

// person answers at the master of the terminal, each question after it stands there, until the other side is closed. It returns what the terminal
// showed.
func (k *coRig) person(master *os.File) string {
	var shown bytes.Buffer
	buf := make([]byte, 4096)
	done, last := 0, ""
	var sheet [8]string
	for {
		n, err := master.Read(buf)
		shown.Write(buf[:n])
		for {
			tail := shown.String()[done:]
			// the question that stands first is the next one
			at, end, answer := -1, 0, ""
			take := func(loc []int, a string) {
				if loc != nil && (at < 0 || loc[0] < at) {
					at, end, answer = loc[0], loc[1], a
				}
			}
			for _, q := range coAsked {
				take(q.question.FindStringIndex(tail), q.answer)
			}
			take(coAgain.FindStringIndex(tail), last)
			if m := coLine.FindStringSubmatchIndex(tail); m != nil {
				number, _ := strconv.Atoi(tail[m[2]:m[3]])
				take(m[:2], sheet[number-1])
			}
			if at < 0 {
				break
			}
			if strings.HasPrefix(tail[at:], "The paper is not shown again") {
				for _, l := range coSheetLine.FindAllStringSubmatch(tail[:end], -1) {
					number, _ := strconv.Atoi(l[1])
					sheet[number-1] = l[2]
					k.sheets = append(k.sheets, l[2])
				}
			}
			if strings.HasPrefix(answer, "company sealed words") || answer == coPassS {
				last = answer
			}
			if answer != "" {
				k.typed = append(k.typed, answer)
			}
			done += end
			_, _ = master.WriteString(answer + "\n")
		}
		if err != nil {
			return shown.String()
		}
	}
}

// atTerminal runs a command on the company bundle with a person at a pseudo terminal, which is standard input and standard error.
func (k *coRig) atTerminal(args ...string) (result, string) {
	t := k.m.k.c.t
	t.Helper()
	master, slave := adPty(t)
	said := make(chan string)
	go func() { said <- k.person(master) }()
	var stdout bytes.Buffer
	env := Env{Harden: hardenOK, Stdin: slave, StdinIsTerminal: true, Stdout: &stdout, Stderr: slave, Term: "xterm", Build: testBuild}
	k.wire(&env)
	env, p := guarded(t, env)
	// a question that the person does not know would wait for ever
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	args = append([]string{"--dir", k.dir}, args...)
	code := Run(ctx, args, env)
	p.ran(args, code)
	_ = slave.Close()
	var shown string
	select {
	case shown = <-said:
	case <-time.After(30 * time.Second):
		t.Fatal("the terminal was not read to its end")
	}
	return result{code: code, stdout: stdout.String(), stderr: shown}, shown
}

// noSecret looks for every secret that was typed or shown: in both bundles, in the folders outside, and in both output streams. A line of a paper
// may stand on the alternate screen, and nothing else of these anywhere.
func (k *coRig) noSecret(r result, revDirs ...string) {
	t := k.m.k.c.t
	t.Helper()
	secrets := slices.Concat([]string{coHandA, coHandB, coHandC, coPassA, coPassB, coPassC, coPassS, coPUKC, coKeyC, rcaPass, rcaPIN, mkbPIN, mkbPINNew}, k.m.sealed)
	var paper []string
	for _, l := range k.sheets {
		paper = append(paper, l, strings.ReplaceAll(l, " ", ""))
	}
	for first := 0; first+recoverypair.LineCount <= len(k.sheets); first += recoverypair.LineCount {
		var seed []byte
		for i, l := range k.sheets[first : first+recoverypair.LineCount] {
			data, err := recoverypair.ReadLine(i+1, []byte(l))
			if err != nil {
				t.Fatal(err)
			}
			seed = append(seed, data...)
		}
		paper = append(paper, string(seed), hex.EncodeToString(seed), base64.StdEncoding.EncodeToString(seed), base64.RawURLEncoding.EncodeToString(seed))
	}
	if len(paper) == 0 {
		t.Fatal("no paper was shown")
	}
	look := func(where, text string, needles []string) {
		for i, s := range needles {
			if strings.Contains(text, s) {
				t.Errorf("a secret is in %s: number %d of the list, %d bytes long", where, i, len(s))
				return
			}
		}
	}
	all := slices.Concat(secrets, paper)
	for _, dir := range append([]string{k.dir, k.m.k.c.bundle}, revDirs...) {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			b, err := os.ReadFile(path)
			look(path, string(b), all)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	look("standard output", r.stdout, all)
	// outside the alternate screen there is no line of a paper; inside it there is no other secret
	rest, screens := r.stderr, 0
	for {
		before, after, found := strings.Cut(rest, "\x1b[?1049h")
		look("the terminal", before, all)
		if !found {
			break
		}
		inside, outside, closed := strings.Cut(after, "\x1b[?1049l")
		if !closed {
			t.Fatal("the alternate screen was not left")
		}
		look("the screen of a paper", inside, secrets)
		rest, screens = outside, screens+1
	}
	if screens == 0 {
		t.Error("no alternate screen was entered")
	}
}

func TestACompanyRootThroughTheCommandLives(t *testing.T) {
	k := coNew(t)
	path, digest := k.plan()
	r, shown := k.atTerminal("apply", path, "--confirm", digest, "--revocation-dir", k.revDir)
	if r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q, %q)", int(r.code), shown, r.stdout)
	}
	k.noSecret(r, k.revDir)
	for _, want := range []string{"is recorded", "make a second copy of the folder outside the bundle", "each of the two places", "nothing was published",
		"next: copy the bundle to another disk or stick now; commit it when you are at a computer with git"} {
		if !strings.Contains(shown, want) {
			t.Errorf("the last words do not say %q", want)
		}
	}
	// the question for the yes shows our own words as they are, with no escape of a space
	if strings.Contains(shown, `\x20`) || !strings.Contains(shown, "    public key SHA-256 ") || !strings.Contains(shown, "The papers that you wrote in this run are then of no use") {
		t.Errorf("the question for the yes: %q", shown)
	}
	if len(k.sheets) != 2*recoverypair.LineCount {
		t.Errorf("%d lines of paper", len(k.sheets))
	}
	k.m.k.c.now = k.m.k.c.now.Add(time.Second)
	if h := k.do(nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	for _, args := range [][]string{{"apply", "--plan-only"}, {"apply"}} {
		if h := k.do(nil, args...); h.code != ExitOK || !strings.Contains(h.stdout, "nothing to apply") ||
			!strings.Contains(h.stdout, "the root of this company is made") {
			t.Errorf("%v after the birth: (%d, %q, %q)", args, int(h.code), h.stdout, h.stderr)
		}
	}
	if h := k.do(nil, "status"); h.code != ExitOK || !strings.Contains(h.stdout, "card of the year: root-a") {
		t.Errorf("status: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	if h, _ := k.atTerminal("apply", path, "--confirm", digest, "--revocation-dir", t.TempDir()); h.code != ExitRefused {
		t.Errorf("the used plan: (%d, %q)", int(h.code), h.stderr)
	}
	// wanted files that ask for another company do not find the made one
	coEdit(t, k.dir, "ritueel.yaml", "name: Example ", "name: Another ")
	if h := k.do(nil, "apply", "--plan-only"); h.code == ExitOK || !strings.Contains(h.stderr, "ask for another") {
		t.Errorf("another name: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}

// A birth that stops after the first card is closed, and the next birth runs to its end with the same answers.
func TestACompanyRootThroughTheCommandStopsAndBeginsAgain(t *testing.T) {
	k := coNew(t)
	path, digest := k.plan()
	// the card of serial 202 has the first key
	k.m.cards[202].PullBefore(rootcardtest.Point{Command: rootcardtest.GenerateKey})
	r, shown := k.atTerminal("apply", path, "--confirm", digest, "--revocation-dir", k.revDir)
	if r.code == ExitOK {
		t.Fatalf("the run did not stop: %q", shown)
	}
	k.noSecret(r, k.revDir)
	k.m.cards[202].Insert()
	k.m.k.c.now = k.m.k.c.now.Add(time.Second)
	if c := k.do(nil, "close", filepath.Base(filepath.Dir(path)), "--reason", "the card was pulled out", "--confirm", digest); c.code != ExitOK {
		t.Fatalf("close: (%d, %q)", int(c.code), c.stderr)
	}
	path, digest = k.plan()
	again := t.TempDir()
	r, shown = k.atTerminal("apply", path, "--confirm", digest, "--revocation-dir", again)
	if r.code != ExitOK {
		t.Fatalf("the second birth: (%d, %q, %q)", int(r.code), shown, r.stdout)
	}
	k.noSecret(r, k.revDir, again)
	k.m.k.c.now = k.m.k.c.now.Add(time.Second)
	if h := k.do(nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	if h := k.do(nil, "apply", "--plan-only"); h.code != ExitOK || !strings.Contains(h.stdout, "nothing to apply") {
		t.Errorf("after the second birth: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}

// The flag --recovery-software and software_recovery_pair of ritueel.yaml go together: one without the other is a
// usage error, before a card is opened or a question asked.
func TestACompanyRootThroughTheCommandWantsTheFileExactlyWithTheMember(t *testing.T) {
	for name, c := range map[string]struct {
		member, flag bool
		says         string
	}{
		"the flag without the member": {false, true, noRecoveryFileHere},
		"the member without the flag": {true, false, companyNoRecoveryFile},
	} {
		t.Run(name, func(t *testing.T) {
			k := coNew(t)
			if c.member {
				coEdit(t, k.dir, "ritueel.yaml", "", "software_recovery_pair: "+strings.Repeat("a", 52)+"\n")
			}
			path, digest := k.plan()
			args := []string{"--dir", k.dir, "apply", path, "--confirm", digest, "--revocation-dir", k.revDir}
			if c.flag {
				file := filepath.Join(t.TempDir(), "recovery-software.age")
				if err := os.WriteFile(file, []byte("not opened"), 0o600); err != nil {
					t.Fatal(err)
				}
				args = append(args, "--recovery-software", file)
			}
			term := crTerm()
			opened, writes := k.m.opened, k.m.writes()
			r := adRun(t, func(e *Env) {
				k.wire(e)
				e.Terminal = term
			}, args...)
			if r.code != ExitUsage || !strings.Contains(r.stderr, c.says) {
				t.Errorf("(%d, %q)", int(r.code), r.stderr)
			}
			if term.asked != 0 || term.written != "" || k.m.opened != opened || k.m.writes() != writes {
				t.Errorf("%d entries, %q, %d openings", term.asked, term.written, k.m.opened-opened)
			}
		})
	}
}

// Each refusal of the command comes before a card is opened or a question asked.
func TestACompanyRootThroughTheCommandRefuses(t *testing.T) {
	k := coNew(t)
	path, digest := k.plan()
	base := []string{"apply", path, "--confirm", digest}
	full := slices.Concat(base, []string{"--revocation-dir", k.revDir})
	refused := func(t *testing.T, edit func(e *Env), says string, args []string) {
		t.Helper()
		term := crTerm()
		opened, births, writes := k.m.opened, k.m.births, k.m.writes()
		r := adRun(t, func(e *Env) {
			k.wire(e)
			e.Terminal = term
			if edit != nil {
				edit(e)
			}
		}, append([]string{"--dir", k.dir}, args...)...)
		if r.code == ExitOK || !strings.Contains(r.stderr, says) {
			t.Errorf("want %q, got (%d, %q)", says, int(r.code), r.stderr)
		}
		if term.asked != 0 || term.written != "" || k.m.opened != opened || k.m.births != births || k.m.writes() != writes {
			t.Errorf("%d entries, %q, %d openings", term.asked, term.written, k.m.opened-opened)
		}
		if ents, err := os.ReadDir(k.revDir); err != nil || len(ents) != 0 {
			t.Errorf("the revocation folder: %v %v", ents, err)
		}
		if _, err := os.Stat(filepath.Join(k.dir, filepath.Dir(path), "attempt.json")); err == nil {
			t.Error("an attempt stands")
		}
	}
	for name, c := range map[string]struct {
		says string
		args []string
	}{
		"key dir":           {companyKeyDir, slices.Concat(full, []string{"--key-dir", t.TempDir()})},
		"card port":         {companyCardPort, slices.Concat(full, []string{"--card-port", "1-1"})},
		"empty card port":   {companyCardPort, slices.Concat(full, []string{"--card-port", ""})},
		"descriptor":        {companyNoDescriptor, slices.Concat(full, []string{"--passphrase-fd", "0"})},
		"import":            {companyImport, slices.Concat(full, []string{"--import", "key.gpg"})},
		"no folder":         {companyRevocationDir, base},
		"key dir of a plan": {companyKeyDir, []string{"apply", "--plan-only", "--key-dir", t.TempDir()}},
	} {
		t.Run(name, func(t *testing.T) { refused(t, nil, c.says, c.args) })
	}
	for name, c := range map[string]struct {
		ports []string
		says  string
	}{
		"no card":     {nil, "no card is connected: connect both root cards, or one of them"},
		"three cards": {[]string{"1-1", "1-2", "1-3"}, "leave only the two root cards connected, or one of them"},
	} {
		t.Run(name, func(t *testing.T) {
			refused(t, func(e *Env) { e.CardPorts = func() ([]string, error) { return c.ports, nil } }, c.says, full)
		})
	}
	// a terminal that is scripted has no alternate screen, and neither has a redirected standard error
	t.Run("no screen", func(t *testing.T) {
		refused(t, nil, "on the alternate screen of a terminal, and this one cannot", full)
	})
	t.Run("no terminal", func(t *testing.T) {
		refused(t, func(e *Env) { e.Terminal, e.Stdin = nil, strings.NewReader("") }, companyNoTerminal, full)
	})
	t.Run("no card reader", func(t *testing.T) {
		refused(t, func(e *Env) { e.ManagementOpener = nil }, "this program cannot reach a smart card", full)
	})
	t.Run("dumb terminal", func(t *testing.T) {
		master, slave := adPty(t)
		go func() { _, _ = io.Copy(io.Discard, master) }()
		for _, term := range []string{"", "dumb"} {
			refused(t, func(e *Env) { e.Terminal, e.Stdin, e.Stderr, e.Term = nil, slave, io.MultiWriter(e.Stderr), term }, "and this one cannot", full)
		}
	})
	// the folder is judged after the terminal, and before the first question
	t.Run("a folder inside the bundle", func(t *testing.T) {
		writes := k.m.writes()
		r, _ := k.atTerminal(slices.Concat(base, []string{"--revocation-dir", filepath.Join(k.dir, "history")})...)
		if r.code == ExitOK || !strings.Contains(r.stderr, "the revocation folder is the bundle folder or inside it") || strings.Contains(r.stderr, "passphrase of") || k.m.writes() != writes {
			t.Errorf("(%d, %q)", int(r.code), r.stderr)
		}
	})
	t.Run("no protection", func(t *testing.T) {
		listed := false
		refused(t, func(e *Env) {
			e.Harden = nil
			e.CardPorts = func() ([]string, error) { listed = true; return nil, nil }
		}, "protect", full)
		if listed {
			t.Error("the cards were listed")
		}
	})
}
