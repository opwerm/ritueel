//go:build linux

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/goalterm"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// `ritueel keys make gpg` from start to end on a made-up computer with simulated cards, and then the commands of "Same as"
// on a second one. No device is listed or opened. The names start with mg.

const (
	mgExportPass = "oude-sleutel-zomer"
	mgOwnPass    = "wijd-molen-kraan-vlos"
	mgKeyPass    = "ander-slot-voor-thuis"
	mgRootPIN    = "zq7xw4"
	mgDayPIN     = "wy8vk3"
)

var mgSecrets = []string{mgExportPass, mgOwnPass, mgKeyPass, mgRootPIN, mgDayPIN}

var mgSerials = map[string]uint32{"root-a": 20000101, "root-b": 20000202, "day-a": 20000303}

// mgComputer is a computer with its cards and its list of owners.
type mgComputer struct {
	t      *testing.T
	dir    string
	sticks []string
	oldKey string
	roots  map[uint32]*rootcardtest.Card
	mg     map[uint32]*mgmtcardtest.Card
	day    *crCard

	mu    sync.Mutex
	now   time.Time
	ports map[string]uint32
	tell  func(usbreader.Change)
	book  app.Book
}

// mgNew is a computer. name is the name of the old key; key is its exported file, or nil to make one.
func mgNew(t *testing.T, name, comment string, key []byte) *mgComputer {
	t.Helper()
	start := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	m := &mgComputer{t: t, dir: t.TempDir(), now: start, ports: map[string]uint32{},
		roots: map[uint32]*rootcardtest.Card{}, mg: map[uint32]*mgmtcardtest.Card{}}
	for _, stick := range []string{"blue", "red"} {
		path := filepath.Join(m.dir, stick)
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		m.sticks = append(m.sticks, path)
	}
	if key == nil {
		key = exporttest.Make(t, exporttest.Spec{Algorithm: exporttest.P384, Passphrase: mgExportPass, Subkeys: exporttest.EncryptionAndSigning,
			Identities: []exporttest.Identity{{Name: name, Comment: comment, Email: "quokka@example.org"}}}).File
	}
	m.oldKey = filepath.Join(m.dir, "old-key.asc")
	if err := os.WriteFile(m.oldKey, key, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, card := range []string{"root-a", "root-b", "day-a"} {
		serial := mgSerials[card]
		m.mg[serial] = mgmtcardtest.New(mgmtcardtest.Options{Serial: serial})
		if card == "day-a" {
			m.day = crNewCard(t, start, openpgpcardtest.Options{Serial: fmt.Sprint(serial), UserPIN: "123456", AdminPIN: stFactory})
			m.day.number = int64(serial)
			continue
		}
		m.roots[serial] = rootcardtest.New(t, rootcardtest.Options{Serial: serial})
	}
	return m
}

func (m *mgComputer) clock() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = m.now.Add(time.Second)
	return m.now
}

func mgPort(serial uint32) string { return fmt.Sprintf("1-%d", serial%1000) }

// plug leaves a card in its port; unplugging takes it out. Both tell the program, when it listens.
func (m *mgComputer) plug(serial uint32, in bool) {
	port := mgPort(serial)
	m.mu.Lock()
	_, there := m.ports[port]
	kind := usbreader.Came
	if in {
		m.ports[port] = serial
	} else {
		delete(m.ports, port)
		kind = usbreader.Left
	}
	tell := m.tell
	m.mu.Unlock()
	if there != in && tell != nil {
		tell(usbreader.Change{Kind: kind, Plug: usbreader.Plug{Port: port}})
	}
}

func (m *mgComputer) plugged() (ports []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for port := range m.ports {
		ports = append(ports, port)
	}
	slices.Sort(ports)
	return ports
}

func (m *mgComputer) at(port string) uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ports[port]
}

func (m *mgComputer) root(ctx context.Context, serial uint32, row int, job rootcard.Job) (*rootcard.Card, error) {
	if m.at(mgPort(serial)) == 0 {
		return nil, usbreader.ErrUnplugged
	}
	o := m.roots[serial].Options(job)
	o.Serial = serial
	if row != 0 {
		o.Row = row
	}
	card, err := rootcard.Open(ctx, o)
	if err == nil {
		m.t.Cleanup(func() { _ = card.Close() })
	}
	return card, err
}

func mgOpener[C any](m *mgComputer, job rootcard.Job, as func(*rootcard.Card) C) func(context.Context, uint32, int) (C, error) {
	return func(ctx context.Context, serial uint32, row int) (C, error) {
		card, err := m.root(ctx, serial, row, job)
		if err != nil {
			var none C
			return none, err
		}
		return as(card), nil
	}
}

func (m *mgComputer) dayCard(serial openpgpapp.Serial, o openpgpapp.Options) (*openpgpapp.Session, error) {
	if m.at(mgPort(uint32(serial))) == 0 || uint32(serial) != mgSerials["day-a"] {
		return nil, usbreader.ErrUnplugged
	}
	return openpgpapp.Open(&crWire{Transport: m.day.model.Transport(), k: m.day}, serial, o)
}

func (m *mgComputer) management(serial openpgpapp.Serial, o mgmtapp.Options) (*mgmtapp.Session, error) {
	return mgmtapp.Open(m.mg[uint32(serial)].Transport(), serial, o)
}

// computer is what the goal gets.
func (m *mgComputer) computer() *goalterm.Computer {
	return &goalterm.Computer{
		Keeper: func(string, func() time.Time) (app.Keeper, error) { return (*mgKeeper)(m), nil },
		Readers: app.Readers{
			Watch: func(ctx context.Context, tell func(usbreader.Change)) error {
				m.mu.Lock()
				m.tell = tell
				m.mu.Unlock()
				for _, port := range m.plugged() {
					tell(usbreader.Change{Kind: usbreader.WasThere, Plug: usbreader.Plug{Port: port}})
				}
				<-ctx.Done()
				m.mu.Lock()
				m.tell = nil
				m.mu.Unlock()
				return ctx.Err()
			},
			Identify: func(p usbreader.Plug) (mgmtapp.Identity, error) {
				if serial := m.at(p.Port); serial != 0 {
					return mgmtapp.Identity{Serial: openpgpapp.Serial(serial)}, nil
				}
				return mgmtapp.Identity{}, usbreader.ErrUnplugged
			},
			RootPIN: func(ctx context.Context, serial uint32) (app.RootPINCard, error) {
				c, err := m.root(ctx, serial, 0, rootcard.JobSetPIN)
				if err != nil {
					return nil, err
				}
				return c, nil
			},
			DayPIN: func(_ context.Context, serial openpgpapp.Serial) (daycard.PINSession, error) {
				s, err := m.dayCard(serial, openpgpapp.Options{})
				if err != nil {
					return nil, err
				}
				return s, nil
			},
			Cards: next.Cards{
				Day: func(_ context.Context, serial openpgpapp.Serial) (daycard.Session, error) {
					s, err := m.dayCard(serial, openpgpapp.Options{})
					if err != nil {
						return nil, err
					}
					return s, nil
				},
				Management: func(_ context.Context, serial openpgpapp.Serial) (ceremony.ManagementSession, error) {
					s, err := m.management(serial, mgmtapp.Options{})
					if err != nil {
						return nil, err
					}
					return s, nil
				},
				Ports:        func() ([]string, error) { return m.plugged(), nil },
				Root:         mgOpener(m, rootcard.JobAdopt, func(c *rootcard.Card) ceremony.RootCard { return c }),
				Sign:         mgOpener(m, rootcard.JobSign, func(c *rootcard.Card) ceremony.RootSignCard { return c }),
				MainKeyBirth: mgOpener(m, rootcard.JobBirth, func(c *rootcard.Card) ceremony.MainKeyBirthCard { return c }),
				MainKeySign:  mgOpener(m, rootcard.JobSign, func(c *rootcard.Card) ceremony.MainKeySignCard { return c }),
			},
		},
	}
}

// mgKeeper is the list of owners, in memory.
type mgKeeper mgComputer

func (k *mgKeeper) Read() (app.Book, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	b := app.Book{Cards: slices.Clone(k.book.Cards), Owners: slices.Clone(k.book.Owners)}
	if k.book.Plan != nil {
		p := *k.book.Plan
		b.Plan = &p
	}
	return b, nil
}

func (k *mgKeeper) NewBundle(owner string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	dir := filepath.Join(k.dir, "keys")
	k.book.Owners = append(k.book.Owners, app.BookOwner{ID: "owner-1", Name: owner, Bundles: []string{dir}})
	return dir, nil
}

func (k *mgKeeper) KeepCard(c app.KnownCard) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.book.Cards = append(slices.DeleteFunc(k.book.Cards, func(o app.KnownCard) bool { return o.Serial == c.Serial || o.Name == c.Name }), c)
	return nil
}

func (k *mgKeeper) KeepPlan(p app.Plan) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.book.Plan = &p
	return nil
}

func (k *mgKeeper) DropPlan() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.book.Plan = nil
	return nil
}

// mgPerson is the person at the terminal: they read what is written and answer one line at a time.
type mgPerson struct {
	t *testing.T
	m *mgComputer

	mu sync.Mutex
	// all is everything that was written, in order; read is how much of it the person had read at their last answer.
	all  strings.Builder
	read int
	// buf is what is left of the line that was typed.
	buf []byte
	// lines counts the typed lines, and last is the last hidden answer, for "Type it again".
	lines int
	last  string
	// say answers a line before the usual answers; ok is false for the usual one.
	say func(news string) (line string, ok bool)
}

var mgDigest = regexp.MustCompile(`[0-9a-f]{64}`)

// Write is what the program writes for the person. A card that it asks for is put in.
func (p *mgPerson) Write(b []byte) (int, error) {
	p.mu.Lock()
	p.all.Write(b)
	p.mu.Unlock()
	line := string(b)
	for name, serial := range mgSerials {
		if strings.Contains(line, "Put in a new card for "+name+".") || (strings.Contains(line, "Put in: ") && strings.Contains(mgPart(line, "Put in: "), name)) {
			go p.m.plug(serial, true)
		}
		if part := mgPart(line, "Take out every card but "); part != "" && !strings.Contains(part, name) {
			go p.m.plug(serial, false)
		}
	}
	return len(b), nil
}

// mgPart is the sentence after the words, "" when they are not there.
func mgPart(line, words string) string {
	_, after, ok := strings.Cut(line, words)
	if !ok {
		return ""
	}
	part, _, _ := strings.Cut(after, ".")
	return part
}

func (p *mgPerson) news() string { return p.all.String()[p.read:] }

// Read is a line that the person types.
func (p *mgPerson) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.buf) == 0 {
		p.lines++
		if p.lines > 100 {
			return 0, io.EOF
		}
		p.buf = []byte(p.answer(p.news()) + "\n")
		p.read = p.all.Len()
	}
	n := copy(b, p.buf)
	p.buf = p.buf[n:]
	return n, nil
}

func (p *mgPerson) answer(news string) string {
	if p.say != nil {
		if line, ok := p.say(news); ok {
			return line
		}
	}
	lines := strings.Split(strings.TrimRight(news, "\n"), "\n")
	ask := lines[len(lines)-1]
	switch {
	case strings.HasPrefix(ask, "type the first 8 characters of"):
		found := mgDigest.FindAllString(p.all.String(), -1)
		if len(found) == 0 {
			p.t.Error("no digest was shown")
			return ""
		}
		return found[len(found)-1][:8]
	case strings.HasPrefix(ask, "Type yes and press Enter."):
		return "yes"
	case strings.HasPrefix(ask, "Type a number from 1 to 9"):
		return "1"
	case strings.HasSuffix(ask, "Type yes or no."):
		return "yes"
	case strings.HasPrefix(ask, "Type the path of that file"):
		return p.m.oldKey
	case strings.HasPrefix(ask, "Type the path of the first folder"):
		return p.m.sticks[0]
	case strings.HasPrefix(ask, "Type the path of the second folder"):
		return p.m.sticks[1]
	case strings.HasPrefix(ask, "Type the names of those"):
		return "root-a"
	}
	return ""
}

// mgTerm answers the hidden questions. goal answers go by the title that was written before; the questions of apply go by their own words.
type mgTerm struct {
	p *mgPerson
	// written is everything that the terminal got, and asks its last question.
	written strings.Builder
	asks    string
}

func (r *mgTerm) IsTerminal() bool { return true }
func (r *mgTerm) Write(s string) error {
	r.written.WriteString(s)
	if s != "\n" {
		r.asks = s
		r.p.mu.Lock()
		defer r.p.mu.Unlock()
		r.p.all.WriteString(s + "\n")
	}
	return nil
}
func (r *mgTerm) Hide(context.Context) (prompt.Hidden, error) { return &mgHidden{r}, nil }

type mgHidden struct{ t *mgTerm }

func (h *mgHidden) Restore() error    { return nil }
func (h *mgHidden) Interrupted() bool { return false }
func (h *mgHidden) ReadLine() ([]byte, error) {
	p := h.t.p
	p.mu.Lock()
	defer p.mu.Unlock()
	news := p.news()
	p.read = p.all.Len()
	lines := strings.Split(strings.TrimRight(news, "\n"), "\n")
	ask := lines[len(lines)-1]
	// the questions of apply say by their own words what they ask for
	switch q := h.t.asks; {
	case strings.HasPrefix(q, "Passphrase of the exported"):
		return []byte(mgExportPass), nil
	case strings.HasPrefix(q, "A new passphrase for the key file"):
		p.last = mgKeyPass
		return []byte(p.last), nil
	case strings.HasPrefix(q, "Again: "), strings.HasPrefix(q, "Type the same passphrase"):
		return []byte(p.last), nil
	case strings.HasPrefix(q, "Passphrase of the key file"):
		return []byte(mgKeyPass), nil
	case strings.HasPrefix(q, "Press Enter alone"):
		return []byte{}, nil
	case strings.Contains(q, "user PIN"):
		return []byte(mgDayPIN), nil
	case strings.Contains(q, "PIN") && strings.Contains(q, "A wrong PIN spends a try"):
		return []byte(mgRootPIN), nil
	case strings.Contains(q, "Type the new passphrase"), strings.Contains(q, "Type a new passphrase"):
		p.last = mgOwnPass
		return []byte(p.last), nil
	case strings.Contains(q, "assphrase") && !strings.HasSuffix(q, "Type it (it is not shown): "):
		return []byte(mgOwnPass), nil
	}
	switch {
	case strings.HasPrefix(ask, "Type it again"):
		return []byte(p.last), nil
	case strings.HasPrefix(ask, "Type the PIN of the root card"), strings.HasPrefix(ask, "Type the GPG PIN"):
		p.last = mgDayPIN
		if strings.Contains(ask, "root card") {
			p.last = mgRootPIN
		}
	case strings.HasPrefix(ask, "Type it (it is not shown)"):
		switch {
		case strings.Contains(news, "websites") && strings.Contains(news, "root"):
			p.last = mgRootPIN
		case strings.Contains(news, "websites"):
			p.last = mgDayPIN
		case strings.Contains(news, "old key"):
			p.last = mgKeyPass
		default:
			p.last = mgOwnPass
		}
	case strings.Contains(news, "Open the locked file of your old key"):
		p.last = mgKeyPass
	case strings.Contains(news, "Type your passphrase for ritueel"):
		p.last = mgOwnPass
	case strings.Contains(news, "Open your old key"):
		p.last = mgExportPass
	default:
		p.t.Errorf("a hidden question that nobody expects: %q", news)
		return nil, io.EOF
	}
	return []byte(p.last), nil
}

// mgMake runs `ritueel keys make gpg` with the person.
func mgMake(t *testing.T, m *mgComputer, say func(string) (string, bool), args ...string) (result, *mgPerson, *mgTerm) {
	t.Helper()
	p := &mgPerson{t: t, m: m, say: say}
	term := &mgTerm{p: p}
	if args == nil {
		args = []string{"--place", "cards"}
	}
	r := adRun(t, func(e *Env) {
		e.Goals, e.Terminal, e.Stdin, e.StdinIsTerminal, e.Now = m.computer(), term, p, true, m.clock
		stderr := e.Stderr
		e.Stderr = io.MultiWriter(stderr, p)
	}, append([]string{"keys", "make", "gpg"}, args...)...)
	return r, p, term
}

func mgNoSecret(t *testing.T, r result, term *mgTerm) {
	t.Helper()
	for _, secret := range mgSecrets {
		if strings.Contains(r.stdout, secret) || strings.Contains(r.stderr, secret) || (term != nil && strings.Contains(term.written.String(), secret)) {
			t.Errorf("a secret is in an output")
		}
	}
}

func TestMakeGPGFromStartToEnd(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	r, _, term := mgMake(t, m, nil)
	t.Logf("standard error:\n%s\nstandard output:\n%s", r.stderr, r.stdout)
	if r.code != ExitOK {
		t.Fatalf("(%d)", int(r.code))
	}
	mgNoSecret(t, r, term)

	// The commands of "Same as", on a second computer with new cards that have the same PINs, in a bundle in which nothing
	// was done yet (record 0022, rule 8).
	same := mgSameLines(r.stdout)
	before := mgHistory(t, filepath.Join(m.dir, "keys"))
	if len(same) == 0 || len(same) != len(before) {
		t.Fatalf("%d commands and %d ceremonies", len(same), len(before))
	}
	oldKey, err := os.ReadFile(m.oldKey)
	if err != nil {
		t.Fatal(err)
	}
	m2 := mgNewWithPINs(t, oldKey)
	for _, rel := range []string{"ritueel.yaml", "want"} {
		mgCopy(t, filepath.Join(m.dir, "keys", rel), filepath.Join(m2.dir, "keys", rel))
	}
	p := &mgPerson{t: t, m: m2}
	// The first command takes the old key in, and then the file of the main keys lists that key alone, as the line about
	// the commands says.
	rootFile := filepath.Join(m2.dir, "keys", "want", "roots", "openpgp.yaml")
	full, err := os.ReadFile(rootFile)
	if err != nil {
		t.Fatal(err)
	}
	var first []string
	for line := range strings.SplitSeq(string(full), "\n") {
		if !strings.Contains(line, "role: published") && !strings.Contains(line, "role: standby") {
			first = append(first, strings.Replace(line, "encryption_generation: 1", "", 1))
		}
	}
	if err := os.WriteFile(rootFile, []byte(strings.Replace(strings.Join(first, "\n"), "encryption: true", "encryption: false", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for i, line := range same {
		if i == 1 {
			if err := os.WriteFile(rootFile, full, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		args := strings.Fields(strings.ReplaceAll(line, m.dir, m2.dir))[1:]
		for j, arg := range args {
			if j > 0 && (args[j-1] == "--key-dir" || args[j-1] == "--revocation-dir") {
				if err := os.MkdirAll(arg, 0o700); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, serial := range mgSerials {
			m2.plug(serial, strings.Contains(before[i].plan, fmt.Sprint(serial)))
		}
		term := &mgTerm{p: p}
		p.lines = 0
		r := mgApply(t, m2, p, term, args)
		if r.code != ExitOK {
			t.Fatalf("%q: (%d)\n%s\n%s", line, int(r.code), r.stdout, r.stderr)
		}
		mgNoSecret(t, r, term)
	}
	after := mgHistory(t, filepath.Join(m2.dir, "keys"))
	if len(after) != len(before) {
		t.Fatalf("%d ceremonies by the commands, %d by the goal", len(after), len(before))
	}
	for i := range before {
		if a, b := mgSame(before[i].plan), mgSame(after[i].plan); a != b {
			t.Errorf("plan %d differs:\n%s\n%s", i+1, a, b)
		}
		if a, b := mgRecord(t, before[i].record), mgRecord(t, after[i].record); a != b {
			t.Errorf("record %d differs:\n%s\n%s", i+1, a, b)
		}
	}
}

// mgSameLines are the commands of "Same as".
func mgSameLines(out string) (lines []string) {
	_, after, _ := strings.Cut(out, "Same as:\n")
	for line := range strings.SplitSeq(after, "\n") {
		if rest, ok := strings.CutPrefix(line, "  "); ok {
			lines = append(lines, rest)
		}
	}
	return lines
}

type mgCeremony struct{ plan, record string }

// mgHistory are the plans and records of a bundle, in the order of their names, which is that of their times.
func mgHistory(t *testing.T, bundle string) (out []mgCeremony) {
	t.Helper()
	dirs, err := os.ReadDir(filepath.Join(bundle, "history"))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		read := func(name string) string {
			b, err := os.ReadFile(filepath.Join(bundle, "history", d.Name(), name))
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
		out = append(out, mgCeremony{plan: read("plan.json"), record: read("record.json")})
	}
	return out
}

var mgVaries = []struct {
	what *regexp.Regexp
	as   string
}{
	{regexp.MustCompile(`trust/(\d+)-[0-9a-f]{8}`), "trust/$1"},
	{regexp.MustCompile(`(sealed/[a-z/-]+?)-[0-9a-f]{8}\.age`), "$1.age"},
	{regexp.MustCompile(`[0-9a-fA-F]{40,64}`), "HEX"},
	{regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ`), "TIME"},
	{regexp.MustCompile(`\d{8}T\d{6}Z`), "TIME"},
}

// mgSame is a document without what differs from one run to another: digests, fingerprints and times.
func mgSame(s string) string {
	for _, v := range mgVaries {
		s = v.what.ReplaceAllString(s, v.as)
	}
	return s
}

// mgRecord is what a record says was done and how it was confirmed.
func mgRecord(t *testing.T, record string) string {
	t.Helper()
	var r struct {
		Command      string
		Outcome      string
		Applied      []map[string]string
		Confirmation struct{ By string }
		Artifacts    []struct{ Path string }
	}
	if err := json.Unmarshal([]byte(record), &r); err != nil {
		t.Fatal(err)
	}
	if r.Confirmation.By != "typed" {
		t.Errorf("a ceremony was confirmed by %q", r.Confirmation.By)
	}
	var paths []string
	for _, a := range r.Artifacts {
		paths = append(paths, mgSame(a.Path))
	}
	slices.Sort(paths)
	return fmt.Sprintf("%s %s %v %v", r.Command, r.Outcome, r.Applied, paths)
}

func mgCopy(t *testing.T, from, to string) {
	t.Helper()
	info, err := os.Stat(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		t.Fatal(err)
	}
	if info.IsDir() {
		err = os.CopyFS(to, os.DirFS(from))
	} else {
		var b []byte
		if b, err = os.ReadFile(from); err == nil {
			err = os.WriteFile(to, b, 0o600)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}

// mgNewWithPINs is a computer whose cards have their PINs already, which no command of ritueel sets.
func mgNewWithPINs(t *testing.T, oldKey []byte) *mgComputer {
	t.Helper()
	m := mgNew(t, "", "", oldKey)
	for _, name := range []string{"root-a", "root-b"} {
		serial := mgSerials[name]
		m.roots[serial] = rootcardtest.New(t, rootcardtest.Options{Serial: serial, PIN: mgRootPIN})
	}
	serial := mgSerials["day-a"]
	m.day = crNewCard(t, m.now, openpgpcardtest.Options{Serial: fmt.Sprint(serial), UserPIN: mgDayPIN, AdminPIN: stFactory})
	m.day.number = int64(serial)
	return m
}

// mgApply runs one present command with the cards of the computer.
func mgApply(t *testing.T, m *mgComputer, p *mgPerson, term *mgTerm, args []string) result {
	t.Helper()
	return adRun(t, func(e *Env) {
		e.Terminal, e.Stdin, e.StdinIsTerminal, e.Now = term, p, true, m.clock
		e.Stderr = io.MultiWriter(e.Stderr, p)
		e.CardPorts = func() ([]string, error) { return m.plugged(), nil }
		e.CardOpener = func(c usbreader.Choice, o openpgpapp.Options) (*openpgpapp.Session, error) {
			serial, err := openpgpapp.ParseSerial(c.Serial)
			if err != nil {
				return nil, err
			}
			return m.dayCard(serial, o)
		}
		e.ManagementOpener = func(c usbreader.Choice, o mgmtapp.Options) (*mgmtapp.Session, error) {
			serial, err := openpgpapp.ParseSerial(c.Serial)
			if err != nil {
				return nil, err
			}
			return m.management(serial, o)
		}
		e.RootCardOpener = mgOpener(m, rootcard.JobAdopt, func(c *rootcard.Card) ceremony.RootCard { return c })
		e.RootSignOpener = mgOpener(m, rootcard.JobSign, func(c *rootcard.Card) ceremony.RootSignCard { return c })
		e.MainKeyBirthOpener = mgOpener(m, rootcard.JobBirth, func(c *rootcard.Card) ceremony.MainKeyBirthCard { return c })
		e.MainKeySignOpener = mgOpener(m, rootcard.JobSign, func(c *rootcard.Card) ceremony.MainKeySignCard { return c })
	}, args...)
}
