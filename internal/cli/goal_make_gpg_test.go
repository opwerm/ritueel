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
	"ritueel.id/ritueel/internal/appcmd"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/goalterm"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/places"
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

var mgSerials = map[string]uint32{"root-a": 20000101, "root-b": 20000202, "day-a": 20000303, "day-b": 20000404, "root-c": 20000505}

// mgComputer is a computer with its cards, its sticks and a home folder.
type mgComputer struct {
	t      *testing.T
	dir    string
	home   string
	sticks []string
	oldKey string
	roots  map[uint32]*rootcardtest.Card
	mg     map[uint32]*mgmtcardtest.Card
	day    *crCard
	// second is the card day-b, nil while the computer has none.
	second *crCard
	// spare are the OpenPGP parts of the root cards. A card has both parts: one that no test set is that of a new card, and
	// it is made when it is looked at. others guards the making.
	spare  map[uint32]*crCard
	others sync.Mutex
	// firmware is what a card says of itself when it is asked which one it is, by its serial number.
	firmware map[uint32][3]byte
	// cardPIN answers "the PIN of your card" where it is not a day-to-day card, as at the renewal of a company's root.
	cardPIN string

	mu    sync.Mutex
	now   time.Time
	ports map[string]uint32
	tell  func(usbreader.Change)
}

// mgDisks are the places of the made-up computer: its sticks and the documents. No disk of the real one is read.
type mgDisks struct{ m *mgComputer }

func (d mgDisks) Places() (out []places.Place, err error) {
	for _, path := range d.m.sticks {
		out = append(out, places.Place{Kind: places.Stick, Name: filepath.Base(path), Path: path})
	}
	return append(out, places.Place{Kind: places.Documents, Name: "documents", Path: filepath.Join(d.m.dir, "documents")}), nil
}

func (d mgDisks) List(place string, way []string) (out places.Listing, err error) {
	entries, err := os.ReadDir(filepath.Join(append([]string{place}, way...)...))
	for _, e := range entries {
		out.Entries = append(out.Entries, places.Entry{Name: e.Name(), Folder: e.IsDir()})
	}
	return out, err
}

func (d mgDisks) Path(place string, way []string) (string, bool, error) {
	all, _ := d.Places()
	if !slices.ContainsFunc(all, func(p places.Place) bool { return p.Path == place }) {
		return "", false, places.ErrGone
	}
	path := filepath.Join(append([]string{place}, way...)...)
	info, err := os.Lstat(path)
	if err != nil {
		return "", false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", false, places.ErrNotAllowed
	}
	return path, info.IsDir(), nil
}

// store is the list of owners below the home folder of the made-up computer.
func (m *mgComputer) store() *owners.Store {
	m.t.Helper()
	s, err := owners.New(m.home)
	if err != nil {
		m.t.Fatal(err)
	}
	return s
}

// bundle is the folder of keys that a goal made, and a name that is not there when it made none.
func (m *mgComputer) bundle() string {
	m.t.Helper()
	found, err := filepath.Glob(filepath.Join(m.store().DataPath(), "*", "*"))
	// the plan and the lock of the owner are files beside the folders
	found = slices.DeleteFunc(found, func(path string) bool {
		info, err := os.Stat(path)
		return err != nil || !info.IsDir()
	})
	if err != nil || len(found) > 1 {
		m.t.Fatalf("folders of keys: %q %v", found, err)
	}
	if len(found) == 0 {
		return filepath.Join(m.dir, "no-bundle")
	}
	return found[0]
}

// mgNew is a computer. name is the name of the old key; key is its exported file, or nil to make one.
func mgNew(t *testing.T, name, comment string, key []byte) *mgComputer {
	t.Helper()
	start := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	m := &mgComputer{t: t, dir: t.TempDir(), now: start, ports: map[string]uint32{},
		roots: map[uint32]*rootcardtest.Card{}, mg: map[uint32]*mgmtcardtest.Card{}}
	// The old key is in a folder below the documents: the goal does not find it by itself, so the person chooses it.
	exported := filepath.Join(m.dir, "documents", "exported")
	for _, folder := range []string{"home", "blue", "red", "green", exported} {
		if !filepath.IsAbs(folder) {
			folder = filepath.Join(m.dir, folder)
		}
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	m.home = filepath.Join(m.dir, "home")
	for _, stick := range []string{"blue", "red", "green"} {
		m.sticks = append(m.sticks, filepath.Join(m.dir, stick))
	}
	if key == nil {
		key = exporttest.Make(t, exporttest.Spec{Algorithm: exporttest.P384, Passphrase: mgExportPass, Subkeys: exporttest.EncryptionAndSigning,
			Identities: []exporttest.Identity{{Name: name, Comment: comment, Email: "quokka@example.org"}}}).File
	}
	m.oldKey = filepath.Join(exported, "old-key.asc")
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
	m.others.Lock()
	part := m.roots[serial]
	if part == nil {
		part = rootcardtest.New(m.t, rootcardtest.Options{Serial: serial})
		m.roots[serial] = part
	}
	m.others.Unlock()
	o := part.Options(job)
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

// mgPurposed is [mgOpener] for a card that is opened for the key of one purpose.
func mgPurposed[C any](m *mgComputer, job rootcard.Job, as func(*rootcard.Card) C) func(context.Context, uint32, int, string) (C, error) {
	return func(ctx context.Context, serial uint32, row int, purpose string) (C, error) {
		var none C
		if m.at(mgPort(serial)) == 0 {
			return none, usbreader.ErrUnplugged
		}
		o := m.roots[serial].Options(job)
		o.Serial, o.Purpose = serial, purpose
		if row != 0 {
			o.Row = row
		}
		card, err := rootcard.Open(ctx, o)
		if err != nil {
			return none, err
		}
		m.t.Cleanup(func() { _ = card.Close() })
		return as(card), nil
	}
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
	card := map[uint32]*crCard{mgSerials["day-a"]: m.day, mgSerials["day-b"]: m.second}[uint32(serial)]
	if m.at(mgPort(uint32(serial))) == 0 {
		return nil, usbreader.ErrUnplugged
	}
	if card == nil {
		m.others.Lock()
		if card = m.spare[uint32(serial)]; card == nil {
			// not with crNewCard: that changes the made-up maker, and the attestations of day-a would chain to no maker
			card = &crCard{t: m.t, model: openpgpcardtest.New(openpgpcardtest.Options{Serial: fmt.Sprint(uint32(serial)), UserPIN: "123456", AdminPIN: stFactory}), pin: stFactory}
			if m.spare == nil {
				m.spare = map[uint32]*crCard{}
			}
			m.spare[uint32(serial)] = card
		}
		m.others.Unlock()
	}
	return openpgpapp.Open(&crWire{Transport: card.model.Transport(), k: card}, serial, o)
}

func (m *mgComputer) management(serial openpgpapp.Serial, o mgmtapp.Options) (*mgmtapp.Session, error) {
	return mgmtapp.Open(m.mg[uint32(serial)].Transport(), serial, o)
}

// computer is what the goal gets: what the program gives it, on these cards and places, with the list of owners below the
// home folder.
func (m *mgComputer) computer() *goalterm.Computer {
	real := &appcmd.Computer{
		Disks: mgDisks{m},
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
					return mgmtapp.Identity{Serial: openpgpapp.Serial(serial), Firmware: m.firmware[serial]}, nil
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
			RootCheck: func(ctx context.Context, serial uint32, row int) (ceremony.PINCheckCard, error) {
				c, err := m.root(ctx, serial, row, rootcard.JobCheckPIN)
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
				CompanyBirth: mgPurposed(m, rootcard.JobBirth, func(c *rootcard.Card) ceremony.CompanyBirthCard { return c }),
				CompanySign:  mgPurposed(m, rootcard.JobSign, func(c *rootcard.Card) ceremony.MainKeySignCard { return c }),
				CompanyRenew: mgPurposed(m, rootcard.JobSign, func(c *rootcard.Card) ceremony.RootSignCard { return c }),
			},
		},
	}
	return real.Goals()
}

// mgPerson is the person at the terminal: they read what is written and answer one line at a time.
type mgPerson struct {
	carry string
	t     *testing.T
	m     *mgComputer

	mu sync.Mutex
	// all is everything that was written, in order; read is how much of it the person had read at their last answer.
	all  strings.Builder
	read int
	// buf is what is left of the line that was typed.
	buf []byte
	// lines counts the typed lines, and last is the last hidden answer, for "Type it again".
	lines, hidden int
	last          string
	// changed is true once the second place was changed for another stick.
	changed bool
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
	news, p.carry = p.carry+news, ""
	// How a new card looks is skipped. Its words go with the next question, which is the one of the step.
	if strings.HasSuffix(strings.TrimRight(news, "\n"), "press Enter to skip.") {
		p.carry = news
		return ""
	}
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
	case strings.HasPrefix(ask, "Type the path of the file of your old key"):
		return p.m.oldKey
	case strings.HasPrefix(ask, "Type the path of the folder"):
		return p.m.sticks[2]
	case strings.HasPrefix(ask, "Press Enter to use them, or type 1 or 2") && !p.changed:
		p.changed = true
		return "2"
	case strings.HasPrefix(ask, "Do you want to make a new day-to-day card now?"):
		return "yes"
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
	case strings.Contains(q, "A new passphrase for the sealed file"), strings.Contains(q, "A new passphrase for the backup"):
		p.last = mgOwnPass
		return []byte(p.last), nil
	case strings.HasPrefix(q, "Again: "), strings.HasPrefix(q, "Type the same passphrase"), strings.HasPrefix(q, "The same passphrase again"):
		return []byte(p.last), nil
	case strings.HasPrefix(q, "Passphrase of the key file"), strings.Contains(q, "The passphrase of the key file"):
		return []byte(mgKeyPass), nil
	case strings.HasPrefix(q, "The PIN of the root card"), strings.Contains(q, "\nThe PIN of the root card"):
		return []byte(mgRootPIN), nil
	case strings.Contains(q, "Type yes (it is not shown)"), strings.Contains(q, "type yes in small letters"):
		return []byte("yes"), nil
	case strings.Contains(q, "passphrase of the sealed file"), strings.Contains(q, "Passphrase of the sealed file"),
		strings.Contains(q, "assphrase of the backup"):
		return []byte(mgOwnPass), nil
	case strings.Contains(q, "Press Enter alone"):
		return []byte{}, nil
	case strings.Contains(q, "user PIN"):
		return []byte(mgDayPIN), nil
	case strings.Contains(q, "PIN") && strings.Contains(q, "A wrong PIN spends a try"):
		return []byte(mgRootPIN), nil
	case strings.Contains(q, "Type the new passphrase"), strings.Contains(q, "Type a new passphrase"):
		p.last = mgOwnPass
		return []byte(p.last), nil
	}
	// a question that comes again and again would end no test
	if p.hidden++; p.hidden > 100 {
		return nil, io.EOF
	}
	switch {
	case strings.HasPrefix(ask, "Type it again"):
		return []byte(p.last), nil
	case strings.HasPrefix(ask, "Type the PIN of the root card"), strings.HasPrefix(ask, "Type the GPG PIN"):
		p.last = mgDayPIN
		if strings.Contains(ask, "root card") {
			p.last = mgRootPIN
			if p.m.cardPIN != "" { // the cards of a company's root have a PIN of their own
				p.last = p.m.cardPIN
			}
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
	return mgRun(t, m, p, term, append([]string{"keys", "make", "gpg"}, args...)), p, term
}

// mgRun runs a goal command on the computer with the person at its terminal.
func mgRun(t *testing.T, m *mgComputer, p io.ReadWriter, term *mgTerm, args []string) result {
	t.Helper()
	return adRun(t, func(e *Env) {
		e.Goals, e.Home, e.Terminal, e.Stdin, e.StdinIsTerminal, e.Now = m.computer(), m.home, term, p, true, m.clock
		stderr := e.Stderr
		e.Stderr = io.MultiWriter(stderr, p)
	}, args...)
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

	// The first command takes the old key in, and then the file of the main keys lists that key alone, as the line about
	// the commands says.
	mgSameAs(t, m, r, func(full string) string {
		var first []string
		for line := range strings.SplitSeq(full, "\n") {
			if !strings.Contains(line, "role: published") && !strings.Contains(line, "role: standby") {
				first = append(first, strings.Replace(line, "encryption_generation: 1", "", 1))
			}
		}
		return strings.Replace(strings.Join(first, "\n"), "encryption: true", "encryption: false", 1)
	})
}

// mgSameAs runs the commands of "Same as" on a second computer with new cards that have the same PINs, in a bundle in
// which nothing was done yet (record 0022, rule 8), and compares the plans and the records with those of the goal. r is
// the run of the goal on m. first makes, from the file of the main keys as the goal left it, the one for the first
// command; it is nil for a goal whose commands take the wanted files as they are.
func mgSameAs(t *testing.T, m *mgComputer, r result, first func(full string) string) {
	t.Helper()
	same := mgSameLines(r.stdout)
	bundle := m.bundle()
	before := mgHistory(t, bundle)
	// the second copy of the files is on the stick that was chosen, and not on the one that was proposed
	for stick, want := range map[string]bool{m.sticks[1]: false, m.sticks[2]: true} {
		if found, err := os.ReadDir(stick); err != nil || (len(found) > 0) != want {
			t.Errorf("files on %s: %v, want %v (%v)", stick, found, want, err)
		}
	}
	if len(same) == 0 || len(same) != len(before) {
		t.Fatalf("%d commands and %d ceremonies", len(same), len(before))
	}
	oldKey, err := os.ReadFile(m.oldKey)
	if err != nil {
		t.Fatal(err)
	}
	m2 := mgNewWithPINs(t, oldKey)
	p := &mgPerson{t: t, m: m2}
	bundle2 := strings.Replace(bundle, m.dir, m2.dir, 1)
	for _, rel := range []string{"ritueel.yaml", "want"} {
		mgCopy(t, filepath.Join(bundle, rel), filepath.Join(bundle2, rel))
	}
	rootFile := filepath.Join(bundle2, "want", "roots", "openpgp.yaml")
	var full []byte
	if first != nil {
		if full, err = os.ReadFile(rootFile); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rootFile, []byte(first(string(full))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i, line := range same {
		if i == 1 && first != nil {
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
		cards := 0
		for _, serial := range mgSerials {
			in := strings.Contains(before[i].plan, fmt.Sprint(serial))
			m2.plug(serial, in)
			if in {
				cards++
			}
		}
		// as the line about the commands says: with a root card in beside it, the port of the day card is named. No printed
		// command can name it, because a port is of one computer.
		if day := mgSerials["day-a"]; cards > 1 && strings.Contains(before[i].plan, fmt.Sprint(day)) {
			args = append(args, "--card-port", mgPort(day))
		}
		term := &mgTerm{p: p}
		p.lines = 0
		r := mgApply(t, m2, p, term, args)
		if r.code != ExitOK {
			t.Fatalf("%q: (%d)\n%s\n%s", line, int(r.code), r.stdout, r.stderr)
		}
		mgNoSecret(t, r, term)
	}
	after := mgHistory(t, bundle2)
	if len(after) != len(before) {
		t.Fatalf("%d ceremonies by the commands, %d by the goal", len(after), len(before))
	}
	for i := range before {
		if a, b := mgPlan(t, before[i].plan), mgPlan(t, after[i].plan); a != b {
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
	{regexp.MustCompile(`(sealed/[A-Za-z0-9/-]+?)-[0-9a-f]{8}\.age`), "$1.age"},
	// a serial number of a certificate is random, and can be shorter than a digest
	{regexp.MustCompile(`"certificate_serial":"[0-9a-f]+"`), `"certificate_serial":"HEX"`},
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

// mgPlan is a plan as two runs are compared: without what differs from one run to another, and without the list of what
// it leaves out. The goal wrote the wanted files step by step, and the commands have them all from the start, so their
// plans also name what waits for a later run. Everything that a plan does is compared.
func mgPlan(t *testing.T, plan string) string {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal([]byte(plan), &p); err != nil {
		t.Fatal(err)
	}
	delete(p, "leaves_out")
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return mgSame(string(b))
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
		e.CompanyBirthOpener = mgPurposed(m, rootcard.JobBirth, func(c *rootcard.Card) ceremony.CompanyBirthCard { return c })
		e.CompanyKeyOpener = mgPurposed(m, rootcard.JobSign, func(c *rootcard.Card) ceremony.MainKeySignCard { return c })
	}, args...)
}
