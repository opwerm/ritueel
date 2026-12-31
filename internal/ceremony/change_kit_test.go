package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/personalstate"
)

// The kit of the tests of a second and later ceremony of a personal bundle. The names start with cg.
//
// The bundle and the key directory come from one whole adoption with the real key store, which is run once for the test binary; every test works on its own
// copy. Every change opens the key file for real, which takes about a second.

var cgKept struct {
	once sync.Once
	tree []qwEntry
	// adoption is the ceremony folder of the adoption, and cert the certificate that it wrote.
	adoption string
	err      error
}

// cgW is one copy of the adopted bundle, with a file system that can fail, a clock and a person.
type cgW struct {
	t    testing.TB
	root string
	now  time.Time
	fsst *qsFSState
	pass []string // the answers for the key file, in order; the last one is given again
	asks int
	// opens counts the key stores that were opened, and openErr is the fault of the opening of the key.
	opens   int
	openErr error
	again   bool
	console *bytes.Buffer
	out     *bytes.Buffer
	// typed is what the person types at the confirmation; "" is the right prefix.
	typed string
	// clockHook sees every reading of the clock and may answer another time; lineHook every line of the console.
	clockHook func() *time.Time
	lineHook  func() error
	ctx       context.Context
	cancel    context.CancelFunc
	// ride adds to the input of a run what a test gives it beside the kit: a card, its PINs, the verifiers.
	ride func(*ceremony.RunIn)
	// asNew leaves the cards of the delegations as they come: not set up. The tests of the set-up want that.
	asNew bool
	// events hears what a run tells of its work.
	events func(ceremony.Event)
	// cloud are the sessions of the made-up cloud key service, for a plan and for its run.
	cloud ceremony.CloudSessions
}

func cgNew(t testing.TB) *cgW {
	t.Helper()
	cgKept.once.Do(func() {
		tt, ok := t.(*testing.T)
		if !ok {
			cgKept.err = errors.New("the kit needs a test")
			return
		}
		w := qsWNew(tt, true, true, true)
		done, err := w.run()
		if err != nil {
			cgKept.err = err
			return
		}
		cgKept.adoption = done.Ceremony
		cgKept.tree = qwSnapshot(t, w.root)
	})
	if cgKept.err != nil || len(cgKept.tree) == 0 {
		t.Fatalf("the adoption of the kit: %v", cgKept.err)
	}
	return cgAt(t, qwRestore(t, cgKept.tree))
}

// cgAt is the world of an adopted bundle that stands in root.
func cgAt(t testing.TB, root string) *cgW {
	t.Helper()
	w := &cgW{t: t, root: root, now: aoClock.Add(24 * time.Hour), pass: []string{mgNewPass}, console: &bytes.Buffer{}, out: &bytes.Buffer{}, fsst: &qsFSState{}}
	w.ctx, w.cancel = context.WithCancel(context.Background())
	t.Cleanup(w.cancel)
	w.write("ritueel.yaml", strings.Replace(aoSettings, "stores: [openpgp-card]", "stores: [openpgp-card, software]", 1))
	return w
}

func (w *cgW) dir() string    { return qwDir(w.root) }
func (w *cgW) keyDir() string { return filepath.Join(w.root, "keys") }

func (w *cgW) write(rel, text string) {
	w.t.Helper()
	full := filepath.Join(w.dir(), filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		w.t.Fatal(err)
	}
}

func (w *cgW) fs() fsx.FS {
	w.t.Helper()
	fsys, err := fsx.OpenFS(w.dir())
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = fsys.Close() })
	return fsys
}

// state is the verified state of the key of the bundle.
func (w *cgW) state() *personalstate.State {
	w.t.Helper()
	st, err := personalstate.Read(context.Background(), w.fs())
	if err != nil {
		w.t.Fatalf("the state of the bundle: %v", err)
	}
	return st
}

// card writes the file of a day-to-day card, with a serial made from its name.
func (w *cgW) card(name string) {
	serial := 1000
	for _, c := range name {
		serial = serial*31%900000 + int(c)
	}
	w.write("want/cards/"+name+".yaml", fmt.Sprintf("version: 1\nserial: \"%d\"\nkind: day-to-day\napplications: [openpgp]\n", serial))
	w.cardSetUp(name, strconv.Itoa(serial))
}

// cardSetUp records a completed set-up of the card, once, in a ceremony before the clock of the world: a key is made only on a card that is set up,
// and a card that is not set up is planned when nothing else is due.
func (w *cgW) cardSetUp(name, serial string) {
	w.t.Helper()
	if w.asNew {
		return
	}
	entries, err := os.ReadDir(filepath.Join(w.dir(), "sealed", "cards"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		w.t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), name+"-") && strings.Count(e.Name(), "-") == strings.Count(name, "-")+1 {
			return
		}
	}
	now := w.now
	w.now = now.Add(-3*time.Hour + time.Duration(len(entries))*time.Minute)
	number := strings.TrimLeft(serial, "0")
	w.suRecordWith(name, number, 1, false, func(folder string) []byte {
		return cgSealed(w.t, software.CardSecrets{Card: name, Serial: number, Generation: 1, Ceremony: folder}, cdAdminPIN, mgNewPass)
	})
	w.now = now
}

// cgSealedFiles keeps the sealed files of the tests: sealing one costs a run of scrypt, and many tests ask for the same content.
var cgSealedFiles sync.Map

// cgSealed is a sealed file of a card with the Admin PIN, under the passphrase.
func cgSealed(t testing.TB, c software.CardSecrets, pin, pass string) []byte {
	t.Helper()
	key := fmt.Sprintf("%s|%s|%d|%s|%s|%s", c.Card, c.Serial, c.Generation, c.Ceremony, pin, pass)
	once, _ := cgSealedFiles.LoadOrStore(key, sync.OnceValues(func() ([]byte, error) {
		content := c
		content.Secrets = []software.CardSecret{software.NewCardSecret(software.ApplicationOpenPGP, software.SecretAdminPIN, []byte(pin))}
		return software.SealCardSecrets([]byte(pass), &content)
	}))
	data, err := once.(func() ([]byte, error))()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// delegation writes the wanted delegation file of the name, for a card of its own.
func (w *cgW) delegation(name, capability string) {
	w.card("day-" + name)
	w.write("want/delegations/"+name+".yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: "+capability+"\ncard: day-"+name+"\n")
}

// request writes the wanted delegation and its request, made a minute before the clock of the world.
func (w *cgW) request(name, capability string) *exporttest.SubkeyRequest {
	w.t.Helper()
	w.delegation(name, capability)
	r := exporttest.Request(w.t, w.state().Certificate, capability, w.now.Add(-time.Minute))
	w.putRequest(name, r)
	return r
}

func (w *cgW) putRequest(name string, r *exporttest.SubkeyRequest) {
	w.write("requests/"+name+"/"+name+".proof.json", string(r.Proof))
	w.write("requests/"+name+"/"+name+".subkey.pgp", string(r.Subkey))
}

// Passphrase answers for the key file and for nothing else.
func (w *cgW) Passphrase(_ context.Context, p software.Purpose) ([]byte, error) {
	if p.Role != software.KeyFile {
		return nil, errors.New("test: a change asked for another passphrase than the one of the key file")
	}
	i := min(w.asks, len(w.pass)-1)
	w.asks++
	return []byte(w.pass[i]), nil
}

func (w *cgW) env(prefix string) ceremony.Env {
	e := aoClockEnv()
	e.Now = func() time.Time {
		if w.clockHook != nil {
			if t := w.clockHook(); t != nil {
				return *t
			}
		}
		return w.now
	}
	e.Out = ceremony.NewConsole(&qsTickWriter{out: w.console, tick: func() error {
		if w.lineHook != nil {
			return w.lineHook()
		}
		return nil
	}}, w.out)
	typed := w.typed
	if typed == "" {
		typed = prefix
	}
	e.In, e.InIsTerminal = strings.NewReader(typed+"\n"), true
	e.Cloud = w.cloud
	return e
}

// find is Find on the bundle as it is.
func (w *cgW) find() (*ceremony.Found, error) {
	w.t.Helper()
	return ceremony.Find(context.Background(), ceremony.FindInput{FS: w.fs(), Now: func() time.Time { return w.now }})
}

// plan is the plan of the subkeys that the bundle asks for.
func (w *cgW) plan() (*ceremony.PlanOut, *ceremony.Found, error) {
	w.t.Helper()
	found, err := w.find()
	if err != nil {
		return nil, nil, err
	}
	var in ceremony.RunIn
	if w.ride != nil {
		w.ride(&in)
	}
	p, err := ceremony.MakeBindingPlan(context.Background(), found, in.Change, w.env(""))
	return p, found, err
}

func (w *cgW) mustPlan() (*ceremony.PlanOut, *ceremony.Found) {
	w.t.Helper()
	p, found, err := w.plan()
	if err != nil {
		w.t.Fatalf("the plan: %v", err)
	}
	return p, found
}

// save writes the plan folder, as apply --plan-only does.
func (w *cgW) save(p *ceremony.PlanOut, found *ceremony.Found) {
	w.t.Helper()
	wr, err := fsx.Open(w.dir())
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = wr.Close() }()
	fol, err := ceremony.NewFolder(wr, p.Name)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := fol.WritePlan(p.JSON, found.Wanted); err != nil {
		w.t.Fatal(err)
	}
}

// run runs the plan: the direct form with the files that Find read, and the saved form when found is nil.
func (w *cgW) run(p *ceremony.PlanOut, found *ceremony.Found) (*ceremony.Done, error) {
	w.t.Helper()
	inner, err := fsx.OpenFS(w.dir())
	if err != nil {
		w.t.Fatal(err)
	}
	w.fsst.reset()
	wr := &fsx.Writer{FS: &qsFS{in: inner, st: w.fsst}}
	defer func() { _ = wr.Close() }()
	in := ceremony.RunIn{
		Writer: wr, Env: w.env(p.Prefix), Plan: p, Saved: found == nil, KeyDir: w.keyDir(), BundleDir: w.dir(),
		Passphrases: w, PassphrasesAgain: w.again, Events: w.events,
		OpenChangeStore: func(keyDir, bundleDir string, src software.PassphraseSource) (ceremony.ChangeStore, error) {
			w.opens++
			st, err := software.Open(software.Config{KeyDir: keyDir, BundleDir: bundleDir, Mode: software.ModePassphrase, Passphrases: src})
			if err != nil {
				return nil, err
			}
			return &cgStore{Store: st, err: w.openErr}, nil
		},
	}
	if found != nil {
		in.Wanted = found.Wanted
	}
	if w.ride != nil {
		w.ride(&in)
	}
	return ceremony.Run(w.ctx, in)
}

// cgStore is the real key store with a fault at the opening of the key.
type cgStore struct {
	*software.Store
	err error
}

func (s *cgStore) OpenAdopted(ctx context.Context, label string, want software.Expect) (*software.AdoptedKey, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.Store.OpenAdopted(ctx, label, want)
}

// mustRun makes the plan and runs it.
func (w *cgW) mustRun() (*ceremony.PlanOut, *ceremony.Done) {
	w.t.Helper()
	p, found := w.mustPlan()
	done, err := w.run(p, found)
	if err != nil {
		w.t.Fatalf("the run: %v", err)
	}
	return p, done
}

// clean fails the test unless check history finds nothing wrong, and returns the report.
func (w *cgW) clean(what string) *history.Report {
	w.t.Helper()
	rep, err := history.Check(context.Background(), w.fs())
	if err != nil {
		w.t.Fatalf("%s: check history: %v", what, err)
	}
	if !rep.Clean() {
		w.t.Fatalf("%s: check history is not clean: %+v", what, rep.Findings)
	}
	return rep
}

// cli runs the command on the bundle at the clock of the world.
func (w *cgW) cli(stdin string, args ...string) qwOut {
	w.t.Helper()
	return qwCLI(w.t, qwCall{now: w.now, stdin: stdin}, append([]string{"--dir", w.dir()}, args...)...)
}

func (w *cgW) exists(rel string) bool {
	_, err := os.Lstat(filepath.Join(w.dir(), filepath.FromSlash(rel)))
	return err == nil
}

func (w *cgW) read(rel string) []byte {
	w.t.Helper()
	b, err := os.ReadFile(filepath.Join(w.dir(), filepath.FromSlash(rel)))
	if err != nil {
		w.t.Fatal(err)
	}
	return b
}

// sets are the names of the folders of trust/ that a reader of the bundle sees.
func (w *cgW) sets() []string {
	w.t.Helper()
	ents, err := os.ReadDir(filepath.Join(w.dir(), "trust"))
	if err != nil {
		w.t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), ".rt-") {
			out = append(out, e.Name())
		}
	}
	return out
}

// newSet is the trust set of the sequence, "" when none stands.
func (w *cgW) newSet(prefix string) string {
	for _, s := range w.sets() {
		if strings.HasPrefix(s, prefix) {
			return s
		}
	}
	return ""
}

// record is the record of a ceremony folder.
func (w *cgW) record(name string) *files.Record {
	w.t.Helper()
	rec, err := files.ReadRecord(w.read("history/" + name + "/record.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	return rec
}

// subkeysOf are the subkeys of a certificate.
func cgSubkeysOf(t testing.TB, cert []byte) []openpgp.ForeignSubkey {
	t.Helper()
	held, err := openpgp.ParseHeldDigest(files.Digest(cert))
	if err != nil {
		t.Fatal(err)
	}
	k, err := openpgp.ReadForeignCertificate(cert, held)
	if err != nil {
		t.Fatal(err)
	}
	return k.Subkeys
}

// wantSubkeys fails the test unless the certificate of the bundle holds exactly the subkeys of the adopted key and these, in this order, each once.
func (w *cgW) wantSubkeys(what string, more ...*exporttest.SubkeyRequest) {
	w.t.Helper()
	var had, got, want []string
	for _, e := range cgKept.tree {
		if strings.HasPrefix(e.rel, "ca/trust/1-") && strings.HasSuffix(e.rel, ".pgp") {
			for _, s := range cgSubkeysOf(w.t, e.data) {
				had = append(had, s.Fingerprint)
			}
		}
	}
	for _, s := range cgSubkeysOf(w.t, w.state().Certificate) {
		got = append(got, s.Fingerprint)
	}
	want = slices.Clone(had)
	for _, r := range more {
		want = append(want, r.Fingerprint)
	}
	if !slices.Equal(got, want) {
		w.t.Errorf("%s: the certificate holds the subkeys %v, want %v", what, got, want)
	}
}

// close closes the ceremony with the command, confirmed with the whole digest of its plan.
func (w *cgW) close(name string) qwOut {
	w.t.Helper()
	digest := files.Digest(w.read("history/" + name + "/plan.json"))
	return w.cli("", "close", name, "--reason", "the run stopped", "--confirm", digest)
}

var cgJournalled = regexp.MustCompile(`its journal of signatures lists (\d+) signatures?`)

// refusedWith fails the test unless the error is a refusal or a refusal of the key store with exactly this first reason.
func cgRefused(t testing.TB, what string, err error, reason string) {
	t.Helper()
	var refused *ceremony.RefusedError
	var backend *ceremony.BackendError
	var got []string
	switch {
	case errors.As(err, &refused):
		got = refused.Reasons
	case errors.As(err, &backend):
		got = backend.Reasons
	}
	if len(got) == 0 || got[0] != reason {
		t.Errorf("%s: %v (reasons %v), want the reason %s", what, err, got, reason)
	}
	if err != nil && !pfPrintable(err.Error()) {
		t.Errorf("%s: the text is not printable ASCII: %v", what, err)
	}
}

const cgOK = cli.ExitOK
