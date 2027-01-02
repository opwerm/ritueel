//go:build linux || darwin

package cardreset_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardreset"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	evidencepiv "ritueel.id/ritueel/internal/handoff/evidence/piv"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/pivread"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/wanted"
)

// The made-up serial numbers of the cards. Each stands out in a text.
const (
	mine   = 6543217
	second = 9182736
	third  = 8273645
)

const (
	blue    = "blue-card" // the name of the card mine in the list
	settled = `version: 1
name: Example
release_address: release@example.org
policy:
  stores: [piv, openpgp-card, aws-kms]
  min_firmware: 5.7.0
  pin_policy: [once, always]
  require_name_constraints: true
  validity_months: 13
`
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// model is a simulated card: its GPG part with the device information beside it, and its PIV places.
type model struct {
	*openpgpcardtest.Card
	serial uint32
	piv    []cardview.Place
}

// newModel is a card with no key at all.
func newModel(serial uint32, o openpgpcardtest.Options, m mgmtcardtest.Options) *model {
	o.Serial, m.Serial = fmt.Sprintf("%08d", serial), serial
	if o.Firmware == [3]byte{} {
		o.Firmware = [3]byte{5, 8, 0}
	}
	m.Firmware, m.SaysAll = o.Firmware, true
	o.Resettable, o.Beside = true, mgmtcardtest.New(m)
	c := &model{Card: openpgpcardtest.New(o), serial: serial}
	for _, id := range evidencepiv.Slots() {
		c.piv = append(c.piv, cardview.Place{ID: id, Presence: cardview.PlaceNoKey})
	}
	return c
}

func plain(serial uint32) *model {
	return newModel(serial, openpgpcardtest.Options{}, mgmtcardtest.Options{})
}

var made = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// gpgKey puts a key that no record knows into a place of the GPG part.
func (c *model) gpgKey(s openpgpcardtest.Slot) *model {
	c.SetKey(s, openpgpcardtest.Key{Fingerprint: [20]byte{byte(s) + 1, 9}, Created: made})
	return c
}

// threeKeys fills the GPG part.
func (c *model) threeKeys() *model {
	return c.gpgKey(openpgpcardtest.Signature).gpgKey(openpgpcardtest.Decryption).gpgKey(openpgpcardtest.Authentication)
}

// p384 puts a P-384 key into the signature place, as a card gives it.
func (c *model) p384(k *ecdsa.PublicKey) *model {
	point, err := k.Bytes()
	if err != nil {
		panic(err)
	}
	c.SetOther(openpgpcardtest.Signature, []byte{0x13, 0x2B, 0x81, 0x04, 0x00, 0x22}, append([]byte{0x86, byte(len(point))}, point...),
		openpgpcardtest.Key{Fingerprint: [20]byte{7}, Created: made})
	return c
}

func (c *model) pivKey(id string, public []byte) *model {
	for i := range c.piv {
		if c.piv[i].ID == id {
			c.piv[i] = cardview.Place{ID: id, Presence: cardview.PlaceHasKey, Algorithm: "P-384", Public: public}
			return c
		}
	}
	panic("no such place: " + id)
}

func newKey(t testing.TB) *ecdsa.PublicKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must(t, err)
	return &k.PublicKey
}

func spki(t testing.TB, k any) []byte {
	t.Helper()
	out, err := x509.MarshalPKIXPublicKey(k)
	must(t, err)
	return out
}

// acts is every command from a place of the log on that does not only read.
func (c *model) acts(from int) (lines []string) {
	for _, l := range c.Log()[from:] {
		switch {
		case l.INS == 0xA4, l.INS == 0xCA, l.INS == 0xC0, l.INS == 0xF1, l.INS == 0x47 && l.P1 == 0x81:
		default:
			lines = append(lines, l.String())
		}
	}
	return lines
}

// switchedOff ends the GPG part, as a reset does that was cut before its last command.
func (c *model) switchedOff() *model {
	c.SetTries(0, 0, 0)
	c.PowerOn()
	c.Exchange([]byte{0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01})
	c.Exchange([]byte{0x00, 0xE6, 0x00, 0x00})
	c.PowerOff()
	return c
}

// truth is the state of the model card, without a command.
func (c *model) truth() daycard.PartState {
	user, _, admin := c.Tries()
	switch {
	case c.Terminated():
		return daycard.PartOff
	case user == 0 && admin == 0:
		return daycard.PartBothBlocked
	case admin == 0:
		return daycard.PartAdminBlocked
	case user == 0:
		return daycard.PartUserBlocked
	case c.Public(openpgpcardtest.Signature) == nil && c.Public(openpgpcardtest.Decryption) == nil && c.Public(openpgpcardtest.Authentication) == nil:
		return daycard.PartEmpty
	}
	return daycard.PartWorking
}

// world is a person with a list, folders and cards in the USB ports of a computer.
type world struct {
	t     *testing.T
	home  string
	store *owners.Store
	list  *owners.List
	ports map[string]*model
	port  string // the port that the person chose
	never cardview.Tri
	pins  *daycard.PINMemory
	// wire changes the transport of a card that is opened, and atPIV runs at each read of the PIV part, before it.
	wire  func(*model, *openpgpcardtest.Transport) openpgpapp.Transport
	atPIV func()
	// atFacts runs before each reading of the list and the folders, with its number since facts was set to 0: an act has
	// one while it holds the card, and one after the card files were raised.
	atFacts func(n int)
	// readings are the PIV reads, facts those of the folders, and open the GPG parts that are claimed now.
	readings, facts, open int
}

func newWorld(t *testing.T, cards ...*model) *world {
	t.Helper()
	w := &world{t: t, home: t.TempDir(), list: &owners.List{}, ports: map[string]*model{}, port: "1-1", never: cardview.No}
	s, err := owners.Open(w.home, "")
	must(t, err)
	w.store = s
	for i, c := range cards {
		w.ports[fmt.Sprintf("1-%d", i+1)] = c
	}
	must(t, w.list.SetCard(strconv.Itoa(mine), blue, ""))
	w.save()
	return w
}

func (w *world) save() {
	w.t.Helper()
	must(w.t, w.store.Save(w.list))
}

// mark gives the card the mark "Never empty this card" in the real file of the list, as the program does.
func (w *world) mark() {
	w.t.Helper()
	must(w.t, w.store.MarkNeverEmpty(strconv.Itoa(mine)))
}

// owner puts an owner with folders into the list. A folder with no settings gets some.
func (w *world) owner(name string, dirs ...string) {
	w.t.Helper()
	_, err := w.list.AddOwner(name)
	must(w.t, err)
	for _, dir := range dirs {
		must(w.t, w.list.AddBundle(name, dir))
		if _, err := os.Stat(dir); err == nil {
			put(w.t, dir, "ritueel.yaml", []byte(settled))
		}
	}
	w.save()
}

func put(t testing.TB, dir, name string, data []byte) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	must(t, os.MkdirAll(filepath.Dir(p), 0o700))
	must(t, os.WriteFile(p, data, 0o600))
}

// options are those of the program, with the simulated cards in the place of real ones.
func (w *world) options() cardreset.Options {
	return cardreset.ForTest(w.t, w.bare(), w.doubles())
}

func (w *world) bare() cardreset.Options {
	return cardreset.Options{Home: w.home, Serial: cardreset.SerialOf(mine), Port: w.port, Part: cardview.PartOpenPGP, PINs: w.pins}
}

func (w *world) doubles() cardreset.Doubles {
	return cardreset.Doubles{
		ReadPIV: func(_ context.Context, serial uint32) (pivread.Reading, error) {
			w.readings++
			if w.open != 0 {
				w.t.Error("the PIV part is read while the GPG part is claimed")
			}
			if w.atPIV != nil {
				w.atPIV()
			}
			for _, c := range w.ports {
				if c != nil && c.serial == serial {
					return pivread.ForTest(w.t, serial, slices.Clone(c.piv)), nil
				}
			}
			return pivread.Reading{}, pivread.ErrNoCard
		},
		ReadFacts: func(ctx context.Context, home, settings string, card cardview.Card) cardfacts.Result {
			w.facts++
			if w.atFacts != nil {
				w.atFacts(w.facts)
			}
			r := cardfacts.Read(ctx, home, settings, card)
			if w.never != cardview.No { // what no list can say: see [world.mark] for a real mark
				r.NeverEmpty = w.never
			}
			return r
		},
		OpenGPG: func(port string, serial uint32) (mgmtapp.Info, daycard.ResetSession, error) {
			c := w.ports[port]
			if c == nil {
				return mgmtapp.Info{}, nil, errors.New("no card at the port")
			}
			real := c.Transport()
			var tr openpgpapp.Transport = real
			if w.wire != nil {
				tr = w.wire(c, real)
			}
			w.open++
			info, s, err := mgmtapp.OpenForReset(&counted{Transport: tr, w: w}, openpgpapp.Serial(serial), openpgpapp.Options{})
			if err != nil {
				return info, nil, err
			}
			return info, s, nil
		},
	}
}

// counted tells the world when the claim on the card ends.
type counted struct {
	openpgpapp.Transport
	w    *world
	done bool
}

func (c *counted) Close() error {
	if !c.done {
		c.done = true
		c.w.open--
	}
	return c.Transport.Close()
}

// before runs f before each command that reaches the card.
type before struct {
	openpgpapp.Transport
	f func(command []byte)
}

func (b *before) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	b.f(command)
	return b.Transport.Transmit(command, budget)
}

// refusesFirstRead answers as a card whose GPG part is switched off, and the part is in operation.
type refusesFirstRead struct {
	openpgpapp.Transport
	selection bool        // the selection is refused, and not the first read
	until     func() bool // nil: always
}

func (r *refusesFirstRead) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if r.until != nil && r.until() {
		return r.Transport.Transmit(command, budget)
	}
	switch {
	case r.selection && command[1] == 0xA4 && bytes.Contains(command, []byte{0xD2, 0x76}):
		_, _ = r.Transport.Transmit(command, budget) // the card itself has the application selected
		return []byte{0x69, 0x85}, nil
	case !r.selection && command[1] == 0xCA && command[3] == 0x4F:
		return []byte{0x69, 0x85}, nil
	}
	return r.Transport.Transmit(command, budget)
}

// triesPIN types a wrong user PIN, and reports whether it was sent to the card.
func triesPIN(t *testing.T, m *daycard.PINMemory, c *model) bool {
	t.Helper()
	s, err := openpgpapp.Open(c.Transport(), openpgpapp.Serial(c.serial), openpgpapp.Options{})
	must(t, err)
	act := daycard.NewPINAct(s, m)
	defer func() { _ = act.Done() }()
	_, err = act.Check(openpgpapp.Serial(c.serial))
	must(t, err)
	_, err = act.TestUserPIN(apdu.NewSecret([]byte("qx7Kw2-tz9")))
	switch {
	case errors.Is(err, daycard.ErrPINRefused):
		return true
	case !errors.Is(err, daycard.ErrSentBefore):
		t.Errorf("a wrong PIN: %v", err)
	}
	return false
}

func parseKey(t testing.TB, der []byte) *ecdsa.PublicKey {
	t.Helper()
	k, err := x509.ParsePKIXPublicKey(der)
	must(t, err)
	out, ok := k.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("the key is of another kind")
	}
	return out
}

// writes reports whether a command changes the card.
func writes(b []byte) bool {
	return len(b) > 1 && (b[1] == 0x20 || b[1] == 0xE6 || b[1] == 0x44 || b[1] == 0xDA || b[1] == 0xDB || b[1] == 0x24 || b[1] == 0x2C)
}

func (w *world) look() *cardreset.Question {
	w.t.Helper()
	q, err := cardreset.Look(w.t.Context(), w.options())
	if err != nil {
		var e *cardreset.Error
		if errors.As(err, &e) {
			w.t.Logf("not read: %+v", e.NotRead)
		}
		w.t.Fatalf("the question is refused: %v", err)
	}
	if w.open != 0 {
		w.t.Fatal("the card is still held after the look")
	}
	return q
}

// yes types what the page asks for.
func (w *world) yes() *cardreset.Yes {
	w.t.Helper()
	q := w.look()
	y, err := answer(q, q.Page().Card, q.Page().SecondLine)
	must(w.t, err)
	w.facts = 0
	return y
}

// answer gives both answers to the page of the question.
func answer(q *cardreset.Question, name, second string) (*cardreset.Yes, error) {
	n, err := q.Name(name)
	if err != nil {
		return nil, err
	}
	return n.Yes(q.Page(), second)
}

// empty is the act, and holds what is true of every one.
func (w *world) empty(y *cardreset.Yes) (cardreset.Result, error) {
	w.t.Helper()
	r, err := y.Do(w.t.Context())
	if w.open != 0 {
		w.t.Error("the card is still held after the act")
	}
	w.quiet(r.Words, fmt.Sprintf("%v %+v %#v", r, r, r))
	w.plainError(err)
	return r, err
}

// quiet holds that a text shows no serial number.
func (w *world) quiet(texts ...string) {
	w.t.Helper()
	for _, text := range texts {
		for _, n := range []int{mine, second, third} {
			if strings.Contains(text, strconv.Itoa(n)) || strings.Contains(text, fmt.Sprintf("%x", n)) {
				w.t.Errorf("a text shows a serial number: %q", text)
			}
		}
	}
}

// plainError holds what is true of every error: no serial number, and every reason with its way out.
func (w *world) plainError(err error) {
	w.t.Helper()
	if err == nil {
		return
	}
	w.quiet(err.Error(), fmt.Sprintf("%v %+v %#v", err, err, err))
	var e *cardreset.Error
	if !errors.As(err, &e) {
		return
	}
	if len(e.Refusals) == 0 {
		w.t.Errorf("an error without a reason: %v", err)
	}
	for _, r := range e.Refusals {
		if r.Reason == "" || r.Words == "" || r.WayOut == "" || !strings.Contains(err.Error(), r.WayOut) {
			w.t.Errorf("a refusal without a way out: %+v", r)
		}
	}
}

// refusedFor wants an error with the reasons, in this order.
func (w *world) refusedFor(what string, err error, reasons ...string) {
	w.t.Helper()
	w.plainError(err)
	var e *cardreset.Error
	if !errors.As(err, &e) {
		w.t.Errorf("%s: %v, want a refusal for %q", what, err, reasons)
		return
	}
	if !slices.Equal(e.Reasons(), reasons) {
		w.t.Errorf("%s: refused for %q, want %q", what, e.Reasons(), reasons)
	}
}

// notLooked wants that the question is refused for the reasons, and that no card got a command that changes it.
func (w *world) notLooked(what string, o cardreset.Options, reasons ...string) {
	w.t.Helper()
	from := w.logs()
	q, err := cardreset.Look(w.t.Context(), o)
	if q != nil {
		w.t.Errorf("%s: there is a question", what)
	}
	w.refusedFor(what, err, reasons...)
	w.untouched(what, from)
	if w.open != 0 {
		w.t.Errorf("%s: the card is still held", what)
	}
}

// notEmptied wants that the act stops before the first command, for the reasons.
func (w *world) notEmptied(what string, y *cardreset.Yes, reasons ...string) cardreset.Result {
	w.t.Helper()
	from := w.logs()
	r, err := w.empty(y)
	w.refusedFor(what, err, reasons...)
	if r.Outcome != cardreset.OutcomeNothingSent {
		w.t.Errorf("%s: the outcome is %d", what, r.Outcome)
	}
	w.untouched(what, from)
	return r
}

// logs are the lengths of the logs of all cards.
func (w *world) logs() map[*model]int {
	out := map[*model]int{}
	for _, c := range w.ports {
		if c != nil {
			out[c] = len(c.Log())
		}
	}
	return out
}

func (w *world) untouched(what string, from map[*model]int) {
	w.t.Helper()
	for c, n := range from {
		if sent := c.acts(n); len(sent) != 0 {
			w.t.Errorf("%s: the card got %v", what, sent)
		}
	}
}

// setUps is a folder whose history is made of set-ups of the Admin PIN of cards, one record after another.
type setUps struct {
	t    *testing.T
	dir  string
	end  string
	made int
}

func newSetUps(t *testing.T) *setUps {
	t.Helper()
	b := &setUps{t: t, dir: t.TempDir()}
	put(t, b.dir, "ritueel.yaml", []byte(settled))
	return b
}

// setUp is a completed ceremony that sealed the Admin PIN of the card, and the card file that asked for it.
func (b *setUps) setUp(card string, serial uint32, generation int64) {
	b.t.Helper()
	b.cardFile(card, serial, wanted.CardDayToDay, fmt.Sprintf("admin_pin_generation: %d\n", generation))
	b.made++
	folder := fmt.Sprintf("2026%04dT100000Z-apply", b.made+100)
	change := []any{map[string]any{"change": files.ChangeSetCardSecret, "object": "cards/" + card}}
	data := fmt.Appendf(nil, "sealed %s %d\n", card, generation)
	sealed := files.FileRef{Path: files.SealedCardPath(card, files.Digest(data)), SHA256: files.Digest(data)}
	plan, err := (&files.Plan{
		Version: 1, Ceremony: folder, Command: files.CommandApply, Applies: change, LastRecordSHA256: b.end,
		CardSetup: &files.CardSetup{Card: card, Serial: strconv.Itoa(int(serial)), Generation: generation, Secrets: []string{files.SecretOpenPGPAdminPIN}},
	}).Canonical()
	must(b.t, err)
	attempt, err := (&files.Attempt{Version: 1, Ceremony: folder, PlanSHA256: files.Digest(plan)}).Canonical()
	must(b.t, err)
	transcript := []byte("transcript of " + folder + "\n")
	record, err := (&files.Record{
		Version: 1, Ceremony: folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted, PlanSHA256: files.Digest(plan),
		PrevRecordSHA256: b.end, Applied: change, Wanted: []files.FileRef{{Path: "ritueel.yaml", SHA256: files.Digest([]byte(settled))}},
		Artifacts: []files.FileRef{sealed}, TranscriptSHA256: files.Digest(transcript),
	}).Canonical()
	must(b.t, err)
	at := "history/" + folder + "/"
	for name, content := range map[string][]byte{
		at + "plan.json": plan, at + "attempt.json": attempt, at + "transcript.txt": transcript, at + "record.json": record,
		at + "wanted/ritueel.yaml": []byte(settled), sealed.Path: data,
	} {
		put(b.t, b.dir, name, content)
	}
	b.end = files.Digest(record)
}

func (b *setUps) cardFile(card string, serial uint32, kind wanted.CardKind, more string) {
	b.t.Helper()
	put(b.t, b.dir, "want/cards/"+card+".yaml", fmt.Appendf(nil,
		"# my own words\nversion: 1\nserial: \"%d\"\nkind: %s\napplications: [openpgp]\n%s", serial, kind, more))
}

func (b *setUps) text(card string) string {
	b.t.Helper()
	data, err := os.ReadFile(filepath.Join(b.dir, "want/cards/"+card+".yaml"))
	must(b.t, err)
	return string(data)
}

// generation is the number that the card file asks for, 0 when it has none.
func (b *setUps) generation(card string) int64 {
	b.t.Helper()
	c, err := wanted.ParseCard(card, []byte(b.text(card)))
	must(b.t, err)
	return int64(c.AdminPINGeneration)
}

// company is the folder of a company with the root keys A and B on two other cards.
func company(t *testing.T) string {
	t.Helper()
	b := companytest.New(t)
	b.Birth("A", "B")
	for _, label := range []string{"A", "B"} {
		for i, purpose := range []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary} {
			k, ok := b.Signer(label, purpose).(*ecdsa.PrivateKey)
			if !ok {
				t.Fatal("the root has no such key")
			}
			template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: companytest.Born, NotAfter: companytest.Born.AddDate(1, 0, 0)}
			data, err := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
			must(t, err)
			b.Files["roots/"+label+"/attestation/slot-"+files.RootCardSlots(companytest.Row)[i]+".pem"] =
				pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data})
		}
	}
	b.Files["ritueel.yaml"] = []byte(settled)
	b.Write()
	return b.Dir
}

// tree is every file of a folder with its content.
func tree(t testing.TB, dir string) string {
	t.Helper()
	var out bytes.Buffer
	must(t, filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		fmt.Fprintf(&out, "%s %x\n", p, data)
		return err
	}))
	return out.String()
}
