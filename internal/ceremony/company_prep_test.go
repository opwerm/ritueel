//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// The tests of the start of a company's birth: the answers, the proof of both cards and the sealing. The names start with cp.

const (
	cpPassA = "a company passphrase for the first card"
	cpPassB = "a company passphrase for the second card"
	cpPassS = "a company passphrase for the pair in software"
	cpPINA  = "12349876"
	cpPINB  = "98761234"
)

var cpKeys = [2]string{caKey, "1122334455667788a1b2c3d4e5f607182930313233343536"}

// cpW is a company bundle with both answers, two simulated cards in row 3 and a person.
type cpW struct {
	t     *testing.T
	dir   string
	plan  *ceremony.PlanOut
	cards map[string]*rootcardtest.Card // by serial
	// puks and keys are what the answers hold.
	puks    [2]string
	plugged map[string]bool
	// unread is what the search says of a port that it could not read, when the card is not found.
	unread string
	// failSearch is what every search of a card fails with.
	failSearch error
	// given are the slices of the secrets that each card got, by serial.
	given map[string][][]byte
	// otp is the serial whose card has OTP on.
	otp string
	// log is what was asked of the cards and of the person, in order.
	log   []string
	swaps []ceremony.CompanySwap
	// pins, hand and pass are the answers of the person.
	pins, hand, pass map[string]string
	swapDoes         func(ask ceremony.CompanySwap) error
	// software answers the question for the passphrase of the pair in software; nil answers cpPassS
	software func() ([]byte, error)
	// taken answers the question for the passphrase of the file of a pair that is taken over; nil answers cpPassS
	taken  func() ([]byte, error)
	ctx    context.Context
	cancel context.CancelFunc
	// on is called before the call on the card of the serial that is named: "look", "key", "puk", "pin", "open", "sign".
	on      map[string]func()
	look    func(serial string, st *rootcard.State)
	console bytes.Buffer
	fsys    fsx.FS
	// row is the row of the cards for this bundle; 0 is row 3.
	row int
	// rows are the cards that this bundle uses in another row than the others, by serial.
	rows map[string]int
}

// boardRow is the row that the run must ask for.
func (w *cpW) boardRow() int {
	if w.row == 0 {
		return 3
	}
	return w.row
}

// rowOf is the row that the run must ask for on one card.
func (w *cpW) rowOf(serial uint32) int {
	if row := w.rows[strconv.FormatUint(uint64(serial), 10)]; row != 0 {
		return row
	}
	return w.boardRow()
}

type cpOptions struct {
	card   func(i int, o *rootcardtest.Options)
	answer func(i int, c *software.CardSecrets)
	files  map[string]string // written before the plan
}

func cpNew(t *testing.T, o cpOptions) *cpW {
	t.Helper()
	w := &cpW{t: t, cards: map[string]*rootcardtest.Card{}, plugged: map[string]bool{"101": true}, given: map[string][][]byte{},
		pins: map[string]string{"101": cpPINA, "202": cpPINB}, on: map[string]func(){},
		hand: map[string]string{cbAnswerA: caHand, cbAnswerB: caHand},
		pass: map[string]string{"root-a": cpPassA, "root-b": cpPassB}}
	w.ctx, w.cancel = context.WithCancel(context.Background())
	t.Cleanup(w.cancel)
	answers := map[string]string{}
	for i, serial := range []string{"101", "202"} {
		puk, err := software.GeneratePUK(nil)
		if err != nil {
			t.Fatal(err)
		}
		w.puks[i] = string(puk)
		card := []string{"root-a", "root-b"}[i]
		content := &software.CardSecrets{Card: card, Serial: serial, Generation: 1, Ceremony: "20260101T000000Z-apply", Secrets: []software.CardSecret{
			software.NewCardSecret("piv", "puk", []byte(w.puks[i])), software.NewCardSecret("piv", "management-key", []byte(cpKeys[i]))}}
		if o.answer != nil {
			o.answer(i, content)
		}
		data, err := software.SealCardSecrets([]byte(caHand), content)
		if err != nil {
			t.Fatal(err)
		}
		answers[[]string{cbAnswerA, cbAnswerB}[i]] = string(data)
	}
	w.dir = cbNew(t, true, func(m map[string]string) {
		for p, text := range answers {
			m[p] = text
		}
		for p, text := range o.files {
			m[p] = text
		}
	})
	w.plan, _ = cbPlan(t, w.dir)
	for i, serial := range []string{"101", "202"} {
		key, err := hex.DecodeString(cpKeys[i])
		if err != nil {
			t.Fatal(err)
		}
		n, _ := strconv.ParseUint(serial, 10, 32)
		co := rootcardtest.Options{Serial: uint32(n), Row: 3, PIN: w.pins[serial], PUK: w.puks[i], ManagementKey: key, ManagementKeyTouch: true}
		if o.card != nil {
			o.card(i, &co)
		}
		w.cards[serial] = rootcardtest.New(t, co)
	}
	w.fsys = pfOpen(t, w.dir)
	return w
}

func (w *cpW) hook(name, serial string) {
	if f := w.on[name+" "+serial]; f != nil {
		f()
	}
}

type cpCard struct {
	*rootcard.Card
	w      *cpW
	serial string
}

func (c cpCard) Look(ctx context.Context) (rootcard.State, error) {
	c.w.hook("look", c.serial)
	st, err := c.Card.Look(ctx)
	if err == nil && c.w.look != nil {
		c.w.look(c.serial, &st)
	}
	c.w.hook("looked", c.serial)
	return st, err
}

func (c cpCard) ProveManagementKey(ctx context.Context, key []byte) error {
	c.w.log = append(c.w.log, "key "+c.serial)
	c.w.hook("key", c.serial)
	c.w.given[c.serial] = append(c.w.given[c.serial], key)
	err := c.Card.ProveManagementKey(ctx, key)
	c.w.hook("keyed", c.serial)
	return err
}

func (c cpCard) ProvePUK(ctx context.Context, puk []byte) (rootcard.PUKState, error) {
	c.w.log = append(c.w.log, "puk "+c.serial)
	return c.Card.ProvePUK(ctx, puk)
}

func (c cpCard) Unlock(ctx context.Context, pin []byte) error {
	c.w.log = append(c.w.log, "pin "+c.serial)
	c.w.given[c.serial] = append(c.w.given[c.serial], pin)
	return c.Card.Unlock(ctx, pin)
}

func (w *cpW) open(job rootcard.Job, serial uint32) (cpCard, error) {
	s := strconv.FormatUint(uint64(serial), 10)
	if !w.plugged[s] {
		return cpCard{}, rootcard.ErrNoCard
	}
	c, err := rootcard.Open(context.Background(), w.cards[s].Options(job))
	if err != nil {
		return cpCard{}, err
	}
	w.t.Cleanup(func() { _ = c.Close() })
	return cpCard{Card: c, w: w, serial: s}, nil
}

func (w *cpW) input() ceremony.CompanyPrepIn {
	return ceremony.CompanyPrepIn{
		Prompts: w,
		Management: func(_ context.Context, serial openpgpapp.Serial) (ceremony.ManagementSession, error) {
			s := strconv.FormatUint(uint64(serial), 10)
			if w.failSearch != nil {
				return nil, w.failSearch
			}
			if !w.plugged[s] {
				if w.unread != "" {
					return nil, &ceremony.CardUnreadPortsError{Ports: w.unread, Err: &ceremony.BackendError{Msg: "not found"}}
				}
				return nil, openpgpapp.ErrWrongSerial
			}
			apps := mgmtapp.AppPIV
			if w.otp == s {
				apps |= mgmtapp.AppOTP
			}
			return rrSession{o: &rrOTP{}, info: mgmtapp.Info{Serial: serial, USB: mgmtapp.Interface{Enabled: apps}}}, nil
		},
		Open: func(_ context.Context, serial uint32, row int) (ceremony.RootCard, error) {
			w.hook("open", strconv.FormatUint(uint64(serial), 10))
			c, err := w.open(rootcard.JobAdopt, serial)
			if err != nil || row != w.rowOf(serial) {
				return nil, errors.Join(err, errors.New("test"))
			}
			return c, nil
		},
		Sign: func(_ context.Context, serial uint32, row int) (ceremony.MainKeySignCard, error) {
			w.hook("sign", strconv.FormatUint(uint64(serial), 10))
			c, err := w.open(rootcard.JobSign, serial)
			if err != nil || row != w.rowOf(serial) {
				return nil, errors.Join(err, errors.New("test"))
			}
			return c, nil
		},
	}
}

func (w *cpW) HandOverPassphrase(_ context.Context, path string, _ bool) ([]byte, error) {
	w.log = append(w.log, "hand "+path)
	return []byte(w.hand[path]), nil
}

func (w *cpW) NewPassphrase(_ context.Context, card string) ([]byte, error) {
	w.log = append(w.log, "new "+card)
	return []byte(w.pass[card]), nil
}

func (w *cpW) SoftwarePassphrase(context.Context) ([]byte, error) {
	w.log = append(w.log, "new software")
	if w.software != nil {
		return w.software()
	}
	return []byte(cpPassS), nil
}

func (w *cpW) TakenPassphrase(context.Context) ([]byte, error) {
	w.log = append(w.log, "ask software")
	if w.taken != nil {
		return w.taken()
	}
	return []byte(cpPassS), nil
}

func (w *cpW) PIN(_ context.Context, card, serial string) ([]byte, error) {
	w.log = append(w.log, "ask-pin "+card)
	return []byte(w.pins[serial]), nil
}

func (w *cpW) SwapCard(_ context.Context, ask ceremony.CompanySwap) error {
	w.swaps = append(w.swaps, ask)
	if w.swapDoes != nil {
		return w.swapDoes(ask)
	}
	w.plugged = map[string]bool{ask.Serial: true}
	return nil
}

func (w *cpW) start(fsys fsx.FS) (*ceremony.CompanyPrep, error) {
	w.t.Helper()
	if fsys == nil {
		fsys = w.fsys
	}
	writer := &fsx.Writer{FS: fsys}
	w.t.Cleanup(func() { _ = writer.Close() })
	var out bytes.Buffer
	p, err := ceremony.NewCompanyPrep(w.ctx, writer, ceremony.NewConsole(&w.console, &out), w.plan, w.input())
	if err == nil {
		w.t.Cleanup(p.Release)
	}
	return p, err
}

// run is the whole start: answers, card A, card B.
func (w *cpW) run(fsys fsx.FS) (*ceremony.CompanyPrep, error) {
	w.t.Helper()
	p, err := w.start(fsys)
	if err != nil {
		return p, err
	}
	for _, step := range []func() error{p.OpenAnswers, func() error { return p.Prepare(0) }, func() error { return p.Prepare(1) }} {
		if err := step(); err != nil {
			return p, err
		}
	}
	return p, nil
}

// sent are the secrets that were given to a card, in order.
func (w *cpW) sent() (out []string) {
	for _, l := range w.log {
		if what, _, _ := strings.Cut(l, " "); what == "key" || what == "puk" || what == "pin" {
			out = append(out, l)
		}
	}
	return out
}

func (w *cpW) noSecret(err error) {
	w.t.Helper()
	text := w.console.String()
	if err != nil {
		text += err.Error()
	}
	for _, s := range []string{caHand, cpPassA, cpPassB, cpPassS, cpPINA, cpPINB, w.puks[0], w.puks[1], cpKeys[0], cpKeys[1]} {
		if strings.Contains(text, s) {
			w.t.Errorf("a secret is shown: %q", text)
		}
	}
}

var cpAll = []string{"key 101", "puk 101", "pin 101", "key 202", "puk 202", "pin 202"}

func cpSealedFiles(t *testing.T, dir string) []string {
	t.Helper()
	all, err := filepath.Glob(filepath.Join(dir, "sealed", "cards", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func TestCompanyPrepProvesBothCardsAndSealsBoth(t *testing.T) {
	for name, both := range map[string]bool{"one reader and a swap": false, "both plugged in": true} {
		t.Run(name, func(t *testing.T) {
			w := cpNew(t, cpOptions{})
			if both {
				w.plugged["202"] = true
			}
			before := tree(t, w.dir)
			p, err := w.run(nil)
			if err != nil {
				t.Fatal(err)
			}
			sameTree(t, "before the sealing", before, tree(t, w.dir))
			if got := w.sent(); !slices.Equal(got, cpAll) {
				t.Errorf("sent %q", got)
			}
			// one proof of the management key is two commands and one touch; one PUK is one change of the PUK to itself
			for serial, card := range w.cards {
				if auth, puk := card.Received(rootcardtest.Authenticate), card.Received(rootcardtest.ChangeReference); auth != 2 || puk != 1 {
					t.Errorf("card %s: %d commands of authentication and %d of the PUK", serial, auth, puk)
				}
			}
			want := []ceremony.CompanySwap{{Card: "root-b", Serial: "202", HeldCard: "root-a", HeldSerial: "101"}}
			if both {
				want = nil
			}
			if !slices.Equal(w.swaps, want) {
				t.Errorf("swaps %+v", w.swaps)
			}
			if p.Snapshot(0) != 20 || p.Snapshot(1) != 20 {
				t.Errorf("a snapshot of %d and %d slots", p.Snapshot(0), p.Snapshot(1))
			}
			refs, step, err := p.Seal()
			if err != nil || step != "" || len(refs) != 2 {
				t.Fatalf("%v %q %v", refs, step, err)
			}
			for i, card := range []string{"root-a", "root-b"} {
				data, err := os.ReadFile(filepath.Join(w.dir, filepath.FromSlash(refs[i].Path)))
				if err != nil || files.Digest(data) != refs[i].SHA256 || !strings.HasPrefix(refs[i].Path, "sealed/cards/"+card+"-") {
					t.Fatalf("%v %v", refs[i], err)
				}
				if info, err := os.Stat(filepath.Join(w.dir, filepath.FromSlash(refs[i].Path))); err != nil || info.Mode().Perm() != 0o600 {
					t.Errorf("%v %v", info, err)
				}
				c, err := software.OpenPIVCardSecrets([]byte(w.pass[card]), data, software.SecretsOfCard(card, []string{"101", "202"}[i], 1))
				if err != nil {
					t.Fatal(err)
				}
				puk, _ := c.Secret("piv", "puk")
				key, _ := c.Secret("piv", "management-key")
				if c.Ceremony != w.plan.Name || string(puk) != w.puks[i] || string(key) != cpKeys[i] {
					t.Errorf("the file of %s holds other content", card)
				}
			}
			if more, _, err := p.Seal(); err == nil || len(more) != 0 || len(cpSealedFiles(t, w.dir)) != 2 {
				t.Errorf("a second sealing: %v %v", more, err)
			}
			held := p.Secrets()
			p.Release()
			for _, s := range held {
				if len(bytes.Trim(s, "\x00")) != 0 {
					t.Errorf("a secret was not wiped: %q", s)
				}
			}
			w.noSecret(nil)
		})
	}
}

// wiped says that every slice that a card of one of the serials got is zero now.
func (w *cpW) wiped(serials ...string) {
	w.t.Helper()
	for _, serial := range serials {
		for n, s := range w.given[serial] {
			if len(bytes.Trim(s, "\x00")) != 0 {
				w.t.Errorf("the secret %d that the card %s got was not wiped", n, serial)
			}
		}
	}
}

// cpRefuses runs the start, which must be refused with the words, after nothing but what is listed was sent, with no sealed file.
func cpRefuses(t *testing.T, w *cpW, sent []string, words ...string) {
	t.Helper()
	before := tree(t, w.dir)
	p, err := w.run(nil)
	if err == nil {
		t.Fatal("not refused")
	}
	// the card that was proven keeps its secrets until the release, the card that was refused does not
	for i, serial := range []string{"101", "202"} {
		if p != nil && p.Snapshot(i) == 0 {
			w.wiped(serial)
		}
	}
	// a plan that is refused at once has no start
	if p != nil {
		p.Release()
	}
	w.wiped("101", "202")
	for _, word := range words {
		if !strings.Contains(err.Error(), word) {
			t.Errorf("no %q in %q", word, err.Error())
		}
	}
	if got := w.sent(); !slices.Equal(got, sent) {
		t.Errorf("sent %q, want %q", got, sent)
	}
	sameTree(t, "a refusal", before, tree(t, w.dir))
	w.noSecret(err)
}

func TestCompanyPrepRefusesACardBeforeASecretIsSent(t *testing.T) {
	slot := func(serial, name string, change func(*rootcard.SlotState)) func(w *cpW) {
		return func(w *cpW) {
			w.look = func(s string, st *rootcard.State) {
				if s != serial {
					return
				}
				i := slices.IndexFunc(st.Slots, func(x rootcard.SlotState) bool { return x.Slot == name })
				change(&st.Slots[i])
			}
		}
	}
	state := func(change func(*rootcard.State)) func(w *cpW) {
		return func(w *cpW) { w.look = func(_ string, st *rootcard.State) { change(st) } }
	}
	slots := files.RootCardSlots(3)
	hasKey := func(x *rootcard.SlotState) { x.Key, x.SPKI = rootcard.Yes, []byte("a key") }
	for name, c := range map[string]struct {
		change func(w *cpW)
		words  string
	}{
		"OTP on":                  {func(w *cpW) { w.otp = "101" }, "(OTP)"},
		"old firmware":            {state(func(s *rootcard.State) { s.Firmware = "5.6.9" }), "is older than 5.7.4"},
		"no firmware":             {state(func(s *rootcard.State) { s.Firmware = "" }), "is older than"},
		"another card":            {state(func(s *rootcard.State) { s.Serial = 999 }), "is not the card of the plan"},
		"PIN tries":               {state(func(s *rootcard.State) { s.PIN.TriesLeft = 2 }), "3 tries of its PIN"},
		"PIN tries not said":      {state(func(s *rootcard.State) { s.PIN.TriesLeft = -1 }), "3 tries of its PIN"},
		"PUK tries":               {state(func(s *rootcard.State) { s.PUK.TriesLeft = 2 }), "3 tries of its PUK"},
		"factory PIN":             {state(func(s *rootcard.State) { s.PIN.Factory = rootcard.NotReported }), "factory PIN"},
		"factory PUK":             {state(func(s *rootcard.State) { s.PUK.Factory = rootcard.Yes }), "factory PUK or management key"},
		"factory management key":  {state(func(s *rootcard.State) { s.ManagementKeyFactory = rootcard.Yes }), "factory PUK or management key"},
		"a key in the X.509 slot": {slot("101", slots[0], hasKey), "is not empty"},
		"a key in the OpenPGP":    {slot("101", slots[1], hasKey), "is not empty"},
		"a key in the SSH slot":   {slot("101", slots[2], hasKey), "is not empty"},
		"a key in the recovery":   {slot("101", slots[3], hasKey), "is not empty"},
		"a slot not said":         {slot("101", slots[0], func(x *rootcard.SlotState) { x.Key = rootcard.NotReported }), "is not empty"},
		"another certificate":     {slot("101", slots[0], func(x *rootcard.SlotState) { x.Certificate = rootcard.OtherCertificate }), "holds a certificate"},
		"a placeholder of SSH":    {slot("101", slots[2], func(x *rootcard.SlotState) { x.Certificate = rootcard.Placeholder }), "holds a certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			w := cpNew(t, cpOptions{})
			c.change(w)
			cpRefuses(t, w, nil, c.words)
		})
	}
}

func TestCompanyPrepTakesAPlaceholderAndOnlyThePlannedHalfBornKey(t *testing.T) {
	slots := files.RootCardSlots(3)
	for name, c := range map[string]struct {
		half  *files.CompanyHalfBorn
		slot  string
		state rootcard.SlotState
		taken bool
	}{
		"a placeholder": {nil, slots[0], rootcard.SlotState{Slot: slots[0], Key: rootcard.No, Certificate: rootcard.Placeholder}, true},
		"a half-born key": {&files.CompanyHalfBorn{X509Root: &files.HalfBornKey{}}, slots[0],
			rootcard.SlotState{Slot: slots[0], Key: rootcard.Yes, SPKI: []byte("k")}, true},
		"a half-born key that is another": {&files.CompanyHalfBorn{X509Root: &files.HalfBornKey{PublicKeySHA256: strings.Repeat("a", 64)}}, slots[0],
			rootcard.SlotState{Slot: slots[0], Key: rootcard.Yes, SPKI: []byte("k")}, false},
		"a half-born key of another slot": {&files.CompanyHalfBorn{OpenPGPPrimary: &files.HalfBornKey{}}, slots[0],
			rootcard.SlotState{Slot: slots[0], Key: rootcard.Yes, SPKI: []byte("k")}, false},
		"a half-born key whose digest matches": {&files.CompanyHalfBorn{X509Root: &files.HalfBornKey{PublicKeySHA256: files.Digest([]byte("k"))}},
			slots[0], rootcard.SlotState{Slot: slots[0], Key: rootcard.Yes, SPKI: []byte("k")}, true},
		"a half-born key without a public key": {&files.CompanyHalfBorn{X509Root: &files.HalfBornKey{}}, slots[0],
			rootcard.SlotState{Slot: slots[0], Key: rootcard.Yes}, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := cpNew(t, cpOptions{})
			w.plan.CompanyBirth.Keys[0].HalfBorn = c.half
			w.look = func(serial string, st *rootcard.State) {
				if serial == "101" {
					i := slices.IndexFunc(st.Slots, func(x rootcard.SlotState) bool { return x.Slot == c.slot })
					st.Slots[i] = c.state
				}
			}
			_, err := w.run(nil)
			if (err == nil) != c.taken {
				t.Errorf("%v", err)
			}
		})
	}
}

// Every member of the needs of a card of the plan is held to: a value that nothing satisfies is refused before a secret is sent. A new member of
// files.CompanyKeyNeeds fails this test until the run checks it.
func TestCompanyPrepHoldsEveryMemberOfTheNeeds(t *testing.T) {
	typ := reflect.TypeFor[files.CompanyKeyNeeds]()
	for i := range typ.NumField() {
		t.Run(typ.Field(i).Name, func(t *testing.T) {
			w := cpNew(t, cpOptions{})
			v := reflect.ValueOf(&w.plan.CompanyBirth.Keys[0].Needs).Elem().Field(i)
			switch {
			case v.Kind() == reflect.Int64:
				v.SetInt(99)
			case typ.Field(i).Name == "Firmware":
				v.SetString("99.0.0")
			default:
				v.SetString("something else")
			}
			cpRefuses(t, w, nil)
		})
	}
}

func TestCompanyPrepStopsAtASecretThatTheCardDoesNotTake(t *testing.T) {
	for name, c := range map[string]struct {
		o     cpOptions
		set   func(w *cpW)
		sent  []string
		words []string
	}{
		"the management key": {cpOptions{card: func(_ int, o *rootcardtest.Options) { o.ManagementKey = bytes.Repeat([]byte{7, 9, 11, 13}, 6) }},
			nil, []string{"key 101"}, []string{"does not have the management key", "no try of a counter"}},
		"no touch": {cpOptions{}, func(w *cpW) { w.on["key 101"] = w.cards["101"].NoTouch }, []string{"key 101"},
			[]string{"not touched in time, or it does not have the management key of the answer"}},
		"the PUK": {cpOptions{card: func(_ int, o *rootcardtest.Options) { o.PUK = "87654321" }}, nil, []string{"key 101", "puk 101"},
			[]string{"did not take the PUK", "one try of the PUK was used", "tries of its PUK left: 2", "gives the tries back"}},
		"the PIN": {cpOptions{}, func(w *cpW) { w.pins["101"] = "55555555" }, []string{"key 101", "puk 101", "pin 101"},
			[]string{"did not take the PIN", "one try of the PIN was used", "gives the tries back"}},
		"the factory PIN": {cpOptions{}, func(w *cpW) { w.pins["101"] = "123456" }, []string{"key 101", "puk 101", "pin 101"},
			[]string{"the factory PIN was typed"}},
		"the PIN of the second card": {cpOptions{}, func(w *cpW) { w.pins["202"] = "55555555" }, cpAll, []string{"root-b", "did not take the PIN"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := cpNew(t, c.o)
			if c.set != nil {
				c.set(w)
			}
			cpRefuses(t, w, c.sent, c.words...)
		})
	}
}

func TestCompanyPrepLooksAtTheContextBeforeEverySecret(t *testing.T) {
	for name, c := range map[string]struct {
		at   string
		sent []string
	}{
		"before the look":           {"look 101", nil},
		"before the management key": {"looked 101", nil},
		"before the PUK":            {"keyed 101", []string{"key 101"}},
		"before the PIN":            {"sign 101", []string{"key 101", "puk 101"}},
		"before the second card":    {"open 202", []string{"key 101", "puk 101", "pin 101"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := cpNew(t, cpOptions{})
			w.on[c.at] = w.cancel
			cpRefuses(t, w, c.sent, context.Canceled.Error())
		})
	}
}

func TestCompanyPrepAsksForTheCardThatIsMissing(t *testing.T) {
	sentA := []string{"key 101", "puk 101", "pin 101"}
	t.Run("the swap is not done", func(t *testing.T) {
		w := cpNew(t, cpOptions{})
		w.swapDoes = func(ceremony.CompanySwap) error { return nil }
		cpRefuses(t, w, sentA, "the root card root-b, serial 202, was not found", "the root card root-a, serial 101, is there",
			"no key was made or deleted on a root card")
		if len(w.swaps) != 3 {
			t.Errorf("%d swaps", len(w.swaps))
		}
	})
	t.Run("no card", func(t *testing.T) {
		w := cpNew(t, cpOptions{})
		w.plugged = map[string]bool{}
		w.swapDoes = func(ceremony.CompanySwap) error { return nil }
		cpRefuses(t, w, nil, "root-a, serial 101, was not found: no root card of this birth was found")
	})
	t.Run("the second card only at the start", func(t *testing.T) {
		w := cpNew(t, cpOptions{})
		w.plugged = map[string]bool{"202": true}
		if _, err := w.run(nil); err != nil {
			t.Fatal(err)
		}
		want := []ceremony.CompanySwap{{Card: "root-a", Serial: "101", HeldCard: "root-b", HeldSerial: "202"},
			{Card: "root-b", Serial: "202", HeldCard: "root-a", HeldSerial: "101"}}
		if !slices.Equal(w.swaps, want) {
			t.Errorf("%+v", w.swaps)
		}
	})
	t.Run("the question fails", func(t *testing.T) {
		w := cpNew(t, cpOptions{})
		w.swapDoes = func(ceremony.CompanySwap) error { return context.Canceled }
		cpRefuses(t, w, sentA, context.Canceled.Error())
	})
}

func TestCompanyPrepAsksForASwapWhenAPortCannotBeRead(t *testing.T) {
	w := cpNew(t, cpOptions{})
	w.unread = "USB port 1-3: another program may hold the card there"
	if _, err := w.run(nil); err != nil {
		t.Fatal(err)
	}
	if len(w.swaps) != 1 || !strings.Contains(w.console.String(), "not every port could be read. "+w.unread) {
		t.Errorf("%+v %q", w.swaps, w.console.String())
	}
}

func TestCompanyPrepRefusesAfterTheAttemptWithoutTheWordsOfBefore(t *testing.T) {
	broken := errors.New("test: the device gave no answer")
	for name, set := range map[string]func(w *cpW){
		"not found": func(w *cpW) { w.swapDoes = func(ceremony.CompanySwap) error { return nil } },
		"a port not read": func(w *cpW) {
			w.unread, w.swapDoes = "USB port 1-3: busy", func(ceremony.CompanySwap) error { return nil }
		},
		"the question":  func(w *cpW) { w.swapDoes = func(ceremony.CompanySwap) error { return broken } },
		"another error": func(w *cpW) { w.failSearch = broken },
	} {
		for _, after := range []bool{false, true} {
			t.Run(name+" "+strconv.FormatBool(after), func(t *testing.T) {
				w := cpNew(t, cpOptions{})
				set(w)
				p, err := w.start(nil)
				if err != nil {
					t.Fatal(err)
				}
				err = p.Bring(1, after)
				if err == nil {
					t.Fatal("not refused")
				}
				old := false
				for _, words := range []string{"no key was made", "nothing was written", "run apply again"} {
					old = old || strings.Contains(err.Error(), words)
				}
				// the words of an entry that failed are those of the entry, before the attempt
				if after && old || !after && name != "the question" && !old {
					t.Errorf("%q", err.Error())
				}
				if name == "a port not read" && !strings.Contains(err.Error(), "USB port 1-3") {
					t.Errorf("%q", err.Error())
				}
			})
		}
	}
}

func TestCompanyPrepProvesACardOnce(t *testing.T) {
	w := cpNew(t, cpOptions{})
	p, err := w.run(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Prepare(0); err == nil || !strings.Contains(err.Error(), "is proven already") || !slices.Equal(w.sent(), cpAll) {
		t.Errorf("%v %q", err, w.sent())
	}
}

func TestCompanyPrepStopsBetweenTheTwoSealedFiles(t *testing.T) {
	w := cpNew(t, cpOptions{})
	st := &qsFSState{onAny: func(kind, desc string) {
		if kind == "read" && strings.Contains(desc, "sealed/cards/root-a-") {
			w.cancel()
		}
	}}
	p, err := w.run(&qsFS{in: w.fsys, st: st})
	if err != nil {
		t.Fatal(err)
	}
	refs, step, err := p.Seal()
	if !errors.Is(err, context.Canceled) || step != ceremony.StepSeal || len(refs) != 1 || len(p.Stands()) != 1 || !p.Stands()[refs[0]] {
		t.Errorf("%v %q %v %v", refs, step, err, p.Stands())
	}
}

func TestCompanyPrepSaysThatASealedFileIsNotTheOneSealed(t *testing.T) {
	w := cpNew(t, cpOptions{})
	st := &qsFSState{flip: "sealed/cards/root-a-", flipAt: 1}
	p, err := w.run(&qsFS{in: w.fsys, st: st})
	if err != nil {
		t.Fatal(err)
	}
	st.arm()
	refs, step, err := p.Seal()
	if err == nil || step != ceremony.StepReadBack || len(refs) != 0 || len(p.Misnamed()) != 1 || !p.Stands()[p.Misnamed()[0]] {
		t.Errorf("%v %q %v %v", refs, step, err, p.Misnamed())
	}
}

func TestCompanyPrepSaysWhatIsKnownOfAPUKThatWasNotProven(t *testing.T) {
	for name, c := range map[string]struct {
		state rootcard.PUKState
		err   *rootcard.Error
		has   string
		not   []string
	}{
		"refused": {rootcard.PUKRefused, &rootcard.Error{TryMayBeSpent: true, TriesLeft: 2}, "one try of the PUK was used", nil},
		"unknown": {rootcard.PUKUnknown, &rootcard.Error{TryMayBeSpent: true, TriesLeft: -1}, "a try of the PUK may have been used",
			[]string{"was used; the", "did not take", "new answer"}},
	} {
		t.Run(name, func(t *testing.T) {
			said := ceremony.CompanyPUKRefusal("root-a", "12345678", "the answer", "ask for a new answer", c.state, c.err).Error()
			if !strings.Contains(said, c.has) || slices.ContainsFunc(c.not, func(x string) bool { return strings.Contains(said, x) }) {
				t.Errorf("%q", said)
			}
		})
	}
}

func TestCompanyPrepHoldsEachAnswerToThePlanAndTheRequest(t *testing.T) {
	change := func(f func(c *software.CardSecrets)) cpOptions {
		return cpOptions{answer: func(i int, c *software.CardSecrets) {
			if i == 1 {
				f(c)
			}
		}}
	}
	for name, c := range map[string]struct {
		o     cpOptions
		after func(w *cpW)
		words string
	}{
		"another serial":     {change(func(c *software.CardSecrets) { c.Serial = "303" }), nil, "secrets of another card"},
		"another card file":  {change(func(c *software.CardSecrets) { c.Card = "root-c" }), nil, "not made for this card file and generation"},
		"another generation": {change(func(c *software.CardSecrets) { c.Generation = 2 }), nil, "not made for this card file and generation"},
		"a wrong passphrase": {cpOptions{}, func(w *cpW) { w.hand[cbAnswerB] = cpPassA }, "did not open"},
		"the answer changed": {cpOptions{}, func(w *cpW) { cbWrite(w.t, w.dir, cbAnswerB, "other") }, "is not the file that the plan was made with"},
		"the answer gone": {cpOptions{}, func(w *cpW) { _ = os.Remove(filepath.Join(w.dir, filepath.FromSlash(cbAnswerB))) },
			"is not in the bundle"},
		"the request changed": {cpOptions{}, func(w *cpW) { cbWrite(w.t, w.dir, cbRequestB, "{}") }, "is not the file that the plan was made with"},
	} {
		t.Run(name, func(t *testing.T) {
			w := cpNew(t, c.o)
			if c.after != nil {
				c.after(w)
			}
			cpRefuses(t, w, nil, c.words)
		})
	}
}

func TestCompanyPrepRefusesAHandOverPassphraseForTheSealedFile(t *testing.T) {
	for name, card := range map[string]string{"the first": "root-a", "the second": "root-b"} {
		t.Run(name, func(t *testing.T) {
			w := cpNew(t, cpOptions{})
			w.pass[card] = caHand
			cpRefuses(t, w, nil, "hand-over passphrase")
		})
	}
	t.Run("one new passphrase for both cards", func(t *testing.T) {
		w := cpNew(t, cpOptions{})
		w.pass["root-b"] = cpPassA
		if _, err := w.run(nil); err != nil {
			t.Fatal(err)
		}
	})
}

// The passphrase of the pair in software opens nothing else of the run. Another one is asked for, and the words name no
// secret.
func TestCompanyPrepRefusesAnotherPassphraseOfTheRunForThePairInSoftware(t *testing.T) {
	for name, taken := range map[string]string{"the hand-over one": caHand, "the first sealed one": cpPassA, "the second sealed one": cpPassB} {
		t.Run(name, func(t *testing.T) {
			w := cpNew(t, cpOptions{})
			asked := 0
			w.software = func() ([]byte, error) {
				if asked++; asked == 1 {
					return []byte(taken), nil
				}
				return []byte(cpPassS), nil
			}
			if _, err := w.run(nil); err != nil {
				t.Fatal(err)
			}
			if asked != 2 || !strings.Contains(w.console.String(), "it is another passphrase of this run; 2 tries left") {
				t.Errorf("asked %d times: %s", asked, w.console.String())
			}
			w.noSecret(nil)
		})
	}
	t.Run("never another one", func(t *testing.T) {
		w := cpNew(t, cpOptions{})
		w.software = func() ([]byte, error) { return []byte(cpPassA), nil }
		cpRefuses(t, w, nil, "no passphrase was taken for the pair in software")
	})
}

func TestCompanyPrepSealsNothingBeforeBothCardsAreProven(t *testing.T) {
	w := cpNew(t, cpOptions{})
	p, err := w.start(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.OpenAnswers(); err != nil {
		t.Fatal(err)
	}
	if err := p.Prepare(0); err != nil {
		t.Fatal(err)
	}
	if refs, _, err := p.Seal(); err == nil || len(refs) != 0 || len(cpSealedFiles(t, w.dir)) != 0 {
		t.Errorf("%v %v", refs, err)
	}
}

func TestCompanyPrepStopAtEveryWriteOfTheSealing(t *testing.T) {
	var stops int
	for n := 1; ; n++ {
		w := cpNew(t, cpOptions{})
		st := &qsFSState{kind: "write", at: n, err: errors.New("test: the disk is gone")}
		p, err := w.run(&qsFS{in: w.fsys, st: st})
		if err != nil {
			t.Fatal(err)
		}
		refs, step, err := p.Seal()
		if st.fired == "" {
			if err != nil || len(refs) != 2 {
				t.Fatalf("%v %v", refs, err)
			}
			break
		}
		stops++
		if err == nil || step == "" || len(refs) == 2 {
			t.Fatalf("write %d (%s): %v %q %v", n, st.fired, refs, step, err)
		}
		stands := p.Stands()
		for ref, known := range stands {
			data, readErr := os.ReadFile(filepath.Join(w.dir, filepath.FromSlash(ref.Path)))
			if known && (readErr != nil || files.Digest(data) != ref.SHA256) {
				t.Errorf("write %d (%s): %s is said to stand: %v", n, st.fired, ref.Path, readErr)
			}
		}
		for _, ref := range refs {
			if !stands[ref] {
				t.Errorf("write %d: %s is returned and not listed", n, ref.Path)
			}
		}
		for _, f := range cpSealedFiles(t, w.dir) {
			rel, _ := filepath.Rel(w.dir, f)
			if fsx.HasTempPrefix(filepath.Base(f)) {
				continue
			}
			listed := false
			for ref := range stands {
				listed = listed || ref.Path == filepath.ToSlash(rel)
			}
			if !listed {
				t.Errorf("write %d (%s): %s stands and is not listed", n, st.fired, rel)
			}
		}
		w.noSecret(err)
	}
	if stops < 8 {
		t.Errorf("only %d stops", stops)
	}
}

func TestCompanyBirthShowsTheDigestOfEachRequest(t *testing.T) {
	dir := cbNew(t, false, nil)
	out := cbApply(t, dir)
	for _, path := range []string{cbRequestA, cbRequestB} {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(path)))
		if err != nil || !strings.Contains(out.stdout, "its SHA-256 digest is "+files.Digest(data)+": compare it with the person who answers it") {
			t.Errorf("%v %q", err, out.stdout)
		}
	}
}
