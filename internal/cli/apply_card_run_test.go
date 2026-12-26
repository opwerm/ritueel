//go:build linux

package cli

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// A ceremony in which a card makes a key, through the command. The card is the model of package openpgpcardtest behind ports and an opener of the test:
// no device is listed or opened. The names start with cr.

const (
	crSerial   = "87654321"
	crPort     = "1-2"
	crUserPIN  = "zq7xw4"
	crAdminPIN = "vk3jhn9p"
)

// crCard is the model card at the ports of a test, with a made-up maker whose attestations stand in place of the model's own, which chain to no maker.
type crCard struct {
	t     testing.TB
	model *openpgpcardtest.Card
	maker *attesttest.Maker
	ports []string
	busy  bool
	// lists and opens count the calls of the two ways to a card.
	lists, opens int
	created      map[openpgpcardtest.Slot]time.Time
	touch        map[openpgpcardtest.Slot]byte
	// pin is the Admin PIN that the card was made with, and sealed the one of the sealed file of the set-up.
	pin, sealed string
	// number is the serial that the attestations of the card name; 0 is that of crSerial.
	number int64
}

func crNewCard(t *testing.T, now time.Time, o openpgpcardtest.Options) *crCard {
	t.Helper()
	if o.Serial == "" {
		o.Serial = crSerial
	}
	if o.UserPIN == "" {
		o.UserPIN = crUserPIN
	}
	if o.AdminPIN == "" {
		o.AdminPIN = crAdminPIN
	}
	o.Touch = func() (time.Duration, bool) { return time.Second, true }
	return &crCard{
		t: t, model: openpgpcardtest.New(o), maker: useMadeUpMaker(t, now), ports: []string{crPort},
		created: map[openpgpcardtest.Slot]time.Time{}, touch: map[openpgpcardtest.Slot]byte{}, pin: o.AdminPIN,
	}
}

func (k *crCard) env(e *Env) {
	e.CardPorts = func() ([]string, error) {
		k.lists++
		return slices.Clone(k.ports), nil
	}
	e.CardOpener = func(c usbreader.Choice, o openpgpapp.Options) (*openpgpapp.Session, error) {
		k.opens++
		if k.busy {
			return nil, fmt.Errorf("%w: claim interface 2", usbreader.ErrBusy)
		}
		serial, err := openpgpapp.ParseSerial(c.Serial)
		if err != nil {
			return nil, err
		}
		return openpgpapp.Open(&crWire{Transport: k.model.Transport(), k: k}, serial, o)
	}
}

// verifies counts the PINs that reached the card.
func (k *crCard) verifies() int {
	n := 0
	for _, c := range k.model.Log() {
		if c.INS == 0x20 && c.Lc > 0 {
			n++
		}
	}
	return n
}

// crWire is the reader of the card. It notes the creation time and the touch setting that are written, and answers a read of an attestation with the
// certificates of the made-up maker.
type crWire struct {
	openpgpapp.Transport
	k          *crCard
	occurrence byte
	token      []byte
	// pending is what is left of a certificate that was too long for one answer.
	pending []byte
}

// next answers with the next 256 bytes of a certificate, and says with 61xx that more is left.
func (w *crWire) next() []byte {
	n := min(len(w.pending), 256)
	out := slices.Clone(w.pending[:n])
	w.pending = w.pending[n:]
	if len(w.pending) == 0 {
		return append(out, 0x90, 0x00)
	}
	return append(out, 0x61, byte(min(len(w.pending), 256)))
}

func (w *crWire) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if command[1] == 0xC0 && len(w.pending) > 0 {
		return w.next(), nil
	}
	w.pending = nil
	out, err := w.Transport.Transmit(command, budget)
	// 61xx is an answer whose rest the session would fetch; a certificate that is put in its place is answered whole
	if err != nil || len(out) < 2 || out[len(out)-2] != 0x61 && binary.BigEndian.Uint16(out[len(out)-2:]) != 0x9000 {
		return out, err
	}
	ins, tag := command[1], binary.BigEndian.Uint16(command[2:4])
	var data []byte
	if len(command) > 5 && command[4] != 0 {
		data = command[5 : 5+int(command[4])]
	}
	slots := []openpgpcardtest.Slot{openpgpcardtest.Signature, openpgpcardtest.Decryption, openpgpcardtest.Authentication}
	switch {
	case ins == 0xA5:
		w.occurrence = command[2]
	case ins == 0xDA && tag >= 0xCE && tag <= 0xD0 && len(data) == 4:
		w.k.created[slots[tag-0xCE]] = time.Unix(int64(binary.BigEndian.Uint32(data)), 0).UTC()
	case ins == 0xDA && tag >= 0xD6 && tag <= 0xD8 && len(data) > 0:
		w.k.touch[slots[tag-0xD6]] = data[0]
	case ins == 0xCA && tag == 0x7F21:
		t := w.k.t
		slot, subject := slots[2-int(w.occurrence)], "YubiKey OPGP Attestation SIG"
		if slot == openpgpcardtest.Authentication {
			subject = "YubiKey OPGP Attestation AUT"
		}
		public := w.k.model.PublicKey(slot)
		fields := attesttest.CardFieldsOf(t, attesttest.SubkeyFile(t, public, w.k.created[slot]))
		// the number of crSerial
		fields = fields.With(attesttest.CardSerial, attesttest.Integer(t, cmp.Or(w.k.number, 87654321)))
		if touch := w.k.touch[slot]; touch != 1 {
			fields = fields.With(attesttest.CardTouch, attesttest.Octets(t, touch))
		}
		var leaf []byte
		leaf, w.token = w.k.maker.OpenPGPChain(t, public, attesttest.Slot{Subject: subject, Card: &fields})
		w.pending = leaf
		return w.next(), nil
	case ins == 0xCA && tag == 0x00FC && w.token != nil:
		w.pending = w.token
		return w.next(), nil
	}
	return out, nil
}

// crSetUp is an adopted bundle in which the card day is set up, by one ceremony through the command: a key is made only on such a card. pass is the
// passphrase of the sealed file.
func crSetUp(t *testing.T, pass string) *rcFixture {
	t.Helper()
	return sharedAdopted(t, "cr:setup:"+pass, func(t *testing.T) *rcFixture {
		c, k := stWorld(t, stFactory)
		if r, _, _ := stApply(c, k, nil, pass, pass, ""); r.code != ExitOK {
			t.Fatalf("the set-up: (%d, %q)", int(r.code), r.stderr)
		}
		return &rcFixture{bundle: c.bundle, keys: c.keys, fingerprint: c.fx.fingerprint}
	})
}

// crWorld is an adopted bundle that asks for a signing key on the card, which is set up, and the card. The card takes the user PIN of the test and,
// unless the options name another, the Admin PIN of the sealed file, which the passphrase of the key file opens.
func crWorld(t *testing.T, o openpgpcardtest.Options) (*acCase, *crCard) {
	t.Helper()
	return crWorldSealed(t, adNewPass, o)
}

// crWorldSealed is crWorld with the passphrase of the sealed file.
func crWorldSealed(t *testing.T, pass string, o openpgpcardtest.Options) (*acCase, *crCard) {
	t.Helper()
	c := acNew(t, crSetUp(t, pass))
	c.now = c.now.Add(time.Minute)
	c.put("want/delegations/daily.yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\ncard: day\ntouch: on\n")
	files := stSealed(c)
	if len(files) != 1 {
		t.Fatalf("sealed files: %v", files)
	}
	sealed := stPIN(c, files[0], pass)
	if o.AdminPIN == "" {
		o.AdminPIN = sealed
	}
	k := crNewCard(t, c.now, o)
	k.sealed = sealed
	return c, k
}

// crDo runs the command on the bundle with the card, at a terminal that gives the lines.
func crDo(c *acCase, k *crCard, term *rcTerm, edit func(e *Env), args ...string) result {
	c.t.Helper()
	return adRun(c.t, func(e *Env) {
		e.Now = func() time.Time { return c.now }
		k.env(e)
		if term != nil {
			e.Terminal = term
		}
		if edit != nil {
			edit(e)
		}
	}, append([]string{"--dir", c.bundle}, args...)...)
}

// crPlan makes the plan and returns its path, its digest and its first eight characters.
func crPlan(c *acCase, k *crCard) (path, digest string) {
	c.t.Helper()
	p := crDo(c, k, nil, nil, "--output", "json", "apply", "--plan-only", "--key-dir", c.keys)
	if p.code != ExitOK || strings.Contains(p.stderr, "cannot run") {
		c.t.Fatalf("the plan: (%d, %q)", int(p.code), p.stderr)
	}
	plan := apObject(c.t, p.stdout)["plan"].(map[string]any)
	return plan["path"].(string), plan["sha256"].(string)
}

func crTerm(lines ...string) *rcTerm {
	t := &rcTerm{}
	for _, l := range lines {
		t.lines = append(t.lines, []byte(l))
	}
	return t
}

// crDone holds a ceremony that ran: the history is clean, the certificate is new, the PINs went to the card once each and stand in no output.
func crDone(t *testing.T, c *acCase, k *crCard, r result) {
	t.Helper()
	if r.code != ExitOK {
		t.Fatalf("the run: (%d, %q)", int(r.code), r.stderr)
	}
	if h := c.do("check", "history"); h.code != ExitOK || !strings.HasPrefix(h.stdout, "history: 3 ceremony records, end ") {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	c.cert("2")
	if k.opens != 1 || k.lists != 1 || k.model.PublicKey(openpgpcardtest.Signature) == nil {
		t.Errorf("%d lists, %d openings", k.lists, k.opens)
	}
	for _, sent := range k.model.Log() {
		if sent.INS == 0x20 && sent.Lc > 0 && sent.SW != 0x9000 {
			t.Errorf("the card refused a PIN: %s", sent)
		}
	}
	for _, pin := range []string{crUserPIN, k.pin} {
		if strings.Contains(r.stdout+r.stderr, pin) {
			t.Error("a PIN is in the output")
		}
	}
	adNoSecrets(t, c.bundle, r)
}

func TestACeremonyInWhichACardMakesAKeyRunsDirectThroughTheCommand(t *testing.T) {
	c, k := crWorld(t, openpgpcardtest.Options{})
	twin, other := crWorld(t, openpgpcardtest.Options{})
	_, digest := crPlan(twin, other)
	// the maker of the second card is the one that the verifiers trust now
	k.maker = useMadeUpMaker(t, c.now)
	term := crTerm(crUserPIN)
	// the typed confirmation is read from standard input, the passphrase from a descriptor and the user PIN at the terminal
	r := crDo(c, k, term, func(e *Env) { e.Stdin, e.StdinIsTerminal = strings.NewReader(digest[:8]+"\n"), true },
		"apply", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass), "--card-port", crPort)
	crDone(t, c, k, r)
	if term.asked != 1 {
		t.Errorf("%d entries at the terminal", term.asked)
	}
}

// A sealed file with a passphrase of its own is asked for at the terminal, by its name, before the user PIN.
func TestACeremonyAsksForThePassphraseOfTheSealedFileWhenTheKeyPassphraseDoesNotOpenIt(t *testing.T) {
	c, k := crWorldSealed(t, stPass, openpgpcardtest.Options{})
	path, digest := crPlan(c, k)
	term := crTerm(stPass, crUserPIN)
	r := crDo(c, k, term, nil, "apply", path, "--key-dir", c.keys, "--confirm", digest, "--passphrase-fd", adPipe(t, adNewPass))
	crDone(t, c, k, r)
	if term.asked != 2 || !strings.Contains(term.written, "Passphrase of the sealed file sealed/cards/day-") || strings.Contains(term.written, "Admin PIN") {
		t.Errorf("%d entries at the terminal: %q", term.asked, term.written)
	}
	if strings.Contains(r.stdout+r.stderr, stPass) {
		t.Error("the passphrase is in the output")
	}
}

func TestACeremonyInWhichACardMakesAKeyRunsFromASavedPlanThroughTheCommand(t *testing.T) {
	c, k := crWorld(t, openpgpcardtest.Options{})
	path, digest := crPlan(c, k)
	if k.lists != 0 || k.opens != 0 {
		t.Errorf("the plan reached for a card: %d, %d", k.lists, k.opens)
	}
	term := crTerm(adNewPass, crUserPIN)
	r := crDo(c, k, term, nil, "--output", "json", "apply", path, "--key-dir", c.keys, "--confirm", digest)
	crDone(t, c, k, r)
	if term.asked != 2 {
		t.Errorf("%d entries at the terminal", term.asked)
	}
}

// Each refusal of a card ends with its exit code, its reason and its words, sends no PIN twice and writes nothing.
func TestTheRefusalsOfACardThroughTheCommandWriteNothing(t *testing.T) {
	const notUsed = "ritueel: the card could not be used, and nothing was written: "
	for name, x := range map[string]struct {
		options openpgpcardtest.Options
		change  func(k *crCard)
		pins    []string
		extra   []string
		confirm string
		code    ExitCode
		reason  string
		words   string
		sent    int
		asked   int
	}{
		"card held":    {change: func(k *crCard) { k.busy = true }, code: ExitBackend, reason: "card-held", words: notUsed + "another program holds the card at USB port 1-2"},
		"another card": {options: openpgpcardtest.Options{Serial: "00000009"}, code: ExitRefused, reason: "card-unknown", words: notUsed + "the card at USB port 1-2 is not the card that this ceremony is for"},
		"no card":      {change: func(k *crCard) { k.ports = nil }, code: ExitUsage, words: notUsed + "no card is connected: plug in the day-to-day card and run this command again"},
		"two cards":    {change: func(k *crCard) { k.ports = []string{"1-2", "3-1"} }, code: ExitUsage, words: notUsed + "2 cards are connected, at USB ports 1-2, 3-1; name one with `--card-port PORT`"},
		"unknown port": {extra: []string{"--card-port", "9-9"}, code: ExitUsage, words: notUsed + `no card at USB port "9-9": one card is connected, at USB port 1-2`},
		"wrong PIN":    {pins: []string{"000000x", crUserPIN}, code: ExitBackend, reason: "wrong-pin", words: "ritueel: the card refused the user PIN, and one try of it is spent; it was not sent again; nothing was written", sent: 1, asked: 1},
		"wrong sealed PIN": {options: openpgpcardtest.Options{AdminPIN: "set-with-another-tool"}, code: ExitBackend, reason: "wrong-pin",
			words: "ritueel: the card does not have the Admin PIN of the sealed file sealed/cards/day-", sent: 2, asked: 1},
		"few tries":    {change: func(k *crCard) { k.model.SetTries(1, 0, 3) }, code: ExitBackend, reason: "pin-tries-low", words: "ritueel: the card has too few tries of a PIN left"},
		"factory PIN":  {options: openpgpcardtest.Options{UserPIN: "123456"}, pins: []string{"123456"}, code: ExitBackend, reason: "pin-default", words: "ritueel: a factory PIN is refused: set another one first; nothing was written", asked: 1},
		"old firmware": {options: openpgpcardtest.Options{Firmware: [3]byte{5, 7, 0}}, code: ExitRefused, reason: "firmware-old", words: "ritueel: the firmware of the card is too old"},
		"occupied slot": {change: func(k *crCard) {
			k.model.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{Fingerprint: [20]byte{1}})
		}, code: ExitRefused, reason: "slot-occupied", words: "ritueel: the signature slot of the card holds a key"},
		"fixed touch":      {change: func(k *crCard) { k.model.SetTouch(openpgpcardtest.Signature, 2) }, code: ExitRefused, reason: "touch-fixed", words: "ritueel: the touch setting of the signature slot of the card cannot be changed"},
		"not confirmed":    {confirm: strings.Repeat("0", 64), code: ExitNotConfirmed, words: "ritueel: not confirmed"},
		"no PIN was typed": {pins: []string{}, code: ExitFailure, words: "ritueel: the user PIN of the card was not read, and nothing was written: ", asked: 1},
	} {
		for _, mode := range []string{"text", "json"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				c, k := crWorld(t, x.options)
				_, digest := crPlan(c, k)
				if x.change != nil {
					x.change(k)
				}
				if x.confirm != "" {
					digest = x.confirm
				}
				pins := x.pins
				if pins == nil {
					pins = []string{crUserPIN}
				}
				term := crTerm(pins...)
				before := sharedMustTree(t, c.bundle)
				args := append([]string{"--output", mode, "apply", "--key-dir", c.keys, "--confirm", digest, "--passphrase-fd", adPipe(t, adNewPass)}, x.extra...)
				r := crDo(c, k, term, nil, args...)
				if r.code != x.code || !strings.Contains(r.stderr, x.words) {
					t.Errorf("(%d, %q), want %d and %q", int(r.code), r.stderr, int(x.code), x.words)
				}
				if mode == "json" {
					var got []string
					obj := apObject(t, r.stdout)
					if list, ok := obj["reasons"].([]any); ok {
						for _, v := range list {
							got = append(got, v.(string))
						}
					}
					if strings.Join(got, ",") != x.reason || fmt.Sprint(obj["exit_code"]) != fmt.Sprint(int(x.code)) {
						t.Errorf("reasons %v, object %v", got, obj)
					}
				}
				if after := sharedMustTree(t, c.bundle); fmt.Sprint(after) != fmt.Sprint(before) {
					t.Error("the bundle changed")
				}
				if k.verifies() != x.sent || term.asked != x.asked {
					t.Errorf("%d PINs sent, %d entries at the terminal", k.verifies(), term.asked)
				}
				for _, secret := range []string{"00000009", k.pin, k.sealed, adNewPass} {
					if strings.Contains(r.stdout+r.stderr, secret) {
						t.Errorf("%q is in the output", secret)
					}
				}
			})
		}
	}
}

func TestAPINThatNoCardTakesIsTypedAgainAtMostThreeTimes(t *testing.T) {
	const length = "the PIN has a length that no card takes: the user PIN has 6 to 127 characters; no PIN was sent to the card; you can type it two more times"
	const character = "the PIN has a character that cannot be seen, such as a tab or an arrow key; no PIN was sent to the card; you can type it once more"
	c, k := crWorld(t, openpgpcardtest.Options{})
	path, digest := crPlan(c, k)
	term := crTerm(adNewPass, "abc", "zq7\txw4", crUserPIN)
	r := crDo(c, k, term, nil, "apply", path, "--key-dir", c.keys, "--confirm", digest)
	crDone(t, c, k, r)
	for _, line := range []string{length, character} {
		if !strings.Contains(r.stderr, line+"\n") {
			t.Errorf("standard error lacks %q:\n%s", line, r.stderr)
		}
	}

	c, k = crWorld(t, openpgpcardtest.Options{})
	_, digest = crPlan(c, k)
	term = crTerm("a", "b", "c", crUserPIN)
	before := sharedMustTree(t, c.bundle)
	r = crDo(c, k, term, nil, "apply", "--key-dir", c.keys, "--confirm", digest, "--passphrase-fd", adPipe(t, adNewPass))
	if r.code != ExitFailure || !strings.Contains(r.stderr, "the user PIN of the card was not read, and nothing was written: ") || term.asked != 3 || k.verifies() != 0 {
		t.Errorf("(%d, %q), %d entries, %d PINs sent", int(r.code), r.stderr, term.asked, k.verifies())
	}
	if after := sharedMustTree(t, c.bundle); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Error("the bundle changed")
	}
}

func TestTheCommandLineOfACeremonyWithACard(t *testing.T) {
	const (
		terminal = "this apply makes a key on a card, whose user PIN is only typed at a terminal, and standard input is not a terminal: run it at a terminal"
		stdin    = "this apply makes a key on a card, whose user PIN is typed at a terminal, and --passphrase-fd 0 takes standard input: give the passphrase with another descriptor N"
		reach    = "this program cannot reach a smart card, and this apply makes a key on a card; nothing was written"
	)
	c, k := crWorld(t, openpgpcardtest.Options{})
	path, digest := crPlan(c, k)
	before := sharedMustTree(t, c.bundle)
	for name, x := range map[string]struct {
		edit  func(e *Env)
		args  []string
		code  ExitCode
		words string
	}{
		"the port twice":             {args: []string{"apply", "--key-dir", c.keys, "--card-port", "1-2", "--card-port", "1-2"}, code: ExitUsage, words: "--card-port is given once"},
		"an empty port":              {args: []string{"apply", "--key-dir", c.keys, "--card-port="}, code: ExitUsage, words: "--card-port needs a USB port, as in --card-port 1-2; leave the flag out when one card is connected"},
		"a port and a plan":          {args: []string{"apply", "--plan-only", "--card-port", "1-2"}, code: ExitUsage, words: "--plan-only makes a plan and opens no card; it does not take --card-port"},
		"no terminal":                {args: []string{"apply", "--key-dir", c.keys, "--confirm", digest}, code: ExitUsage, words: terminal},
		"no terminal, a descriptor":  {args: []string{"apply", path, "--key-dir", c.keys, "--confirm", digest, "--passphrase-fd", "77"}, code: ExitUsage, words: terminal},
		"a terminal that is none":    {edit: func(e *Env) { e.Terminal = &qtFakeTerm{} }, args: []string{"apply", "--key-dir", c.keys}, code: ExitUsage, words: terminal},
		"standard input":             {edit: func(e *Env) { e.Terminal = crTerm() }, args: []string{"apply", "--key-dir", c.keys, "--confirm", digest, "--passphrase-fd", "0"}, code: ExitUsage, words: stdin},
		"standard input, saved plan": {edit: func(e *Env) { e.Terminal = crTerm() }, args: []string{"apply", path, "--key-dir", c.keys, "--confirm", digest, "--passphrase-fd", "0"}, code: ExitUsage, words: stdin},
		"a program with no card":     {edit: func(e *Env) { e.CardPorts, e.CardOpener = nil, nil }, args: []string{"apply", "--key-dir", c.keys}, code: ExitFailure, words: reach},
		"a program with no ports":    {edit: func(e *Env) { e.CardPorts = nil }, args: []string{"apply", path, "--key-dir", c.keys}, code: ExitFailure, words: reach},
		"a program with no opener":   {edit: func(e *Env) { e.CardOpener = nil }, args: []string{"apply", "--key-dir", c.keys}, code: ExitFailure, words: reach},
	} {
		term := crTerm()
		r := crDo(c, k, nil, func(e *Env) {
			e.Terminal = term
			if x.words == terminal {
				e.Terminal = nil
			}
			if x.edit != nil {
				x.edit(e)
			}
		}, x.args...)
		if r.code != x.code || !strings.Contains(r.stderr, "ritueel: "+x.words+"\n") {
			t.Errorf("%s: (%d, %q)", name, int(r.code), r.stderr)
		}
		if term.asked != 0 || term.written != "" || k.lists != 0 || k.opens != 0 {
			t.Errorf("%s: something was asked or reached for", name)
		}
		if after := sharedMustTree(t, c.bundle); fmt.Sprint(after) != fmt.Sprint(before) {
			t.Errorf("%s: the bundle changed", name)
		}
	}
}

// --card-port is refused where no key is made on a card: with nothing to apply, and with a request that stands.
func TestThePortOfACardIsRefusedWhereNoCardMakesAKey(t *testing.T) {
	const words = "ritueel: --card-port names the port of a card that makes a key, and this apply makes no key on a card: leave the flag out\n"
	c := acNew(t, acAdopt(t, exporttest.P384))
	k := crNewCard(t, c.now, openpgpcardtest.Options{})
	for _, what := range []string{"nothing to apply", "a standing request"} {
		if what == "a standing request" {
			c.ask("daily", "sign", "1001", "1")
		}
		before := sharedMustTree(t, c.bundle)
		r := crDo(c, k, crTerm(), nil, "apply", "--key-dir", c.keys, "--card-port", "1-2")
		if r.code != ExitUsage || !strings.Contains(r.stderr, words) || k.lists != 0 {
			t.Errorf("%s: (%d, %q)", what, int(r.code), r.stderr)
		}
		if after := sharedMustTree(t, c.bundle); fmt.Sprint(after) != fmt.Sprint(before) {
			t.Errorf("%s: the bundle changed", what)
		}
	}
}
