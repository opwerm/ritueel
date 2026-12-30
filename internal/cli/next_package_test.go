//go:build linux

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// Every ceremony through package next, with no command, no flag and no terminal: a script answers the questions, and the
// made-up cards of this package are plugged in. Each run gets only what its Needs name, and what it then asks for and
// opens is held against them. The names hold ThroughThePackage, the helpers start with nx.

// nxPerson answers for a person, and notes what it was asked for.
type nxPerson struct {
	say   func(s next.Secret) string
	asked []next.Secret
	paper nxPaper
}

func (p *nxPerson) tell(s next.Secret) ([]byte, error) {
	p.asked = append(p.asked, s)
	return []byte(p.say(s)), nil
}

func (p *nxPerson) KeyFile(*ceremony.PlanOut) (software.PassphraseSource, bool) { return p, true }

func (p *nxPerson) Passphrase(_ context.Context, f software.Purpose) ([]byte, error) {
	switch f.Role {
	case software.Import:
		return p.tell(next.Secret{Kind: next.ExportPassphrase})
	case software.Choose:
		return p.tell(next.Secret{Kind: next.KeyFilePassphrase, New: true})
	}
	return p.tell(next.Secret{Kind: next.KeyFilePassphrase})
}

func (p *nxPerson) CardUserPIN(_ context.Context, card, serial string, _ bool) (apdu.Secret, error) {
	pin, err := p.tell(next.Secret{Kind: next.CardUserPIN, Card: card, Serial: serial})
	return apdu.NewSecret(pin), err
}

func (p *nxPerson) SealedPassphrase(_ context.Context, path string, again bool) ([]byte, error) {
	if again {
		return nil, errors.New("the passphrase of a sealed file was refused")
	}
	return p.tell(next.Secret{Kind: next.SealedPassphrase, Path: path})
}

func (p *nxPerson) Backup(bool) ceremony.EncryptionPrompts { return p }
func (p *nxPerson) Load() ceremony.LoadPrompts             { return p }

func (p *nxPerson) NewBackupPassphrase(context.Context) ([]byte, error) {
	return p.tell(next.Secret{Kind: next.BackupPassphrase, New: true})
}

func (p *nxPerson) BackupPassphrase(_ context.Context, path string, again bool) ([]byte, error) {
	if again {
		return nil, errors.New("the passphrase of a backup was refused")
	}
	return p.tell(next.Secret{Kind: next.BackupPassphrase, Path: path})
}

func (p *nxPerson) CardSetup(*files.CardSetup) ceremony.SetupPrompts { return p }
func (p *nxPerson) RootCard() ceremony.RootCardPrompts               { return p }

func (p *nxPerson) NewPassphrase(context.Context) ([]byte, error) {
	return p.tell(next.Secret{Kind: next.SealedPassphrase, New: true})
}

func (p *nxPerson) WhichAdminPIN(context.Context, bool) (ceremony.AdminPINAnswer, error) {
	return ceremony.AdminPINTyped, nil
}

func (p *nxPerson) CurrentAdminPIN(context.Context, bool) (apdu.Secret, bool, error) {
	pin, err := p.tell(next.Secret{Kind: next.AdminPIN})
	return apdu.NewSecret(pin), len(pin) == 0, err
}

func (p *nxPerson) CurrentPUK(context.Context, bool) ([]byte, error) {
	return p.tell(next.Secret{Kind: next.PUK})
}

func (p *nxPerson) CurrentManagementKey(context.Context, bool) ([]byte, error) {
	return p.tell(next.Secret{Kind: next.ManagementKey})
}

func (p *nxPerson) RootSigner() ceremony.RootSignerPrompts { return p }

func (p *nxPerson) PIN(_ context.Context, card, serial string) ([]byte, error) {
	return p.tell(next.Secret{Kind: next.RootCardPIN, Card: card, Serial: serial})
}

func (p *nxPerson) CardAnswer() ceremony.CardAnswerPrompts { return p }

func (p *nxPerson) SourcePassphrase(ctx context.Context, path string, again bool) ([]byte, error) {
	return p.SealedPassphrase(ctx, path, again)
}

func (p *nxPerson) NewHandOverPassphrase(context.Context) ([]byte, error) {
	return p.tell(next.Secret{Kind: next.HandOverPassphrase, New: true})
}

func (p *nxPerson) MainKeys(*files.MainKeyBirthPlan) next.MainKeyAsker { return p }

func (p *nxPerson) Fingerprints(context.Context, []ceremony.MainKeyShown) ([]byte, error) {
	return []byte("yes"), nil
}

func (p *nxPerson) Deletes(context.Context, []ceremony.MainKeyHalfBorn) ([]byte, error) {
	return nil, errors.New("no key of a stopped birth is on the cards")
}

func (p *nxPerson) Cards(context.Context, ceremony.MainKeyCards) error {
	return errors.New("both root cards are plugged in")
}

func (p *nxPerson) Company(*files.CompanyBirthPlan) ceremony.CompanyPrompts { return nxCompany{p} }

// nxCompany answers the questions of a company's birth. Its questions of the same name as another ceremony's take other arguments.
type nxCompany struct{ p *nxPerson }

func (c nxCompany) HandOverPassphrase(_ context.Context, path string, _ bool) ([]byte, error) {
	return c.p.tell(next.Secret{Kind: next.HandOverPassphrase, Path: path})
}

func (c nxCompany) NewPassphrase(_ context.Context, card string) ([]byte, error) {
	return c.p.tell(next.Secret{Kind: next.SealedPassphrase, Card: card, New: true})
}

func (c nxCompany) SoftwarePassphrase(context.Context) ([]byte, error) {
	return c.p.tell(next.Secret{Kind: next.RecoveryPassphrase, New: true})
}

func (c nxCompany) TakenPassphrase(context.Context) ([]byte, error) {
	return c.p.tell(next.Secret{Kind: next.RecoveryPassphrase})
}

func (c nxCompany) PIN(ctx context.Context, card, serial string) ([]byte, error) {
	return c.p.PIN(ctx, card, serial)
}

func (c nxCompany) SwapCard(context.Context, ceremony.CompanySwap) error {
	return errors.New("both root cards are plugged in")
}

func (c nxCompany) Deletes(ctx context.Context, keys []ceremony.MainKeyHalfBorn) ([]byte, error) {
	return c.p.Deletes(ctx, keys)
}

func (c nxCompany) Fingerprints(context.Context, []ceremony.CompanyKeyMade) ([]byte, error) {
	return []byte("yes"), nil
}

func (c nxCompany) CheckPaperScreen() error { return nil }

func (c nxCompany) PaperScreen(context.Context) (ceremony.PaperScreen, error) { return &c.p.paper, nil }

// nxPaper is a place for the papers that is no terminal. It types back what stands on the paper.
type nxPaper struct {
	sheets map[string][]string
	label  string
	line   int
}

var (
	nxSheet = regexp.MustCompile(`(?m)^key: (\S+)$`)
	nxCopy  = regexp.MustCompile(`Recovery key (\S+), copy \d: type the 8 lines`)
	nxLine  = regexp.MustCompile(`(?m)^[1-8]  (.+)$`)
)

func (p *nxPaper) Page(text []byte) error {
	p.line = 0
	if m := nxSheet.FindSubmatch(text); m != nil {
		if p.sheets == nil {
			p.sheets = map[string][]string{}
		}
		var lines []string
		for _, l := range nxLine.FindAllSubmatch(text, -1) {
			lines = append(lines, string(l[1]))
		}
		p.sheets[string(m[1])] = lines
	}
	if m := nxCopy.FindSubmatch(text); m != nil {
		p.label = string(m[1])
	}
	return nil
}

func (p *nxPaper) Say(text []byte) error {
	if n, ok := strings.CutPrefix(string(text), "line "); ok {
		p.line, _ = strconv.Atoi(strings.TrimSuffix(n, ": "))
	}
	return nil
}

func (p *nxPaper) ReadLine() ([]byte, error) {
	if p.line == 0 {
		return nil, nil
	}
	return []byte(p.sheets[p.label][p.line-1]), nil
}

func (p *nxPaper) Close() error { return nil }

// nxWorld is a bundle, the folders outside it and the cards that are plugged in.
type nxWorld struct {
	t               *testing.T
	dir, keys, ends string
	export          []byte
	now             func() time.Time
	wire            []func(e *Env)
	say             func(s next.Secret) string
}

// cards are the wired cards. Each opening of one is noted by its serial number in opened.
func (w nxWorld) cards(k *next.Ceremony, opened map[string]bool) next.Cards {
	var e Env
	for _, wire := range w.wire {
		wire(&e)
	}
	note := func(serial any) { opened[fmt.Sprintf("%d", serial)] = true }
	day, manage := cardOpening("", e.CardPorts, e.CardOpener, plannedCard(k)), managementBySerial(e.CardPorts, e.ManagementOpener)
	out := next.Cards{Ports: e.CardPorts, Root: e.RootCardOpener, Sign: e.RootSignOpener, MainKeyBirth: e.MainKeyBirthOpener, MainKeySign: e.MainKeySignOpener,
		CompanyBirth: e.CompanyBirthOpener, CompanySign: e.CompanyKeyOpener, CompanyRenew: e.CompanyRenewOpener}
	out.Day = func(ctx context.Context, serial openpgpapp.Serial) (daycard.Session, error) {
		note(serial)
		return day(ctx, serial)
	}
	out.Management = func(ctx context.Context, serial openpgpapp.Serial) (ceremony.ManagementSession, error) {
		note(serial)
		return manage(ctx, serial)
	}
	if open := e.RootSignOpener; open != nil {
		out.Sign = func(ctx context.Context, serial uint32, row int) (ceremony.RootSignCard, error) {
			note(serial)
			return open(ctx, serial, row)
		}
	}
	if open := e.CompanyRenewOpener; open != nil {
		out.CompanyRenew = func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.RootSignCard, error) {
			note(serial)
			return open(ctx, serial, row, purpose)
		}
	}
	return out
}

// next opens the bundle and holds its next ceremony to the kind.
func (w nxWorld) next(kind next.Kind) (*next.Bundle, *next.Ceremony) {
	t := w.t
	t.Helper()
	b, err := next.Open(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	k, err := b.Next(t.Context(), w.now, next.Options{})
	if err != nil {
		t.Fatalf("what is next: %v", err)
	}
	if k.Kind() != kind {
		t.Fatalf("the next ceremony is of kind %d, want %d", k.Kind(), kind)
	}
	return b, k
}

// run runs the next ceremony, which is of the kind, and returns what it needed.
func (w nxWorld) run(kind next.Kind) next.Needs {
	t := w.t
	t.Helper()
	b, k := w.next(kind)
	defer func() {
		if err := b.Close(); err != nil {
			t.Error(err)
		}
	}()
	var shown bytes.Buffer
	env := ceremony.Env{Now: w.now, In: strings.NewReader(""), Out: ceremony.NewConsole(&shown, &shown)}
	change := changeInputs(&Call{Env: Env{Now: w.now}})
	in := next.PlanInputs{Env: env, Change: change}
	if kind == next.KeyAdoption {
		in.Export = w.export
	}
	if err := k.MakePlan(t.Context(), in); err != nil {
		t.Fatalf("the plan of kind %d: %v", kind, err)
	}
	needs, err := k.Needs()
	if err != nil {
		t.Fatal(err)
	}
	person, opened := &nxPerson{say: w.say}, map[string]bool{}
	run := next.Inputs{Env: env, Confirm: ceremony.Confirm{Flag: true, Digest: needs.Digest}, Change: change, Cards: w.cards(k, opened), Ask: person}
	var told []ceremony.Event
	run.Events = func(e ceremony.Event) { told = append(told, e) }
	// no more than the needs name
	if needs.KeyDir != next.NoKeyDir {
		run.KeyDir = w.keys
	}
	if needs.EndNotices {
		run.EndNotices = w.ends
	}
	if needs.Export {
		run.Export = w.export
	}
	if _, err := k.Run(t.Context(), run); err != nil {
		t.Fatalf("the run of kind %d: %v\n%s", kind, err, &shown)
	}
	nxHold(t, needs, person.asked, opened)
	if lines := k.Plan().Lines(); len(lines) == 0 && len(told) != 0 || len(lines) > 0 && (len(told) == 0 || !slices.Equal(told[0].Lines, lines)) {
		t.Errorf("the run of kind %d told %d events, which do not begin with the %d lines of its plan", kind, len(told), len(lines))
	}
	for _, s := range person.asked {
		if secret := w.say(s); secret != "" && strings.Contains(shown.String(), secret) {
			t.Errorf("a secret of kind %d was shown", s.Kind)
		}
	}
	return needs
}

// nxHold holds what a run asked for and opened against what the plan said that it needs.
func nxHold(t *testing.T, needs next.Needs, asked []next.Secret, opened map[string]bool) {
	t.Helper()
	// a question names less than a need, so an empty member fits
	fits := func(need, a next.Secret) bool {
		same := func(need, a string) bool { return a == "" || need == "" || a == need }
		return need.Kind == a.Kind && need.New == a.New && same(need.Card, a.Card) && same(need.Serial, a.Serial) && same(need.Path, a.Path)
	}
	for _, a := range asked {
		if !slices.ContainsFunc(needs.Secrets, func(n next.Secret) bool { return fits(n, a) }) {
			t.Errorf("the run asked for %+v, and the needs are %+v", a, needs.Secrets)
		}
	}
	for _, n := range needs.Secrets {
		if !n.Maybe && !slices.ContainsFunc(asked, func(a next.Secret) bool { return fits(n, a) }) {
			t.Errorf("the run did not ask for %+v: %+v", n, asked)
		}
	}
	named := map[string]bool{}
	for _, c := range needs.Cards {
		serial, err := openpgpapp.ParseSerial(c.Serial)
		if err != nil || c.Name == "" {
			t.Errorf("the card %+v: %v", c, err)
		}
		named[fmt.Sprintf("%d", serial)] = true
		if !opened[fmt.Sprintf("%d", serial)] {
			t.Errorf("the card %+v was not opened: %v", c, opened)
		}
	}
	for serial := range opened {
		if !named[serial] {
			t.Errorf("the card %s was opened, and the needs are %+v", serial, needs.Cards)
		}
	}
}

// nxSay is what the person of the tests says. The names of the root cards of the fixtures start with root-.
func nxSay(s next.Secret) string {
	second := s.Serial == "202" || strings.Contains(s.Path+s.Card, "root-b")
	switch s.Kind {
	case next.ExportPassphrase:
		return adExportPass
	case next.KeyFilePassphrase:
		return adNewPass
	case next.SealedPassphrase:
		if strings.Contains(s.Path, "/root-") {
			return rcaPass
		}
		return stPass
	case next.BackupPassphrase:
		return ekPass
	case next.CardUserPIN:
		return crUserPIN
	case next.RootCardPIN:
		if second {
			return mkbPIN
		}
		return rcaPIN
	}
	return "" // the factory values of a new card
}

func TestAnAdoptionRunsThroughThePackage(t *testing.T) {
	k, dir := adKey(t)
	w := nxWorld{t: t, dir: dir, keys: apKeys(t), export: k.File, now: func() time.Time { return apClock }, say: nxSay}
	needs := w.run(next.KeyAdoption)
	if needs.KeyDir != next.NewKeyDir || !needs.Export || !needs.Signs || len(needs.Cards) != 0 || len(needs.Secrets) != 2 {
		t.Errorf("the needs: %+v", needs)
	}
	b, n := w.next(next.Nothing)
	if !n.HoldsKey() || !n.NeedsKeyDir() {
		t.Error("a bundle with an adopted key and nothing to do")
	}
	if err := n.MakePlan(t.Context(), next.PlanInputs{}); err == nil {
		t.Error("a plan was made for nothing")
	}
	if err := b.Close(); err != nil {
		t.Error(err)
	}
}

func TestChangesUnderTheAdoptedKeyRunThroughThePackage(t *testing.T) {
	c, k := crWorld(t, openpgpcardtest.Options{})
	w := nxWorld{t: t, dir: c.bundle, keys: c.keys, now: func() time.Time { return c.now }, wire: []func(*Env){k.env}, say: nxSay}
	needs := w.run(next.Subkeys)
	if needs.KeyDir != next.OwnKeyDir || needs.EndNotices || len(needs.Cards) != 1 || needs.Cards[0].Root || needs.Cards[0].Name != "day" {
		t.Errorf("the needs of a key on a day card: %+v", needs)
	}

	c, k = ekWorld(t)
	c.now = c.now.Add(time.Second)
	w = nxWorld{t: t, dir: c.bundle, keys: c.keys, now: func() time.Time { return c.now }, wire: []func(*Env){k.env}, say: nxSay}
	if needs := w.run(next.EncryptionKey); needs.KeyDir != next.OwnKeyDir || len(needs.Cards) != 0 {
		t.Errorf("the needs of an encryption key: %+v", needs)
	}
	c.now = c.now.Add(time.Second)
	if needs := w.run(next.EncryptionLoad); needs.KeyDir != next.NoKeyDir || needs.Signs {
		t.Errorf("the needs of a load: %+v", needs)
	}
}

func TestARootCardIsAdoptedThroughThePackage(t *testing.T) {
	k := rcaNew(t, rootcardtest.Options{})
	w := nxWorld{t: t, dir: k.c.bundle, now: func() time.Time { return k.c.now }, wire: []func(*Env){k.env}, say: func(s next.Secret) string {
		if s.Kind == next.SealedPassphrase {
			return rcaPass
		}
		return nxSay(s)
	}}
	needs := w.run(next.RootCardAdoption)
	if needs.Signs || needs.KeyDir != next.NoKeyDir || len(needs.Cards) != 1 || !needs.Cards[0].Root || needs.Cards[0].Name != "root-a" || needs.Cards[0].Serial != "101" {
		t.Errorf("the needs: %+v", needs)
	}
}

// The life of a person's main keys, and of a company whose root is on the same two root cards.
func TestTheLifeOfTheMainKeysRunsThroughThePackage(t *testing.T) {
	l := leNew(t)
	c := l.c
	now := func() time.Time { return c.now }
	person := func(wire ...func(*Env)) nxWorld {
		c.now = c.now.Add(time.Second)
		return nxWorld{t: t, dir: c.bundle, keys: c.keys, ends: l.m.revDir, now: now, wire: wire, say: nxSay}
	}
	if needs := person(l.m.env).run(next.MainKeys); needs.KeyDir != next.OwnKeyDir || !needs.EndNotices || len(needs.Cards) != 2 || len(needs.Secrets) != 5 {
		t.Errorf("the needs of the birth: %+v", needs)
	}

	stCardFile(c, "")
	toDelegation(c, "sign-b", "sign", "day")
	toDelegation(c, "auth-b", "authenticate", "day")
	l.day = crNewCard(t, c.now, openpgpcardtest.Options{AdminPIN: stFactory})
	if needs := person(l.day.env).run(next.CardSetup); needs.Signs || needs.KeyDir != next.NoKeyDir {
		t.Errorf("the needs of a set-up: %+v", needs)
	}
	c.now = c.now.Add(time.Minute)
	l.day.maker = useMadeUpMaker(t, c.now)
	if needs := person(l.day.env, l.root).run(next.Subkeys); needs.KeyDir != next.NoKeyDir || len(needs.Cards) != 2 || len(needs.Secrets) != 3 {
		t.Errorf("the needs of the daily keys: %+v", needs)
	}
	toReplace(c, leRoot, "encryption: false", "encryption: true\nencryption_generation: 1")
	person(l.day.env, l.root).run(next.EncryptionKey)
	person(l.day.env).run(next.EncryptionLoad)

	company := nxCompanyLife(t, l)

	c.now = c.now.AddDate(0, 9, 0)
	if needs := person(l.root).run(next.Renewal); needs.KeyDir != next.NoKeyDir || len(needs.Cards) != 1 || needs.Cards[0].Serial != "101" {
		t.Errorf("the needs of a renewal: %+v", needs)
	}
	c.now = c.now.AddDate(0, 1, 0)
	if needs := company.run(next.CompanyRenewal); needs.KeyDir != next.NoKeyDir || len(needs.Cards) != 1 || !needs.Signs {
		t.Errorf("the needs of the renewal of a company: %+v", needs)
	}
	c.now = c.now.Add(time.Second)
	for _, dir := range []string{c.bundle, company.dir} {
		if r := adRun(t, func(e *Env) { e.Now = now }, "--dir", dir, "check", "history"); r.code != ExitOK {
			t.Errorf("check history: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
		}
	}
}

// nxCompanyLife makes a company bundle, has the bundle of the person answer its two requests, and gives birth to its root.
func nxCompanyLife(t *testing.T, l *leRig) nxWorld {
	t.Helper()
	c := l.c
	k := &coRig{m: l.m, dir: filepath.Join(t.TempDir(), "company"), revDir: t.TempDir()}
	if r := adRun(t, nil, "new", k.dir); r.code != ExitOK {
		t.Fatalf("new: (%d, %q)", int(r.code), r.stderr)
	}
	coEdit(t, k.dir, "ritueel.yaml", "", "root_keys:\n  - {label: A, card: root-a}\n  - {label: B, card: root-b}\nbackup_recovery: true\n")
	for name, serial := range map[string]string{"root-a": "101", "root-b": "202"} {
		coEdit(t, k.dir, "want/cards/"+name+".yaml", "", "version: 1\nserial: \""+serial+"\"\nkind: root\napplications: [piv]\nother_rows: [2]\n")
	}
	now := func() time.Time { return c.now }
	company := nxWorld{t: t, dir: k.dir, ends: k.revDir, now: now, wire: []func(*Env){k.wire}, say: func(s next.Secret) string {
		second := strings.Contains(s.Path+s.Card, "root-b")
		switch s.Kind {
		case next.HandOverPassphrase:
			if second {
				return coHandB
			}
			return coHandA
		case next.SealedPassphrase:
			if second {
				return coPassB
			}
			return coPassA
		case next.RecoveryPassphrase:
			return coPassS
		}
		return nxSay(s)
	}}

	c.now = c.now.Add(time.Second)
	b, asks := company.next(next.CardRequests)
	if len(asks.CardRequests()) != 2 {
		t.Errorf("the requests: %+v", asks.CardRequests())
	}
	if err := asks.WriteCardRequests(); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	for _, a := range [][2]string{{"root-a", coHandA}, {"root-b", coHandB}} {
		coCopy(t, k.dir, c.bundle, "requests/card-secrets-"+a[0]+"/*.json")
		c.now = c.now.Add(time.Second)
		w := nxWorld{t: t, dir: c.bundle, now: now, say: func(s next.Secret) string {
			if s.Kind == next.HandOverPassphrase {
				return a[1]
			}
			return nxSay(s)
		}}
		if needs := w.run(next.CardAnswer); needs.Signs || len(needs.Cards) != 0 || len(needs.Secrets) != 2 {
			t.Errorf("the needs of an answer: %+v", needs)
		}
		coCopy(t, c.bundle, k.dir, "requests/card-secrets-"+a[0]+"/*.age")
	}
	c.now = c.now.Add(time.Second)
	needs := company.run(next.CompanyBirth)
	if needs.KeyDir != next.NoKeyDir || !needs.EndNotices || needs.RecoveryFile || len(needs.Cards) != 2 || len(needs.Secrets) != 7 {
		t.Errorf("the needs of the birth of a company: %+v", needs)
	}
	return company
}
