package ceremony_test

import (
	"bytes"
	"context"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The kit of the tests of the make step of a birth of main keys: two simulated root cards, an adopted key that
// is made for the test and journals in memory.

var (
	// Eight digits: six are found by chance in a digest, about once in 20,000 runs.
	mmkPINs = [][]byte{[]byte("48151623"), []byte("23426742")}
	mmkKeys = [][]byte{bytes.Repeat([]byte{0x5a, 0x17, 0xc3}, 8), bytes.Repeat([]byte{0x2e, 0x99, 0x04}, 8)}
)

// mmkBase is what every case of one test shares: the world, the plan and the adopted key.
type mmkBase struct {
	w       *cgW
	plan    *ceremony.PlanOut
	adopted *openpgp.AdoptedIssuer
	cert    []byte
}

// mmkAdopted is an adopted key of the test keys of package exporttest, whose user IDs and ends the spec says. It
// returns the certificate and the issuer. A spec without identities gets one.
func mmkAdopted(t *testing.T, spec exporttest.Spec) ([]byte, *openpgp.AdoptedIssuer) {
	t.Helper()
	if len(spec.Identities) == 0 {
		spec.Identities = []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}
	}
	return mmkIssuer(t, exporttest.Make(t, spec).File)
}

// mmkIssuer reads an exported secret key as the certificate and the issuer of an adopted key.
func mmkIssuer(t *testing.T, file []byte) ([]byte, *openpgp.AdoptedIssuer) {
	t.Helper()
	fk, err := openpgp.ReadForeignKey(file)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := fk.OpenSecret(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secret.Wipe)
	issuer, err := openpgp.NewAdoptedIssuer(fk, secret.Signer())
	if err != nil {
		t.Fatal(err)
	}
	return fk.Certificate(), issuer
}

// with is the base with another adopted key, in the plan and in the input.
func (b *mmkBase) with(cert []byte, adopted *openpgp.AdoptedIssuer) *mmkBase {
	plan := *b.plan
	birth := *plan.MainKeyBirth
	birth.Adopted.Fingerprint = adopted.Fingerprint()
	plan.MainKeyBirth = &birth
	return &mmkBase{w: b.w, plan: &plan, adopted: adopted, cert: cert}
}

func mmkNew(t *testing.T, userIDs int) *mmkBase {
	t.Helper()
	w, _, _ := mkyNew(t)
	if userIDs == 1 {
		for range 2 {
			w.mkyRoot("user_ids: [quokka@example.org, newer@example.org]}", "user_ids: [quokka@example.org]}")
		}
	}
	plan, _ := w.mkyPlan()
	return (&mmkBase{w: w, plan: plan}).with(mmkAdopted(t, exporttest.Spec{}))
}

// mmkRun is one case: two new cards and the input of the function over them.
type mmkRun struct {
	t       *testing.T
	in      ceremony.MainKeyMakeIn
	cards   []*rootcardtest.Card // in the order of the plan
	log     []string             // the calls of the cards and of the person, in order
	failed  int                  // the length of log after the first call that failed
	touches []ceremony.MainKeyTouch
	births  *mmkJournal
	sigs    *mmkJournal
	// onTouch is called with the number of each touch, from 0, before the card is asked.
	onTouch func(i int, c *rootcardtest.Card)
	// unlock is called before the PIN of a card is given to it.
	unlock func(label string)
	// born, look and signer change what a card says or signs.
	born   func(label string, b *rootcard.Born)
	look   func(label string, s *rootcard.State)
	signer func(label string, s crypto.Signer) crypto.Signer
}

type mmkJournal struct {
	lines  [][]byte
	failAt int // the number of the line that is refused, from 1
}

func (j *mmkJournal) Append(line []byte) error {
	if len(j.lines)+1 == j.failAt {
		return errors.New("the disk is full")
	}
	j.lines = append(j.lines, bytes.Clone(line))
	return nil
}

func (r *mmkRun) Births() ceremony.Journal     { return r.births }
func (r *mmkRun) Signatures() ceremony.Journal { return r.sigs }

func (r *mmkRun) note(err error, format string, a ...any) {
	r.log = append(r.log, fmt.Sprintf(format, a...))
	if err != nil && r.failed == 0 {
		r.failed = len(r.log)
	}
}

func (b *mmkBase) run(t *testing.T) *mmkRun {
	t.Helper()
	r := &mmkRun{t: t, births: &mmkJournal{}, sigs: &mmkJournal{}}
	r.in = ceremony.MainKeyMakeIn{Env: b.w.env(""), Plan: b.plan, Adopted: b.adopted, AdoptedCertificate: b.cert, Trace: r,
		About: func(a ceremony.MainKeyAct) error { r.note(nil, "about %s %d", a.Label, a.N); return nil },
		Show: func(s []ceremony.MainKeyShown) error {
			r.note(nil, "show %d", len(s))
			return nil
		},
		Touch: func(m ceremony.MainKeyTouch) {
			r.touches = append(r.touches, m)
			i := slices.IndexFunc(r.in.Plan.MainKeyBirth.Keys, func(k files.MainKeyPlan) bool { return k.Label == m.Label })
			r.note(nil, "%s:touch %s %d", m.Label, m.Step, m.N)
			if r.onTouch != nil {
				r.onTouch(len(r.touches)-1, r.cards[i])
			}
		},
	}
	for i, k := range b.plan.MainKeyBirth.Keys {
		serial := map[string]uint32{"101": 101, "202": 202}[k.Serial]
		c := rootcardtest.New(t, rootcardtest.Options{Serial: serial, PIN: string(mmkPINs[i]), PUK: "87654321",
			ManagementKey: mmkKeys[i], ManagementKeyTouch: true})
		r.cards = append(r.cards, c)
		r.in.Cards = append(r.in.Cards, r.card(k.Label, c, mmkPINs[i], mmkKeys[i]))
	}
	return r
}

func (r *mmkRun) card(label string, c *rootcardtest.Card, pin, key []byte) ceremony.MainKeyCard {
	open := func(job rootcard.Job) (*mmkCard, error) {
		card, err := rootcard.Open(context.Background(), c.Options(job))
		if err != nil {
			return nil, err
		}
		r.t.Cleanup(func() { _ = card.Close() })
		return &mmkCard{r: r, label: label, c: card}, nil
	}
	birth, err := open(rootcard.JobBirth)
	if err != nil {
		r.t.Fatal(err)
	}
	return ceremony.MainKeyCard{Birth: birth, PIN: pin, ManagementKey: key,
		Sign: func(context.Context) (ceremony.MainKeySignCard, error) {
			s, err := open(rootcard.JobSign)
			r.note(err, "%s:open", label)
			if err != nil {
				return nil, err
			}
			return s, nil
		}}
}

// mmkCard notes what is asked of one card.
type mmkCard struct {
	r     *mmkRun
	label string
	c     *rootcard.Card
}

func (m *mmkCard) Look(ctx context.Context) (rootcard.State, error) {
	s, err := m.c.Look(ctx)
	if m.r.look != nil {
		m.r.look(m.label, &s)
	}
	m.r.note(err, "%s:look", m.label)
	return s, err
}

func (m *mmkCard) ProveManagementKey(ctx context.Context, key []byte) error {
	err := m.c.ProveManagementKey(ctx, key)
	m.r.note(err, "%s:prove", m.label)
	return err
}

func (m *mmkCard) CheckAttestation(ctx context.Context, spki []byte) error {
	err := m.c.CheckAttestation(ctx, spki)
	m.r.note(err, "%s:attestation", m.label)
	return err
}

func (m *mmkCard) DeleteHalfBorn(ctx context.Context, slot string, spki []byte, bundle [][]byte, key []byte) (rootcard.Outcome, error) {
	out, err := m.c.DeleteHalfBorn(ctx, slot, spki, bundle, key)
	m.r.note(err, "%s:delete", m.label)
	return out, err
}

func (m *mmkCard) WritePlaceholder(ctx context.Context, key []byte) (rootcard.Outcome, error) {
	out, err := m.c.WritePlaceholder(ctx, key)
	m.r.note(err, "%s:placeholder", m.label)
	return out, err
}

func (m *mmkCard) MakeKey(ctx context.Context, key []byte) (rootcard.Born, rootcard.Outcome, error) {
	b, out, err := m.c.MakeKey(ctx, key)
	if m.r.born != nil && err == nil {
		m.r.born(m.label, &b)
	}
	m.r.note(err, "%s:make", m.label)
	return b, out, err
}

func (m *mmkCard) Unlock(ctx context.Context, pin []byte) error {
	if m.r.unlock != nil {
		m.r.unlock(m.label)
	}
	err := m.c.Unlock(ctx, pin)
	m.r.note(err, "%s:unlock", m.label)
	return err
}

func (m *mmkCard) Signer(ctx context.Context, attested []byte, touch func()) (crypto.Signer, error) {
	s, err := m.c.Signer(ctx, attested, touch)
	m.r.note(err, "%s:signer", m.label)
	if err != nil {
		return nil, err
	}
	var out crypto.Signer = &mmkSigner{Signer: s, m: m}
	if m.r.signer != nil {
		out = m.r.signer(m.label, out)
	}
	return out, nil
}

func (m *mmkCard) Close() error { return m.c.Close() }

type mmkSigner struct {
	crypto.Signer
	m *mmkCard
}

func (s *mmkSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	sig, err := s.Signer.Sign(random, digest, opts)
	s.m.r.note(err, "%s:sign", s.m.label)
	return sig, err
}

func (r *mmkRun) make() (*ceremony.MainKeyMade, error) {
	r.t.Helper()
	made, err := ceremony.MakeMainKeys(context.Background(), r.in)
	var said strings.Builder
	fmt.Fprintf(&said, "%v %+v %q %q %v %q", err, made, r.births.lines, r.sigs.lines, r.touches, r.log)
	for _, secret := range slices.Concat(mmkPINs, mmkKeys) {
		for _, form := range []string{string(secret), hex.EncodeToString(secret), fmt.Sprintf("%d", secret)} {
			if at := strings.Index(said.String(), form); at >= 0 {
				text := said.String()
				r.t.Errorf("a secret is in an output, as %q in %q", form, text[max(0, at-40):min(len(text), at+len(form)+40)])
			}
		}
	}
	return made, err
}

// stopped holds a run that stopped to what every such run owes: the step, no file, a result that names every key
// that a card holds, a count that is the journal's, and no card command after the one that failed.
func (r *mmkRun) stopped(made *ceremony.MainKeyMade, err error, step string) {
	r.t.Helper()
	var stop *ceremony.MainKeyStopError
	if !errors.As(err, &stop) || stop.Step != step {
		r.t.Fatalf("want a stop at the step %s: %v (%q)", step, err, r.log)
	}
	if r.failed != 0 && len(r.log) != r.failed {
		r.t.Errorf("after the call that failed: %q", r.log[r.failed:])
	}
	var named []string
	if made != nil {
		if made.Files != nil || made.RevocationFiles != nil || made.Revocations != nil || made.Evidence != nil || made.SetDir != "" {
			r.t.Errorf("a run that stopped gave files")
		}
		for _, k := range made.Keys {
			named = append(named, k.Label)
		}
		if len(made.Signatures) < len(r.sigs.lines) || len(made.SignatureLines.Lines) != len(r.sigs.lines) || len(made.Births.Lines) != len(r.births.lines) {
			r.t.Errorf("the journals: %d signatures, %d and %d lines", len(made.Signatures), len(r.sigs.lines), len(r.births.lines))
		}
	}
	for i, c := range r.cards {
		label := r.in.Plan.MainKeyBirth.Keys[i].Label
		c.Insert()
		c.Touch()
		card := c.Open(rootcard.JobBirth)
		s, err := card.Look(context.Background())
		if err != nil {
			r.t.Fatalf("the card of %s after the stop: %v", label, err)
		}
		holds := slices.ContainsFunc(s.Slots, func(x rootcard.SlotState) bool {
			return x.Slot == r.in.Plan.MainKeyBirth.Keys[i].Slot && x.Key == rootcard.Yes
		})
		if holds && !slices.Contains(named, label) {
			r.t.Errorf("the card of %s holds a key that the result does not name (%v)", label, named)
		}
		_ = card.Close()
	}
}
