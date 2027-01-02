//go:build linux

package app

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// The goal "a root card is lost or stolen" for a certificate root that has three root keys, because a new one stands beside the two of the
// birth. The bundle is made with software keys, and so are its cards.

// softCards are the names that the bundle of companytest gives its cards.
var softCards = []string{"root-1", "root-2", "added-c"}

// softRoots are the root cards of such a bundle in a computer that has one port.
type softRoots struct {
	t       *testing.T
	r       *rig
	signers map[uint32]crypto.Signer

	mu sync.Mutex
	// open are the cards that are open now, touches those of each card and swaps how often a card was put in.
	open, swaps int
	touches     map[uint32]int
}

type softRoot struct {
	RootPINCard // no PIN is set here
	all         *softRoots
	serial      uint32
	unlocked    bool
}

func (s *softRoots) take(serial uint32) (*softRoot, error) {
	s.r.mu.Lock()
	there := slices.Contains(slices.Collect(maps.Values(s.r.ports)), serial)
	s.r.mu.Unlock()
	if !there {
		return nil, rootcard.ErrNoCard
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open++; s.open > 1 {
		s.t.Error("two cards are open at once")
	}
	return &softRoot{all: s, serial: serial}, nil
}

// put puts the card in the one port.
func (s *softRoots) put(name string) {
	for _, other := range softCards {
		if other != name {
			s.r.unplug(other)
		}
	}
	s.r.plug(name)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.swaps++
}

func (c *softRoot) Look(context.Context) (rootcard.State, error) {
	der, err := x509.MarshalPKIXPublicKey(c.all.signers[c.serial].Public())
	return rootcard.State{Serial: c.serial, PIN: rootcard.Secret{TriesLeft: 3},
		Slots: []rootcard.SlotState{{Row: companytest.Row, Column: port.PurposeX509Root, Key: rootcard.Yes, SPKI: der}}}, err
}

func (c *softRoot) Unlock(_ context.Context, pin []byte) error {
	if string(pin) != rootPINs {
		return errors.New("test: another PIN")
	}
	c.unlocked = true
	return nil
}

func (c *softRoot) Signer(_ context.Context, _ []byte, touch func()) (crypto.Signer, error) {
	if !c.unlocked {
		return nil, errors.New("test: the card is locked")
	}
	return touched{Signer: c.all.signers[c.serial], touch: func() {
		touch()
		c.all.mu.Lock()
		defer c.all.mu.Unlock()
		c.all.touches[c.serial]++
	}}, nil
}

func (c *softRoot) Close() error {
	c.all.mu.Lock()
	defer c.all.mu.Unlock()
	c.all.open--
	return nil
}

type touched struct {
	crypto.Signer
	touch func()
}

func (s touched) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.touch()
	return s.Signer.Sign(rand, digest, opts)
}

// threeRootKeys is the program with a certificate root that has the keys A and B of its birth, and C beside them, vouched for by B.
func threeRootKeys(t *testing.T) (*rig, *softRoots) {
	t.Helper()
	b := companytest.New(t)
	b.CertificateOnly = true
	b.Birth("A", "B")
	b.Add("C", "B", companytest.Addition{Reason: "the card root-1 is far away", Replaces: "A", Until: "2027-12-01"})
	b.Files["ritueel.yaml"] = []byte(`version: 1
name: Example Co
certificate_only: true
policy:
  stores: [piv, openpgp-card, aws-kms]
  min_firmware: 5.7.0
  pin_policy: [once, always]
  require_name_constraints: true
  validity_months: 13
root_keys:
  - {label: A, card: root-1}
  - {label: B, card: root-2}
  - {label: C, card: added-c, replaces: A, overlap_until: "2027-12-01"}
`)
	for _, name := range softCards {
		b.Files[cardPath(name)] = []byte(cardText(openpgpapp.Serial(serials[name]), testCard, "piv"))
	}
	b.Write()

	r := newRig(t)
	r.now = companytest.Born.AddDate(0, 5, 0) // the new key was added after a hundred days
	r.keeper.book.Owners = []BookOwner{{ID: "owner-1", Name: "Example Co", Bundles: []string{b.Dir}}}
	ends := filepath.Join(r.places.folders[0].Path, noticeFolderName)
	if err := os.MkdirAll(ends, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"A", "B", "C"} {
		name := b.Root(label).X509SPKISHA256 + ".removal.jws"
		if err := os.WriteFile(filepath.Join(ends, name), b.Outside(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &softRoots{t: t, r: r, touches: map[uint32]int{}, signers: map[uint32]crypto.Signer{}}
	for label, name := range map[string]string{"A": "root-1", "B": "root-2", "C": "added-c"} {
		s.signers[serials[name]] = b.Signer(label, port.PurposeX509Root)
	}
	r.start()
	r.s.cfg.Readers.RootPIN = func(_ context.Context, serial uint32) (RootPINCard, error) {
		c, err := s.take(serial)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	r.s.cfg.Readers.Cards.CompanySign = func(_ context.Context, serial uint32, _ int, _ string) (ceremony.MainKeySignCard, error) {
		c, err := s.take(serial)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	return r, s
}

// Each key that stays signs, with its own card, and the one that has a CRL signs that too. The plan says so before, and the cards are asked for
// one after the other in the one port.
func TestALostRootCardWhileThreeKeysSign(t *testing.T) {
	t.Parallel()
	r, s := threeRootKeys(t)
	r.wish(`{"goal":"lost-root","card":"` + r.s.cards.idOf(openpgpapp.Serial(serials["root-1"])) + `"}`)
	p := r.preview(r.change)
	if !p.CanStart {
		t.Fatalf("the plan: %+v", p)
	}
	all := asJSON(t, p)
	for _, want := range []string{"root-2 and added-c with their PINs. 3 touches."} {
		if !strings.Contains(all, want) {
			t.Errorf("the plan says no %q: %s", want, all)
		}
	}
	if strings.Contains(all, "A new card in its place") {
		t.Errorf("two keys stay, so no new card is wanted: %s", all)
	}
	over, asked, sure := r.over(), map[string]bool{}, ""
	v := r.walk(func(v View) bool {
		if v.Goal != nil && v.Goal.Open {
			if step, ok := v.Goal.Steps[v.Goal.At].(*EndKeyStep); ok {
				sure = strings.Join(step.Sure, " ")
			}
			if step, ok := v.Goal.Steps[v.Goal.At].(*CardBackStep); ok && (step.ApartFrom == "root-1" || step.ApartFrom == step.Card) {
				t.Errorf("%s goes back apart from %s", step.Card, step.ApartFrom)
			}
			if v.Goal.Now.Phase == PhasePlug {
				for _, name := range v.Goal.Now.Missing {
					asked[name] = true
					s.put(name)
				}
			}
		}
		return over(v)
	})
	for _, want := range []string{"root-2 signs the new list: its PIN once and 2 touches.", "added-c signs the new list: its PIN once and one touch."} {
		if !strings.Contains(sure, want) {
			t.Errorf("the step says no %q: %s", want, sure)
		}
	}
	if !asked["root-2"] || !asked["added-c"] || asked["root-1"] || s.swaps < 3 {
		t.Errorf("asked for %v, %d times", asked, s.swaps)
	}
	if s.touches[serials["root-2"]] != 2 || s.touches[serials["added-c"]] != 1 || s.open != 0 {
		t.Errorf("the touches %v, and %d cards are open", s.touches, s.open)
	}
	if !slices.ContainsFunc(v.Left, func(l Left) bool { return l.Kind == leftPublishEnded }) {
		t.Errorf("left to do: %+v", v.Left)
	}
	f := r.factsNow()
	if f.Ended["root-1"] != "A" || len(f.Company.Keys) != 2 || f.Company.Keys[0].Card != "root-2" || f.Company.Keys[1].Card != "added-c" {
		t.Errorf("ended %v, root keys %+v", f.Ended, f.Company.Keys)
	}
}
