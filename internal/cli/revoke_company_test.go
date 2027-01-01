//go:build linux

package cli

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/trustset"
)

// revoke of a company's root key through the command. The bundle and the cards are made with software keys; the run on
// simulated cards is tested in internal/ceremony. The names start with cz.

const czPIN = "31415926"

// czCard is the root card of the label, with a software key in its slot.
type czCard struct {
	signer crypto.Signer
	serial uint32
	open   bool
}

func (c *czCard) Look(context.Context) (rootcard.State, error) {
	der, err := x509.MarshalPKIXPublicKey(c.signer.Public())
	return rootcard.State{Serial: c.serial, PIN: rootcard.Secret{TriesLeft: 3},
		Slots: []rootcard.SlotState{{Row: companytest.Row, Column: port.PurposeX509Root, Key: rootcard.Yes, SPKI: der}}}, err
}

func (c *czCard) Unlock(_ context.Context, pin []byte) error {
	if string(pin) != czPIN {
		return errors.New("test: another PIN")
	}
	c.open = true
	return nil
}

func (c *czCard) Signer(_ context.Context, _ []byte, touch func()) (crypto.Signer, error) {
	if !c.open {
		return nil, errors.New("test: the card is locked")
	}
	touch()
	return c.signer, nil
}

func (c *czCard) Close() error { return nil }

type czW struct {
	t *testing.T
	b *companytest.Bundle
	// material and removal are the files of key A, and other the removal authorisation of key B.
	material, removal, other string
	opened                   int
}

func czNew(t *testing.T) *czW {
	t.Helper()
	b := companytest.New(t)
	b.Birth("A", "B")
	w := &czW{t: t, b: b}
	a, dir := b.Root("A"), t.TempDir()
	for name, to := range map[string]*string{a.OpenPGPFingerprint + ".compromised.asc": &w.material, a.X509SPKISHA256 + ".removal.jws": &w.removal,
		b.Root("B").X509SPKISHA256 + ".removal.jws": &w.other} {
		*to = filepath.Join(dir, name)
		if err := os.WriteFile(*to, b.Outside(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

// run is revoke at a terminal where the person types the line and the PIN; term is nil for no terminal.
func (w *czW) run(term *rcTerm, args ...string) result {
	w.t.Helper()
	return adRun(w.t, func(e *Env) {
		e.Now = func() time.Time { return companytest.Born.AddDate(0, 2, 0) }
		e.CompanyRenewOpener = func(_ context.Context, serial uint32, _ int, _ string) (ceremony.RootSignCard, error) {
			w.opened++
			if serial != 7654321 {
				w.t.Errorf("the card %d was opened", serial)
			}
			return &czCard{signer: w.b.Signer("B", port.PurposeX509Root), serial: serial}, nil
		}
		if term != nil {
			e.Terminal, e.StdinIsTerminal = term, true
			e.Stdin = strings.NewReader(w.b.Root("A").X509SPKISHA256[:8] + "\n")
		}
	}, append([]string{"--dir", w.b.Dir}, args...)...)
}

func TestCzTheCommandRevokesTheRootKeyOfACompany(t *testing.T) {
	w := czNew(t)
	args := []string{"revoke", "A", "--reason", "compromised", "--material", w.material, "--removal", w.removal}
	r := w.run(crTerm(czPIN), append([]string{"--output", "json"}, args...)...)
	if r.code != ExitOK {
		t.Fatalf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	obj := apObject(t, r.stdout)
	if arts, _ := obj["artifacts"].([]any); len(arts) != 4 || obj["trust_sequence"] == nil || !strings.HasSuffix(obj["ceremony"].(string), "-revoke") {
		t.Errorf("%v", obj)
	}
	for _, out := range []string{r.stdout, r.stderr} {
		if strings.Contains(out, czPIN) || strings.Contains(out, w.material) || strings.Contains(out, w.removal) || strings.Contains(out, "BEGIN PGP") {
			t.Errorf("the PIN, a file or the name of one is shown:\n%s", out)
		}
	}
	// status says it, with exit code 11 of an alert
	s := w.run(nil, "status")
	for _, want := range []string{"revoked root key A, on the card root-1", "revoked as compromised", "it is the only root card that can sign",
		"alert: root-set: the root key A is revoked and no key is in its place", "losing the card root-2 ends this root", ", OpenPGP fingerprint "} {
		if !strings.Contains(s.stdout, want) {
			t.Errorf("no %q in\n%s", want, s.stdout)
		}
	}
	if s.code != ExitAlert {
		t.Errorf("exit %d", int(s.code))
	}
	if strings.Contains(s.stdout, "the other card may sign") {
		t.Error("status names another card")
	}
	if h := w.run(nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	// again: refused, and the next steps are said again
	if r := w.run(crTerm(czPIN), args...); r.code != ExitRefused || !strings.Contains(r.stderr, "next steps, in this order") {
		t.Errorf("again: (%d, %q)", int(r.code), r.stderr)
	}
}

// A key of a certificate root has no revocation file: --removal alone is needed, and --material is refused.
func TestCzTheCommandRevokesTheKeyOfACertificateRoot(t *testing.T) {
	b := companytest.New(t)
	b.CertificateOnly = true
	b.Birth("A", "B")
	name := b.Root("A").X509SPKISHA256 + ".removal.jws"
	w := &czW{t: t, b: b, removal: filepath.Join(t.TempDir(), name)}
	if err := os.WriteFile(w.removal, b.Outside(name), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"revoke", "A", "--reason", "compromised"}
	before := rvSnapshot(t, b.Dir)
	for _, x := range []struct {
		more []string
		want string
	}{
		{nil, "only a key of a certificate root of a company has none"},
		{[]string{"--material", w.removal}, "leave --material out"},
		{[]string{"--material", w.removal, "--removal", w.removal}, "leave --material out"},
		{[]string{"--material", "", "--removal", w.removal}, "leave --material out"},
	} {
		if r := w.run(crTerm(czPIN), append(slices.Clone(args), x.more...)...); r.code != ExitUsage || !strings.Contains(r.stderr, x.want) {
			t.Errorf("%q: (%d, %q)", x.more, int(r.code), r.stderr)
		}
	}
	if w.opened != 0 || !maps.Equal(before, rvSnapshot(t, b.Dir)) {
		t.Error("a card was opened, or the bundle changed")
	}
	r := w.run(crTerm(czPIN), append([]string{"--output", "json"}, append(args, "--removal", w.removal)...)...)
	if r.code != ExitOK || strings.Contains(r.stderr, "OpenPGP") || strings.Contains(r.stderr, "keyring") {
		t.Fatalf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	if arts, _ := apObject(t, r.stdout)["artifacts"].([]any); len(arts) != 3 {
		t.Errorf("%d files", len(arts))
	}
	if h := w.run(nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	// a key of a certificate root has no OpenPGP half, and its line says nothing of one
	if s := w.run(nil, "status"); s.code != ExitAlert || !strings.Contains(s.stdout, "revoked root key A, on the card root-1") ||
		strings.Contains(s.stdout, "OpenPGP fingerprint") {
		t.Errorf("status: (%d, %q, %q)", int(s.code), s.stdout, s.stderr)
	}
}

func TestCzUsageErrorsAndRefusalsWriteNothing(t *testing.T) {
	w := czNew(t)
	before := rvSnapshot(t, w.b.Dir)
	missing := filepath.Join(t.TempDir(), "nothing")
	flags := func(material, removal string) []string {
		out := []string{"revoke", "A", "--reason", "compromised"}
		if material != "" {
			out = append(out, "--material", material)
		}
		if removal != "" {
			out = append(out, "--removal", removal)
		}
		return out
	}
	for name, x := range map[string]struct {
		term *rcTerm
		args []string
		code ExitCode
		want string
	}{
		"no removal":               {crTerm(czPIN), flags(w.material, ""), ExitUsage, "give --removal FILE too"},
		"no material":              {crTerm(czPIN), flags("", w.removal), ExitUsage, "revoke needs --material FILE"},
		"two removals":             {crTerm(czPIN), append(flags(w.material, w.removal), "--removal", w.removal), ExitUsage, "--removal is given once"},
		"no terminal":              {nil, flags(w.material, w.removal), ExitUsage, "run it at a terminal"},
		"a removal with --card":    {crTerm(czPIN), []string{"revoke", "--card", "root-1", "--reason", "compromised", "--removal", w.removal}, ExitUsage, "leave it out"},
		"a removal that is not":    {crTerm(czPIN), flags(w.material, missing), ExitRefused, "the file of --removal cannot be read"},
		"the removal of the other": {crTerm(czPIN), flags(w.material, w.other), ExitRefused, "which stays, and not of key A"},
		"the files changed places": {crTerm(czPIN), flags(w.removal, w.material), ExitRefused, "the file of --material is not a revocation file"},
	} {
		t.Run(name, func(t *testing.T) {
			w.t = t
			r := w.run(x.term, x.args...)
			if r.code != x.code || !strings.Contains(r.stderr, x.want) || strings.Contains(r.stderr, missing) {
				t.Errorf("(%d, %q)", int(r.code), r.stderr)
			}
			if w.opened != 0 {
				t.Error("a card was opened")
			}
			if !maps.Equal(before, rvSnapshot(t, w.b.Dir)) {
				t.Error("the bundle changed")
			}
		})
	}
}

// Whoever holds the lost card and its PIN can sign a revocation and a removal authorisation of their own. Both verify with the key, and neither is the
// one whose digest the bundle holds since the birth, so both are refused before the other card is opened.
func TestCzMaterialThatTheKeySignedLaterIsRefused(t *testing.T) {
	w := czNew(t)
	before, dir := rvSnapshot(t, w.b.Dir), t.TempDir()
	key := w.b.Signer("A", port.PurposeX509Root)
	var removal string
	for name, data := range w.b.Files {
		for rest := data; strings.HasSuffix(name, "/ca-bundle.pem") && removal == ""; {
			var block *pem.Block
			if block, rest = pem.Decode(rest); block == nil {
				break
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if signer, err := trustset.NewKeySigner("A", cert, key); err == nil {
				if removal, err = trustset.NewRemoval(signer); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	packet, err := openpgp.RevocationSignature(nil, openpgp.PrimaryParams{Key: w.b.Signer("A", port.PurposeOpenPGPPrimary),
		CreationTime: companytest.Born, CeremonyTime: companytest.Born.AddDate(0, 1, 0)}, openpgp.Compromised)
	if err != nil || removal == "" {
		t.Fatalf("the test made no material: %v", err)
	}
	var revocation bytes.Buffer
	a, err := armor.Encode(&revocation, openpgp.RevocationArmourType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write(packet); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	revocation.WriteByte('\n')
	laterRemoval, laterRevocation := filepath.Join(dir, "removal"), filepath.Join(dir, "revocation")
	for name, data := range map[string][]byte{laterRemoval: []byte(removal), laterRevocation: revocation.Bytes()} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, x := range map[string]struct{ material, removal, want string }{
		"the removal":    {w.material, laterRemoval, "the file of --removal is not the removal authorisation that was made at the birth of key A"},
		"the revocation": {laterRevocation, w.removal, "the file of --material is not the compromised revocation that was made at the birth of key A"},
	} {
		t.Run(name, func(t *testing.T) {
			w.t = t
			r := w.run(crTerm(czPIN), "--output", "json", "revoke", "A", "--reason", "compromised", "--material", x.material, "--removal", x.removal)
			if r.code != ExitRefused || !strings.Contains(r.stdout, `"`+ceremony.ReasonRevocationMismatch+`"`) || !strings.Contains(r.stderr, x.want) {
				t.Errorf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
			}
			if w.opened != 0 {
				t.Error("a card was opened")
			}
			if !maps.Equal(before, rvSnapshot(t, w.b.Dir)) {
				t.Error("the bundle changed")
			}
		})
	}
}

// A person's key takes no removal authorisation, and nothing else changed for it.
func TestCzAPersonsKeyTakesNoRemoval(t *testing.T) {
	b := rvBundle(t)
	before := rvSnapshot(t, b.Dir)
	args := append(rvArgs(t, b, "B", openpgp.Compromised), "--removal", filepath.Join(t.TempDir(), "x"))
	if r := rvRun(t, b, rvTyped(b, "B"), true, args...); r.code != ExitUsage || !strings.Contains(r.stderr, "--removal is for a root key of a company") {
		t.Errorf("(%d, %q)", r.code, r.stderr)
	}
	rvUnchanged(t, b, before)
}

// The material that the birth made is what the test gives, and the bundle holds none of it.
func TestCzTheBundleHoldsNoRevocationMaterial(t *testing.T) {
	w := czNew(t)
	if r := w.run(crTerm(czPIN), "revoke", "A", "--reason", files.ReasonCompromised, "--material", w.material, "--removal", w.removal); r.code != ExitOK {
		t.Fatalf("(%d, %q)", int(r.code), r.stderr)
	}
	data, err := os.ReadFile(w.material)
	if err != nil {
		t.Fatal(err)
	}
	for name, file := range rvSnapshot(t, w.b.Dir) {
		if bytes.Contains([]byte(file), data) {
			t.Errorf("%s holds the revocation file", name)
		}
	}
}
