//go:build linux

package cli

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
)

// The adding of a root key to a company's root through the command, after its birth through the command: the request for the
// secrets of the new card and its answer, the plan, and the run with three cards at a pseudo terminal.

const (
	coPUKC = "qm7rt2xz"
	coKeyC = "0102030405060708a1b2c3d4e5f607182930313233343536"
	// coRequestC is the folder of the request for the secrets of the third card.
	coRequestC = "requests/card-secrets-root-c/"
)

// third gives the run a third root card that a bundle of another person adopted. The personal bundle of this test adopts a card
// only for a main key of its own, and both of those have one.
func (k *coRig) third() {
	t, m := k.m.k.c.t, k.m
	t.Helper()
	key, err := hex.DecodeString(coKeyC)
	if err != nil {
		t.Fatal(err)
	}
	usb := mgmtcardtest.Supported &^ uint16(mgmtapp.AppOTP)
	m.cards[303] = rootcardtest.New(t, rootcardtest.Options{Serial: 303, PIN: mkbPINNew, PUK: coPUKC, ManagementKey: key, ManagementKeyTouch: true})
	m.mg[303] = mgmtcardtest.New(mgmtcardtest.Options{Serial: 303, USB: &usb, NFC: &usb})
	m.ports["1-3"], m.cardsPlugged = 303, []string{"1-1", "1-2", "1-3"}
}

// answered puts the answer of that other bundle beside the request.
func (k *coRig) answered() {
	t := k.m.k.c.t
	t.Helper()
	answer, err := software.SealCardSecrets([]byte(coHandC), &software.CardSecrets{Card: "root-c", Serial: "303", Generation: 1, Ceremony: "20260101T000000Z-apply",
		Secrets: []software.CardSecret{software.NewCardSecret(software.ApplicationPIV, software.SecretPUK, []byte(coPUKC)),
			software.NewCardSecret(software.ApplicationPIV, software.SecretManagementKey, []byte(coKeyC))}})
	if err != nil {
		t.Fatal(err)
	}
	coEdit(t, k.dir, coRequestC+"card-secrets-root-c.card-secrets.age", "", string(answer))
}

func TestACompanyRootThroughTheCommandGetsAnotherKey(t *testing.T) {
	k := coNew(t)
	path, digest := k.plan()
	if r, shown := k.atTerminal("apply", path, "--confirm", digest, "--revocation-dir", k.revDir); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q, %q)", int(r.code), shown, r.stdout)
	}
	k.m.k.c.now = k.m.k.c.now.AddDate(0, 3, 0)
	k.third()

	// the wanted files ask for it, and the secrets of its card come first
	coEdit(t, k.dir, "ritueel.yaml", "  - {label: B, card: root-b}\n", "  - {label: B, card: root-b}\n  - {label: C, card: root-c, replaces: A, overlap_until: \""+
		k.m.k.c.now.AddDate(0, 0, 40).Format(time.DateOnly)+"\"}\n")
	coEdit(t, k.dir, "want/cards/root-c.yaml", "", "version: 1\nserial: \"303\"\nkind: root\napplications: [piv]\nother_rows: [2]\n")
	// a card is named for a signature, and the request signs nothing
	for _, args := range [][]string{{"apply", "--plan-only", "--with", "root-b", "--reason", "why"}, {"apply", "--with", "root-b", "--reason", "why"}, {"apply", "--reason", "why"}} {
		if r := k.do(nil, args...); r.code != ExitUsage || !strings.Contains(r.stderr, "--with") || !strings.Contains(r.stderr, "--reason") {
			t.Errorf("%v before the answer: (%d, %q, %q)", args, int(r.code), r.stdout, r.stderr)
		}
		if _, err := os.Stat(filepath.Join(k.dir, coRequestC)); !os.IsNotExist(err) {
			t.Fatalf("%v wrote the request: %v", args, err)
		}
	}
	for _, x := range []struct {
		args []string
		want string
	}{
		{[]string{"apply", "--plan-only"}, "the new root key C"},
		{[]string{"apply"}, "the new root key C"},
	} {
		if r := k.do(nil, x.args...); r.code != ExitOK || !strings.Contains(r.stdout, x.want) {
			t.Fatalf("%v before the answer: (%d, %q, %q)", x.args, int(r.code), r.stdout, r.stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(k.dir, coRequestC+"card-secrets-root-c.card-secrets.json")); err != nil {
		t.Fatal(err)
	}
	if h := k.do(nil, "status"); !strings.Contains(h.stdout, "the root key C that ritueel.yaml asks for is not made yet") || strings.Contains(h.stdout, nothingDueLine) {
		t.Errorf("status before the adding: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	k.answered()

	for _, x := range []struct {
		args []string
		want string
	}{
		{[]string{"apply", "--plan-only", "--key-dir", t.TempDir()}, "leave --key-dir out"},
		{[]string{"apply", "--plan-only", "--import", "key.asc"}, "leave --import out"},
		{[]string{"apply", "--plan-only", "--with", "root-b"}, "root-b is not the card of the year"},
		{[]string{"apply"}, "apply of a new root key needs --revocation-dir DIR"},
		{[]string{"apply", "--revocation-dir", t.TempDir()}, "run it at a terminal"},
		{[]string{"apply", "--revocation-dir", t.TempDir(), "--key-dir", t.TempDir()}, "adds a root key to a company's root, and it reads and writes no key file"},
		{[]string{"apply", "--revocation-dir", t.TempDir(), "--card-port", "1-3"}, "uses every root card of the company"},
		{[]string{"apply", "--revocation-dir", t.TempDir(), "--recovery-software", "pair.age"}, "leave the flag out"},
	} {
		if r := k.do(nil, x.args...); r.code == ExitOK || !strings.Contains(r.stderr, x.want) {
			t.Errorf("%v: (%d, %q)", x.args, int(r.code), r.stderr)
		}
	}

	k.m.k.c.now = k.m.k.c.now.Add(time.Second)
	if r := k.do(nil, "apply", "--plan-only"); r.code != ExitOK ||
		!strings.Contains(r.stderr, "needs 3 root cards, one after the other: root-a (key A), root-b (key B) and the new card root-c") {
		t.Errorf("the words of the plan: (%d, %q)", int(r.code), r.stderr)
	}
	path, digest = k.plan()
	added := t.TempDir()

	// a card that is not ready stops the run before anything is written, and the person reads why
	ready := k.m.mg[303]
	k.m.mg[303] = mgmtcardtest.New(mgmtcardtest.Options{Serial: 303})
	if r, shown := k.atTerminal("apply", path, "--confirm", digest, "--revocation-dir", added); r.code != ExitFailure ||
		!strings.Contains(shown, "(OTP) of the root card root-c is on") || strings.Contains(shown, "internal error") {
		t.Errorf("with OTP on: (%d, %q)", int(r.code), shown)
	}
	k.m.mg[303] = ready

	k.sheets, k.typed = nil, nil
	r, shown := k.atTerminal("--output", "json", "apply", path, "--confirm", digest, "--revocation-dir", added)
	if r.code != ExitOK {
		t.Fatalf("the adding: (%d, %q, %q)", int(r.code), shown, r.stdout)
	}
	k.noSecret(r, k.revDir, added)
	out := apObject(t, r.stdout)
	roots, _ := out["roots"].([]any)
	if len(roots) != 1 || roots[0].(map[string]any)["label"] != "C" || fmt.Sprint(out["trust_sequence"]) != "2" {
		t.Errorf("the object: %v", out)
	}
	for _, want := range []string{"ceremony " + filepath.Base(filepath.Dir(path)) + " is recorded", "ritueel verify root-list"} {
		if !strings.Contains(shown, want) {
			t.Errorf("no %q in %q", want, shown)
		}
	}

	k.m.k.c.now = k.m.k.c.now.Add(time.Second)
	if h := k.do(nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	if h := k.do(nil, "apply"); h.code != ExitOK || !strings.Contains(h.stdout, "nothing to apply") {
		t.Errorf("after the adding: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	if h := k.do(nil, "status"); !strings.Contains(h.stdout, "root key C, on the card root-c") {
		t.Errorf("status: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	k.endsA()
}
