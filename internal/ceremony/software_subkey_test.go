package ceremony_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The tests of the signing subkey of a software key on a day-to-day card. The names have Software.

const sbDelegation = "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\ncard: %s\ntouch: on\n"

// sbLife is a born software key whose policy takes a key on a card.
func sbLife(t *testing.T) *rkW {
	t.Helper()
	m, _, _ := sbBorn(t)
	m.write("ritueel.yaml", strings.Replace(sbSettings, "stores: [piv]", "stores: [piv, openpgp-card]", 1))
	m.console.Reset()
	return &rkW{mrW: m, rootPIN: bytes.Clone(mmkPINs[0])}
}

// sbSign sets up a new day card and binds one signing subkey on it under the published key.
func (w *rkW) sbSign(card, serial, name string) {
	t := w.t
	t.Helper()
	w.suCard(card, serial, "")
	w.day = cdNewCard(t, w.now, openpgpcardtest.Options{Serial: serial, AdminPIN: "12345678"})
	number, err := strconv.ParseInt(serial, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	w.day.proof = func(f attesttest.CardFields) attesttest.CardFields {
		return f.With(attesttest.CardSerial, attesttest.Integer(t, number))
	}
	w.ride, w.asNew = nil, true
	if _, _, err := w.suRun(&suHand{card: w.day.card}, suPerson()); err != nil {
		t.Fatalf("the set-up of the card %s: %v\n%s", card, err, w.console)
	}
	sbWords(t, "the set-up", w.console.String())
	w.day.sealed = []string{suPass}
	w.write("want/delegations/"+name+".yaml", strings.Replace(sbDelegation, "%s", card, 1))
	w.ride = w.inputs
	if _, _, err := w.planRun(); err != nil {
		t.Fatalf("the binding on the card %s: %v\n%s", card, err, w.console)
	}
	w.cgW.again = true
	w.clean("after the binding")
	sbWords(t, "the binding", w.console.String())
	w.console.Reset()
}

// sbKeyring holds the keyring file of the newest set to what a software key publishes: two release primaries, and the subkeys that the certificate of the
// published key has. It returns how many those are.
func (w *rkW) sbKeyring() (subkeys int) {
	t := w.t
	t.Helper()
	st := w.state()
	ring := w.read(st.SetDir + "/keyring.gpg")
	primaries, err := openpgp.WithoutSubkeys(ring)
	if err == nil {
		_, err = openpgp.ReadKeyring(primaries, []openpgp.KeyringEntry{{Label: "B", Fingerprint: st.MainKeys[0].Fingerprint},
			{Label: "C", Fingerprint: st.MainKeys[1].Fingerprint}})
	}
	if err != nil {
		t.Fatalf("the keyring: %v", err)
	}
	if !bytes.Contains(ring, st.Published().OwnCertificate) {
		t.Error("the keyring does not hold the certificate of the published key as it is")
	}
	own := st.Published().OwnCertificate
	held, err := openpgp.ParseHeldDigest(fmt.Sprintf("%x", sha256.Sum256(own)))
	if err != nil {
		t.Fatal(err)
	}
	k, err := openpgp.ReadForeignCertificate(own, held)
	if err != nil {
		t.Fatalf("the certificate of the published key: %v", err)
	}
	subkeys = len(k.Subkeys)
	sbGnuPG(t, filepath.Join(w.dir(), filepath.FromSlash(st.SetDir), "keyring.gpg"), sbUserB, sbUserC)
	return subkeys
}

func TestTheSigningKeyOfASoftwareKeyOnACard(t *testing.T) {
	w := sbLife(t)
	before := w.state().Published().OwnCertificate
	w.sbSign("day-rel", suSerial, "release")
	if bytes.Equal(before, w.state().Published().OwnCertificate) {
		t.Fatal("the published key has no subkey")
	}
	if n := w.sbKeyring(); n != 1 {
		t.Errorf("the published key has %d subkeys", n)
	}
	if f := w.suFind(); len(f.Applies) != 0 {
		t.Errorf("something is due: %v, %v", f.Applies, f.Notes)
	}
	for _, args := range [][]string{{"status"}, {"check", "history"}} {
		out := w.cli("", args...)
		if out.code != 0 {
			t.Errorf("%v: %d %s %s", args, out.code, out.stdout, out.stderr)
		}
		sbWords(t, strings.Join(args, " "), out.stdout+out.stderr)
		t.Log(out.stdout)
	}

	// the yearly renewal
	w.now = w.now.AddDate(0, 10, 0)
	rn := &rnW{rkW: w, bound: w.now.AddDate(0, -10, 0)}
	rp, rfound := rn.plan()
	if _, err := rn.renew(rp, rfound); err != nil {
		t.Fatalf("the renewal: %v\n%s", err, w.console)
	}
	w.clean("after the renewal")
	sbWords(t, "the renewal", w.console.String())
	w.sbKeyring()
}

// A new signing key is bound on another card while the old one lives, and the old one is ended with its card: the keyring file holds both, the old
// one with its revocation.
func TestTheSigningKeyOfASoftwareKeyIsReplacedAndEnded(t *testing.T) {
	w := sbLife(t)
	w.sbSign("day-rel", suSerial, "release")
	w.now = w.now.AddDate(0, 6, 0)
	w.sbSign("day-two", "23456789", "release-two")
	if n := w.sbKeyring(); n != 2 {
		t.Fatalf("the published key has %d subkeys", n)
	}
	w.now = w.now.Add(time.Hour)
	if _, err := rvRun(w.cgW, "day-rel", w.inputs); err != nil {
		t.Fatalf("the revocation of the card: %v\n%s", err, w.console)
	}
	w.clean("after the revocation")
	rvNothingLeft(w.cgW, suSerial)
	if n := w.sbKeyring(); n != 2 {
		t.Errorf("the revoked subkey left the keyring: %d subkeys", n)
	}
	// the delegation of the lost card is left out, and nothing more is due
	if f := w.suFind(); len(f.Applies) != 0 {
		t.Errorf("something is due: %v, %v", f.Applies, f.Notes)
	}
	out := w.cli("", "status")
	if out.code != 0 || !strings.Contains(out.stdout, "revoked") {
		t.Errorf("status: %d %s %s", out.code, out.stdout, out.stderr)
	}
}

// A main key of a software key is not extended yet: the renewal and the binding that would need it say so.
func TestAMainKeyOfASoftwareKeyIsNotExtendedYet(t *testing.T) {
	w := sbLife(t)
	w.sbSign("day-rel", suSerial, "release")
	born := w.now
	w.now = born.AddDate(0, 10, 0)
	rn := &rnW{rkW: w, bound: born}
	p, found := rn.plan()
	if _, err := rn.renew(p, found); err != nil {
		t.Fatalf("the first renewal: %v\n%s", err, w.console)
	}
	// the next binding would end after the main key
	w.now = born.AddDate(0, 26, 0)
	found, err := w.find()
	if err != nil || !found.Renews() {
		t.Fatalf("no renewal: %v, %v", found, err)
	}
	if _, err = ceremony.MakeRenewalPlan(found, w.env("")); !errors.Is(err, ceremony.ErrNotBuilt) || !strings.Contains(err.Error(), "extending it is not built") {
		t.Errorf("the renewal: %v", err)
	}
	if _, err = ceremony.Find(context.Background(), ceremony.FindInput{FS: w.fs(), Now: func() time.Time { return w.now }, With: "root-b"}); err == nil {
		t.Error("the visit of the standby's card is planned")
	}
}

// What a software key does not have below it is refused.
func TestASoftwareKeyRefusesAnotherSigningKey(t *testing.T) {
	w := sbLife(t)
	w.suCard("day-rel", suSerial, "")
	for name, c := range map[string]struct{ body, says string }{
		"no card":        {"version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\n", "not on a card"},
		"authentication": {"version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: authenticate\ncard: day-rel\ntouch: on\n", "signing subkeys only"},
		"a root card":    {"version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\ncard: root-a\ntouch: on\n", "day-to-day card"},
		"no such card":   {"version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\ncard: other\ntouch: on\n", "no card file"},
	} {
		w.write("want/delegations/release.yaml", c.body)
		found, err := w.find()
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: planned %v, %v", name, found, err)
		}
	}
}

// The signing key of a software key is on a card: a request for a key in a file is refused, also when the policy takes such a store.
func TestASoftwareKeyRefusesASigningKeyInAFile(t *testing.T) {
	w := sbLife(t)
	w.write("ritueel.yaml", strings.Replace(sbSettings, "stores: [piv]", "stores: [piv, openpgp-card, software]", 1))
	w.suCard("day-rel", suSerial, "")
	w.write("want/delegations/release.yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\ncard: day-rel\n")
	w.putRequest("release", exporttest.Request(t, w.state().Published().OwnCertificate, "sign", w.now.Add(-time.Minute)))
	w.now = w.now.Add(time.Hour)
	found, err := w.find()
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	p, err := ceremony.MakeBindingPlan(context.Background(), found, ceremony.ChangeInputs{}, w.env(""))
	if err == nil || !strings.Contains(err.Error(), "on a card") {
		t.Errorf("planned %v, %v", p, err)
	}
}
