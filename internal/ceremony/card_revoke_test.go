package ceremony_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/wanted"
)

// The tests of the revocation of the subkeys of a lost card. The names have CardRevocation.

var (
	crvOld   = severaltest.Card{Name: "day-old", Serial: "7000002"}
	crvNew   = severaltest.Card{Name: "day-new", Serial: "7000001"}
	crvOther = severaltest.Card{Name: "spare", Serial: "7000003"}
	crvAt    = severaltest.Born.Add(48 * time.Hour)
)

type crvW struct {
	b *severaltest.Bundle
	// old is the subkey of the old card, sign and auth those of the new one, other that of the spare.
	old, sign, auth, other string
}

func crvBundle(t *testing.T) *crvW {
	t.Helper()
	t.Cleanup(wanted.SetCardBornKeys(true))
	b := severaltest.New(t)
	w := &crvW{b: b}
	b.Adopt()
	w.old = b.BindCard("A", "authenticate", "ssh", crvOld, false, severaltest.Adopted.Add(time.Hour))
	b.Birth()
	after := severaltest.Born.Add(time.Hour)
	w.sign = b.BindCard("B", "sign", "daily-2", crvNew, true, after)
	w.auth = b.BindCard("B", "authenticate", "ssh-2", crvNew, true, after.Add(time.Hour))
	w.other = b.BindCard("B", "sign", "daily-3", crvOther, false, after.Add(2*time.Hour))
	return w
}

func (w *crvW) judge(t *testing.T, card string) (*ceremony.CardRevocation, error) {
	t.Helper()
	fsys, err := fsx.OpenFS(w.b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	return ceremony.JudgeCardRevocation(context.Background(), fsys, card, openpgp.Compromised, crvAt)
}

func (w *crvW) cardFile(t *testing.T, name, serial string) {
	t.Helper()
	dir := filepath.Join(w.b.Dir, "want", "cards")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := "version: 1\nserial: \"" + serial + "\"\nkind: day-to-day\napplications: [openpgp]\n"
	if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func crvRefused(t *testing.T, err error, reason, says string) {
	t.Helper()
	var r *ceremony.RefusedError
	if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{reason}) || !strings.Contains(r.Msg, says) {
		t.Errorf("want %s with %q: %v", reason, says, err)
	}
}

func crvNames(c *ceremony.CardRevocation) []string {
	var out []string
	for _, s := range c.Subkeys {
		out = append(out, s.Fingerprint)
	}
	return out
}

func TestTheCardRevocationOfAPublishedKeyCard(t *testing.T) {
	w := crvBundle(t)
	// No card file stands: the history's own name is enough, as is the serial.
	for _, card := range []string{"day-new", crvNew.Serial} {
		c, err := w.judge(t, card)
		if err != nil {
			t.Fatalf("%s: %v", card, err)
		}
		if c.UnderAdopted() || c.By.Label != "B" || c.By.CardSerial != severaltest.Serial || !slices.Equal(crvNames(c), []string{w.sign, w.auth}) {
			t.Fatalf("%s: %+v by %s", card, c.Subkeys, c.By.Label)
		}
	}
	c, err := w.judge(t, "day-new")
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Join(c.Words(), "\n")
	for _, want := range []string{"serial " + crvNew.Serial, "compromised", "root card, serial " + severaltest.Serial,
		"sign, delegation daily-2: subkey " + w.sign, "authenticate, delegation ssh-2: subkey " + w.auth, "encryption_generation"} {
		if !strings.Contains(words, want) {
			t.Errorf("the words lack %q:\n%s", want, words)
		}
	}
}

func TestTheCardRevocationOfAnOldCardIsByTheAdoptedKey(t *testing.T) {
	w := crvBundle(t)
	c, err := w.judge(t, "day-old")
	if err != nil {
		t.Fatal(err)
	}
	if !c.UnderAdopted() || c.By.Label != "A" || !slices.Equal(crvNames(c), []string{w.old}) || !strings.Contains(c.Words()[0], "key file") {
		t.Fatalf("%+v by %s: %v", c.Subkeys, c.By.Label, c.Words())
	}
}

func TestTheCardRevocationRefuses(t *testing.T) {
	w := crvBundle(t)
	_, err := w.judge(t, "nothing")
	crvRefused(t, err, ceremony.ReasonNoSuchCard, "wrote a card nothing")
	_, err = w.judge(t, "7000009")
	crvRefused(t, err, ceremony.ReasonNoSuchCard, "7000009")
	_, err = w.judge(t, severaltest.Serial)
	crvRefused(t, err, ceremony.ReasonRootCardRevoke, "ritueel revoke KEY")

	// A card file of today that names another card than the history did is not guessed at.
	w.cardFile(t, "day-new", crvOther.Serial)
	_, err = w.judge(t, "day-new")
	crvRefused(t, err, ceremony.ReasonCardName, crvNew.Serial+", "+crvOther.Serial)
	if _, err := w.judge(t, crvNew.Serial); err != nil {
		t.Errorf("by serial: %v", err)
	}

	// Revoked already.
	w.b.Revoke("B", crvAt.Add(-time.Hour), w.sign, w.auth)
	_, err = w.judge(t, crvNew.Serial)
	crvRefused(t, err, ceremony.ReasonNothingToRevoke, "left to revoke")

	// A reason that the subkeys of a card are not revoked with.
	fsys, err := fsx.OpenFS(w.b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	_, err = ceremony.JudgeCardRevocation(context.Background(), fsys, crvOther.Serial, openpgp.Retired, crvAt)
	crvRefused(t, err, ceremony.ReasonRevocationReason, "compromised or superseded")
	_, err = ceremony.JudgeCardRevocation(context.Background(), fsys, crvOther.Serial, openpgp.Compromised, severaltest.Born)
	crvRefused(t, err, ceremony.ReasonTimeBeforeKey, "clock")
}

func TestTheCardRevocationAfterATakeoverAndAfterTheEnd(t *testing.T) {
	w := crvBundle(t)
	// Years later every subkey of the old card ended, with the adopted key.
	fsys, err := fsx.OpenFS(w.b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	_, err = ceremony.JudgeCardRevocation(context.Background(), fsys, crvOld.Serial, openpgp.Compromised, crvAt.AddDate(5, 0, 0))
	crvRefused(t, err, ceremony.ReasonNothingToRevoke, "left to revoke")

	w.b.RevokeKey("B", openpgp.Compromised)
	_, err = w.judge(t, "day-new")
	crvRefused(t, err, ceremony.ReasonNothingToRevoke, "under the revoked key B have nothing left to revoke")
}

func TestTheCardRevocationWithOneSubkeyOfTwoRevoked(t *testing.T) {
	w := crvBundle(t)
	w.b.Revoke("B", crvAt.Add(-time.Hour), w.sign)
	c, err := w.judge(t, "day-new")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(crvNames(c), []string{w.auth}) {
		t.Errorf("%+v", c.Subkeys)
	}
}
