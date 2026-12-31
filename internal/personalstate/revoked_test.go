package personalstate_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

func TestASubkeyThatIsRevokedIsNotLiveAndItsKeysStayKnown(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	old := b.BindCard("A", "authenticate", "ssh", severaltest.Card{Name: "day-old", Serial: "7000002"}, false, severaltest.Adopted.Add(time.Hour))
	b.Birth()
	at := severaltest.Born
	sign := b.BindCard("B", "sign", "new-signing", severaltest.Card{Name: "day-new", Serial: "7000001"}, true, at.Add(time.Hour))
	made := b.Make("B", 2, at.Add(3*time.Hour))
	before := mkState(t, b)

	b.Revoke("B", mkNow, sign, made.Fingerprint)
	b.Revoke("A", mkNow, old)
	st := mkState(t, b)
	for fp, key := range map[string]*personalstate.MainKey{sign: st.Published(), made.Fingerprint: st.Published(), old: st.Adopted()} {
		if !slices.ContainsFunc(key.Subkeys, func(s personalstate.Subkey) bool { return s.Fingerprint == fp && s.Revoked }) {
			t.Errorf("%s is not revoked under %s", fp, key.Label)
		}
	}
	if d := st.DueUnderPublished(mkNow.Add(time.Hour)); !d.Encryption || !slices.Equal(d.Capabilities, []string{"sign", "authenticate", "encrypt"}) {
		t.Errorf("due %+v", d)
	}
	if cur := st.EncryptionOf(st.Published()).Current; cur == nil || cur.Fingerprint != made.Fingerprint {
		t.Errorf("the backup of the revoked encryption subkey is not known: %+v", cur)
	}
	if !slices.Equal(st.OldCards, before.OldCards) || !st.OldCard("7000002") || st.OldCard("7000001") {
		t.Errorf("old cards %v, before %v", st.OldCards, before.OldCards)
	}
	if st.Adopted().Active || !st.Published().Active || st.Fingerprint != st.Published().Fingerprint {
		t.Error("the roles changed")
	}
}

func TestARevocationThatAddsASubkeyIsRefused(t *testing.T) {
	for _, label := range []string{"A", "B"} {
		b := mkBorn(t)
		b.BindAsRevocation(label, severaltest.Born.Add(time.Hour))
		if _, err := mkRead(t, b); err == nil || !strings.Contains(err.Error(), "only revokes subkeys") {
			t.Errorf("%s: %v", label, err)
		}
	}
}

// The history holds each record that adds a subkey to its plan, so a record alone gives no state.
func TestAnAddedSubkeyWithoutAPlanIsRefused(t *testing.T) {
	b := mkBorn(t)
	b.AddWithoutPlan("B", severaltest.Born.Add(time.Hour))
	if _, err := mkRead(t, b); err == nil || !strings.Contains(err.Error(), "the history is not clean") {
		t.Errorf("%v", err)
	}
}

func TestARevocationWithOneKeyIsNotJudged(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.Bind("A", "sign", "signing", severaltest.Adopted.Add(time.Hour))
	st := mkState(t, b)
	b.Revoke("A", mkNow, st.Subkeys[len(st.Subkeys)-1].Fingerprint)
	if _, err := mkRead(t, b); !errors.Is(err, personalstate.ErrNotJudged) {
		t.Errorf("want not judged: %v", err)
	}
}
