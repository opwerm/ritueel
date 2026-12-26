package status

import (
	"context"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

func TestTheFindingsAfterATakeover(t *testing.T) {
	at := severaltest.Born.AddDate(0, 1, 0)
	read := func(b *severaltest.Bundle) *personalstate.State {
		t.Helper()
		fsys, err := fsx.OpenFS(b.Dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = fsys.Close() })
		st, err := personalstate.Read(context.Background(), fsys)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	of := func(st *personalstate.State) []string {
		t.Helper()
		return slices.DeleteFunc(names(judge(t, Input{State: st, Reports: listing()}, at)), func(n string) bool {
			return !strings.Contains(n, "former-key-") && !strings.Contains(n, "standby") && !strings.Contains(n, "encryption")
		})
	}
	for reason, level := range map[openpgp.Reason]string{openpgp.Compromised: "critical", openpgp.Superseded: "alert"} {
		b := severaltest.New(t)
		b.Adopt()
		b.Birth()
		b.Load(severaltest.Card{Name: "day", Serial: "7000001"}, b.Make("B", 1, at))
		b.RevokeKey("B", reason)
		st := read(b)
		// The encryption key that was made under B is not a fault of the bundle.
		eq(t, reason.Text, of(st), level+" root "+NameFormerKeyRevoked, "alert root "+NameStandbyDue)
		// Two of the three are not enough.
		st.MainKeys[2].Subkeys = []personalstate.Subkey{{Capabilities: []string{"sign", "authenticate"}, Created: severaltest.Born}}
		eq(t, reason.Text+", two bound", of(st), level+" root "+NameFormerKeyRevoked, "alert root "+NameStandbyDue)
		// With sign, authenticate and encrypt live under C the former key has no finding.
		st.MainKeys[2].Subkeys = []personalstate.Subkey{{Capabilities: []string{"sign", "authenticate", "encrypt"}, Created: severaltest.Born}}
		eq(t, reason.Text+", all bound", of(st), "alert root "+NameStandbyDue)
	}
	// C is revoked after it took over and no standby is left: B is published again, revoked, and that is critical.
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	b.RevokeKey("B", openpgp.Compromised)
	b.RevokeKey("C", openpgp.Compromised)
	r := judge(t, Input{State: read(b), Reports: listing()}, at)
	eq(t, "no key left", slices.DeleteFunc(names(r), func(n string) bool { return !strings.Contains(n, "revoked") && !strings.Contains(n, "standby") }),
		"critical root "+NameKeyRevoked, "alert root "+NameStandbyKeyRevoked)
	if r.Due != nil {
		t.Errorf("something is due under a revoked key: %+v", r.Due)
	}
	// An encryption key that C made while it was published is no fault of the bundle once C is revoked.
	b = severaltest.New(t)
	b.Adopt()
	b.Birth()
	b.RevokeKey("B", openpgp.Compromised)
	b.Load(severaltest.Card{Name: "day", Serial: "7000001"}, b.Make("C", 1, at))
	b.RevokeKey("C", openpgp.Compromised)
	if got := names(judge(t, Input{State: read(b), Reports: listing()}, at)); slices.ContainsFunc(got, func(n string) bool { return strings.Contains(n, NameEncryptionKeyNotInCertificate) }) {
		t.Errorf("the encryption key of C: %q", got)
	}
}
