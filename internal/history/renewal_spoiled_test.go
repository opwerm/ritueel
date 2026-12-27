//go:build linux || darwin

package history_test

import (
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// A new signature of a renewal that does not verify makes the history fail, also when the journal and the record name
// exactly its bytes.
func TestARenewalWithASignatureThatDoesNotVerifyIsAFinding(t *testing.T) {
	for _, c := range []struct{ how, kind string }{
		{severaltest.BadDamaged, files.KindOpenPGPVouch},
		{severaltest.BadForged, files.KindOpenPGPVouch},
		{severaltest.BadDamaged, files.KindSubkeyBinding},
		{severaltest.BadForged, files.KindSubkeyBinding},
		{severaltest.BadDamaged, files.KindPrimarySelfSignature},
		{severaltest.BadForged, files.KindPrimarySelfSignature},
		{severaltest.BadBackSignature, files.KindSubkeyBinding},
	} {
		t.Run(c.how+" "+c.kind, func(t *testing.T) {
			w := rnBorn(t)
			r := w.all()
			// the signing subkey first: its binding is the one with a back-signature that is spoiled
			r.Subkeys = []severaltest.RenewedItem{w.sign, w.auth, w.enc}
			r.Self, r.Bad, r.BadKind = true, c.how, c.kind
			w.b.Renew(r)
			got := rvFindings(t, w.b)
			if got == "" {
				t.Fatal("the history is clean")
			}
			t.Log(got)
		})
	}
	// the control: a packet that is built again and says the same is taken
	for _, kind := range []string{files.KindSubkeyBinding, files.KindPrimarySelfSignature, files.KindOpenPGPVouch} {
		w := rnBorn(t)
		r := w.all()
		r.Subkeys = []severaltest.RenewedItem{w.sign, w.auth, w.enc}
		r.Self, r.Bad, r.BadKind = true, severaltest.BadNothing, kind
		w.b.Renew(r)
		rnClean(t, w.b, "built again: "+kind)
	}
}
