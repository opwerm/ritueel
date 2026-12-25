package status

import (
	"context"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// bornState is the state of a bundle whose adopted key had an encryption subkey before the birth ceremony, and the
// fingerprint of that subkey.
func bornState(t *testing.T) (*severaltest.Bundle, *personalstate.State, string) {
	t.Helper()
	b := severaltest.New(t)
	b.Adopt()
	b.Bind("A", "encrypt", "", severaltest.Adopted.AddDate(0, 0, 1))
	b.Birth()
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	st, err := personalstate.Read(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	return b, st, st.Adopted().Subkeys[0].Fingerprint
}

func TestARestoreReportOfTheAdoptedKeyCountsAfterTheBirth(t *testing.T) {
	b, st, _ := bornState(t)
	at := severaltest.Born.AddDate(0, 1, 0)
	for label, counts := range map[string]bool{"A": true, "B": false} {
		rep := &files.RestoreReport{FinishedAt: at.Format("2006-01-02T15:04:05Z07:00"), Fingerprint: b.Fingerprint(label), LastRecordSHA256: st.Last, Outcome: files.ReportPassed}
		r := judge(t, Input{State: st, Reports: listing(rep)}, at)
		if (r.Restore != nil) != counts {
			t.Errorf("a report of %s: %+v", label, r.Restore)
		}
	}
}

func TestAnEncryptionKeyUnderTheAdoptedKeyIsInACertificateAfterTheBirth(t *testing.T) {
	_, st, sub := bornState(t)
	at := severaltest.Born.AddDate(0, 1, 0)
	for fingerprint, found := range map[string]bool{sub: true, other: false} {
		st.Facts.Encryption.Current = &personalstate.EncryptionKey{Fingerprint: fingerprint}
		r := judge(t, Input{State: st, Reports: listing()}, at)
		if slices.Contains(names(r), "alert root "+NameEncryptionKeyNotInCertificate) == found {
			t.Errorf("%s: %q", fingerprint, names(r))
		}
	}
}

func TestNoDateOfTheMainKeysIsJudgedWithAClockBeforeTheAdoption(t *testing.T) {
	_, st, _ := bornState(t)
	r := judge(t, Input{State: st, Reports: listing()}, severaltest.Adopted.AddDate(-1, 0, 0))
	if len(r.MainKeys) != 3 || r.Due != nil || r.Retirement != nil {
		t.Errorf("%d keys, %+v %+v", len(r.MainKeys), r.Due, r.Retirement)
	}
}
