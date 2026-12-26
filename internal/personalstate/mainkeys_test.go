package personalstate_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

var mkNow = severaltest.Born.AddDate(0, 1, 0)

func mkRead(t *testing.T, b *severaltest.Bundle) (*personalstate.State, error) {
	t.Helper()
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	return personalstate.Read(context.Background(), fsys)
}

func mkState(t *testing.T, b *severaltest.Bundle) *personalstate.State {
	t.Helper()
	st, err := mkRead(t, b)
	if err != nil {
		var e *personalstate.Error
		if errors.As(err, &e) && e.Report != nil {
			t.Fatalf("%v: %+v", err, e.Report.Failing())
		}
		t.Fatalf("%v", err)
	}
	return st
}

// mkBorn is a bundle whose adopted key had a signing subkey before the birth ceremony.
func mkBorn(t *testing.T) *severaltest.Bundle {
	t.Helper()
	b := severaltest.New(t)
	b.Adopt()
	b.Bind("A", "sign", "signing", severaltest.Adopted.Add(time.Hour))
	b.Bind("A", "encrypt", "", severaltest.Adopted.Add(2*time.Hour))
	b.Birth()
	return b
}

func TestOneAdoptedKeyIsTheListOfOne(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	st := mkState(t, b)
	if st.SeveralKeys() || len(st.MainKeys) != 1 || st.MainKeys[0].Role != personalstate.RoleAdopted || !st.MainKeys[0].Active ||
		st.MainKeys[0].Fingerprint != st.Fingerprint || st.AdoptedState() != st || st.DueUnderPublished(mkNow) != nil {
		t.Errorf("%+v", st.MainKeys)
	}
	if r, err := st.RetirementAt(mkNow); err != nil || r != nil {
		t.Errorf("%+v %v", r, err)
	}
}

func TestTheMainKeysAfterTheBirth(t *testing.T) {
	st := mkState(t, mkBorn(t))
	var got []string
	for _, k := range st.MainKeys {
		got = append(got, k.Label+" "+string(k.Role)+map[bool]string{true: " active"}[k.Active]+" "+k.CardSerial)
	}
	want := []string{"A adopted ", "B published active " + severaltest.Serial, "C standby " + severaltest.Serial}
	if !slices.Equal(got, want) {
		t.Fatalf("keys %q, want %q", got, want)
	}
	a, p := st.Adopted(), st.Published()
	// the members of one key are those of the active one, and the adopted key's are still there for the key file
	if st.Label != "B" || st.Fingerprint != p.Fingerprint || len(st.Subkeys) != 0 || st.CertificateSHA256 != p.CertificateSHA256 {
		t.Errorf("the active key: %s %s %d subkeys", st.Label, st.Fingerprint, len(st.Subkeys))
	}
	of := st.AdoptedState()
	if of.Label != "A" || of.Fingerprint != a.Fingerprint || len(of.Subkeys) != 2 || of.Revocations["superseded"] == p.Revocations["superseded"] || st.Label != "B" {
		t.Errorf("the adopted key: %s %d subkeys", of.Label, len(of.Subkeys))
	}
	if !p.MadeAt.Equal(severaltest.Born) || p.Row != 2 || !p.HasEnd || p.Revoked {
		t.Errorf("%+v", p)
	}
	if st.Sets[len(st.Sets)-1].Kind != personalstate.KindBirth || st.Facts.Phase() != personalstate.PhaseChanged {
		t.Errorf("sets %+v", st.Sets)
	}
}

func TestWhatIsDueUnderThePublishedKey(t *testing.T) {
	b := mkBorn(t)
	d := mkState(t, b).DueUnderPublished(mkNow)
	if d.Label != "B" || !slices.Equal(d.Delegations, []string{"delegations/signing"}) || !d.Encryption {
		t.Fatalf("%+v", d)
	}
	b.Bind("B", "sign", "signing", mkNow.Add(-2*time.Hour))
	b.Bind("B", "encrypt", "", mkNow.Add(-time.Hour))
	st := mkState(t, b)
	if d := st.DueUnderPublished(mkNow); len(d.Delegations) != 0 || d.Encryption {
		t.Errorf("%+v", d)
	}
	// an encryption subkey that ended is due again
	if d := st.DueUnderPublished(mkNow.AddDate(2, 0, 0)); !d.Encryption {
		t.Errorf("%+v", d)
	}
}

func TestWhenTheAdoptedKeyMayRetire(t *testing.T) {
	b := mkBorn(t)
	retirement := func(at time.Time) *personalstate.Retirement {
		t.Helper()
		r, err := mkState(t, b).RetirementAt(at)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	ends := time.Date(2026, 9, 1, 10, 0, 0, 0, time.UTC)
	r := retirement(ends.Add(-time.Second))
	if r.Label != "A" || r.Under != "B" || !r.OverlapEnds.Equal(ends) || r.Over || strings.Join(r.Missing, " ") != "sign authenticate encrypt" {
		t.Fatalf("%+v", r)
	}
	if !retirement(ends).Over {
		t.Error("the overlap is over at its end")
	}
	b.Bind("B", "sign", "signing", mkNow.Add(-3*time.Hour))
	b.Bind("B", "encrypt", "", mkNow.Add(-2*time.Hour))
	if got := retirement(mkNow).Missing; strings.Join(got, " ") != "authenticate" {
		t.Errorf("missing %q", got)
	}
	b.Bind("B", "authenticate", "ssh", mkNow.Add(-time.Hour))
	if got := retirement(mkNow).Missing; len(got) != 0 {
		t.Errorf("missing %q", got)
	}
}

// mkBirth is a bundle that was born with the root files of the born keys changed by edit.
func mkBirth(t *testing.T, edit func(*files.RootJSON)) *severaltest.Bundle {
	t.Helper()
	b := severaltest.New(t)
	b.Adopt()
	b.EditRoot = edit
	b.Birth()
	return b
}

func TestABornRootFileIsHeldToTheAdoptionTheCertificateAndTheRecord(t *testing.T) {
	for words, edit := range map[string]func(*files.RootJSON){
		"test mark":     func(r *files.RootJSON) { r.Test = true },
		"creation time": func(r *files.RootJSON) { r.OpenPGPCreated = severaltest.Born.Format(time.RFC3339) },
		"revocations": func(r *files.RootJSON) {
			r.Revocations[files.ReasonCompromised] = files.Digest([]byte("other"))
		},
	} {
		t.Run(words, func(t *testing.T) {
			if _, err := mkRead(t, mkBirth(t, edit)); err == nil || !strings.Contains(err.Error(), words) {
				t.Errorf("%v", err)
			}
		})
	}
}

func TestTheOverlapStartsAtTheLaterTimeOfTheBirth(t *testing.T) {
	for name, c := range map[string]struct {
		created, ends time.Time
	}{
		// the certification is signed at Born, and the history carries no signature
		"an earlier time in the root file": {severaltest.Born.AddDate(0, -2, 0), severaltest.Born.AddDate(0, 6, 0)},
		"a later time in the root file":    {severaltest.Born.AddDate(0, 0, 3), severaltest.Born.AddDate(0, 6, 3)},
	} {
		t.Run(name, func(t *testing.T) {
			b := mkBirth(t, func(r *files.RootJSON) { r.CreatedAt = c.created.Format(time.RFC3339) })
			r, err := mkState(t, b).RetirementAt(mkNow)
			if err != nil || !r.OverlapEnds.Equal(c.ends) {
				t.Errorf("%+v %v", r, err)
			}
		})
	}
}

func TestNothingIsDueUnderARevokedPublishedKey(t *testing.T) {
	st := mkState(t, mkBorn(t))
	st.Published().Revoked = true
	if d := st.DueUnderPublished(mkNow); d != nil {
		t.Errorf("%+v", d)
	}
}

func TestAFileUnderRootsThatNoRecordListsIsRefusedWithSeveralKeys(t *testing.T) {
	for _, path := range []string{"roots/B/note.txt", "roots/C/attestation/note.txt", "roots/D/root.json"} {
		t.Run(path, func(t *testing.T) {
			b := mkBorn(t)
			p := filepath.Join(b.Dir, filepath.FromSlash(path))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			quWrite(t, p, []byte("x"))
			if _, err := mkRead(t, b); err == nil || !strings.Contains(err.Error(), "no ceremony record lists") {
				t.Errorf("%v", err)
			}
		})
	}
}
