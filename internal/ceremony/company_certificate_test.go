//go:build linux || darwin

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
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
)

// The tests of a certificate root: a company's root without a GPG release key (record 0019, rules 1 to 3). The names start with ce.

// ceAsk turns the wanted files into those of a certificate root.
func ceAsk(t *testing.T, dir string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "ritueel.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cbWrite(t, dir, "ritueel.yaml", strings.Replace(string(data), "release_address: release@example.org\n", "certificate_only: true\n", 1))
	if err := os.Remove(filepath.Join(dir, "want", "roots", "openpgp.yaml")); err != nil {
		t.Fatal(err)
	}
}

func ceNew(t *testing.T, o ckOptions) *cwW {
	t.Helper()
	w := &cwW{crunW: crunNew(t, o), born: aoClock, pin: map[string]string{"101": cpPINA, "202": cpPINB}}
	ceAsk(t, w.dir)
	return w
}

// ceNoGPG holds that nothing of a GPG half stands in the bundle, on the cards or outside.
func ceNoGPG(t *testing.T, w *cwW) {
	t.Helper()
	for _, name := range append(w.files(), crunNames(t, w.out, ".")...) {
		if strings.HasSuffix(name, ".gpg") || strings.HasSuffix(name, ".asc") || strings.HasSuffix(name, "/slot-87.pem") {
			t.Errorf("%s stands", name)
		}
	}
	for _, at := range w.held() {
		if strings.HasSuffix(at, "/87") {
			t.Errorf("a key stands in %s", at)
		}
	}
}

func ceState(t *testing.T, w *cwW, at time.Time) *ceremony.CompanyState {
	t.Helper()
	insp, err := history.Inspect(context.Background(), pfOpen(t, w.dir))
	if err != nil {
		t.Fatal(err)
	}
	st, err := ceremony.ReadCompanyState(pfOpen(t, w.dir), insp.State, at)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestCeACertificateRootIsBornAndRenewed(t *testing.T) {
	for name, c := range map[string]struct {
		o                ckOptions
		touches, outside int
	}{
		"with recovery keys":    {ckOptions{both: true}, 17, 3},
		"without recovery keys": {ckOptions{noRecovery: true}, 11, 2},
	} {
		t.Run(name, func(t *testing.T) {
			w := ceNew(t, c.o)
			done, err := w.run(aoClock, nil)
			if err != nil {
				t.Fatalf("%v\n%s", err, w.console.String())
			}
			w.complete(done, 1)
			w.touches(c.touches)
			ceNoGPG(t, w)
			if got := crunNames(t, w.out, "."); len(got) != c.outside {
				t.Errorf("outside %q", got)
			}
			if want := []string{"101 x509-root", "202 x509-root"}; !slices.Equal(w.opened, want) {
				t.Errorf("opened %q", w.opened)
			}
			if p := w.crunW.plan; p.Plan.Version != files.ExtendedVersion || len(p.Plan.Signatures) != 5 || !strings.Contains(strings.Join(p.Words(), "\n"), "a certificate root only") {
				t.Errorf("version %d, %d signatures\n%s", p.Plan.Version, len(p.Plan.Signatures), strings.Join(p.Words(), "\n"))
			}
			for _, word := range []string{"OpenPGP", "revocation file", "gpg --import", "keyring"} {
				if strings.Contains(w.console.String(), word) {
					t.Errorf("the run says %q:\n%s", word, w.console.String())
				}
			}
			if why := w.refusedWithNoTrace(cvIn{label: "A", revocation: []byte("x")}, ceremony.ReasonCeremonyKind); !strings.Contains(why, "not built yet") || w.opens != nil {
				t.Errorf("revoke says %q and opened %q", why, w.opens)
			}
			w.noSecretAnywhere(nil)
			w.wipedAll()
			if st := ceState(t, w, aoClock); !st.CertificateOnly || len(st.Keys) != 2 || st.Keys[0].Fingerprint != "" || !st.Keys[0].PrimaryEnd.IsZero() || st.FirstWhat != "the root list" {
				t.Errorf("the state %+v", st)
			}
			w.plugged["101"], w.plugged["202"] = true, true
			at := w.born
			for i, serial := range []string{"101", "202", "101"} {
				at = at.AddDate(0, 10, 0)
				done, err := w.renew(at, "", "")
				if err != nil {
					t.Fatalf("renewal %d: %v", i+1, err)
				}
				if !slices.Equal(w.asked, []string{serial}) || w.touch != 2 || len(done.Artifacts) != 3 {
					t.Errorf("renewal %d: asked %v, %d touches, %d files", i+1, w.asked, w.touch, len(done.Artifacts))
				}
				if out := w.console.String(); strings.Contains(out, "OpenPGP") || strings.Contains(out, "keyring") || !strings.Contains(out, "touch 2 of 2: ") {
					t.Errorf("renewal %d says\n%s", i+1, out)
				}
				w.clean(i + 2)
			}
			ceNoGPG(t, w)
		})
	}
}

// The next birth after each stop of a certificate root, closed with the real close.
func TestCeAStoppedCertificateRootIsClosedAndBorn(t *testing.T) {
	for name, stop := range map[string]func(w *cwW) func(fsx.FS) fsx.FS{
		"at the first signature": func(w *cwW) func(fsx.FS) fsx.FS { w.signs["101 x509-root"] = "open"; return nil },
		"at the record": func(w *cwW) func(fsx.FS) fsx.FS {
			return func(f fsx.FS) fsx.FS { return &ceNoRecord{f} }
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := ceNew(t, ckOptions{both: true, noRecovery: true})
			if _, err := w.run(aoClock, stop(w)); err == nil {
				t.Fatal("no stop")
			} else if said := err.Error(); strings.Contains(said, "revocation file") || strings.Contains(said, "OpenPGP") {
				t.Errorf("the stop says %s", said)
			}
			shown := ccClose(t, w.dir, w.crunW.plan.Name, w.crunW.plan.SHA256, aoClock.Add(time.Hour))
			for _, word := range []string{"revocation file", "gpg", ".asc", "OpenPGP"} {
				if strings.Contains(shown, word) {
					t.Errorf("close says %q: %s", word, shown)
				}
			}
			clear(w.signs)
			w.console.Reset()
			w.out = t.TempDir()
			if name == "at the record" {
				ccRelabel(t, w.crunW)
			}
			done, err := w.run(aoClock.Add(2*time.Hour), nil)
			if err != nil {
				t.Fatalf("%v\n%s", err, w.console.String())
			}
			w.complete(done, 2)
			ceNoGPG(t, w)
		})
	}
}

// ceNoRecord fails the write of record.json.
type ceNoRecord struct{ fsx.FS }

func (f *ceNoRecord) OpenDir(name string) (fsx.FS, error) {
	in, err := f.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return &ceNoRecord{in}, nil
}

func (f *ceNoRecord) RenameNoReplace(oldName, newName string) error {
	if strings.HasSuffix(newName, files.RecordFile) {
		return errors.New("test: the disk is gone")
	}
	return f.FS.RenameNoReplace(oldName, newName)
}

// A birth with both halves stopped after its keys, and the holder asks for a certificate root now: the key of the OpenPGP slot is deleted with
// the others, and none is made.
func TestCeAHalfBornPrimaryIsDeleted(t *testing.T) {
	w := &cwW{crunW: crunClosed(t), born: aoClock}
	ceAsk(t, w.dir)
	done, err := w.run(aoClock.Add(2*time.Hour), nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	if len(w.crunW.asked) != 6 {
		t.Errorf("%d keys were deleted", len(w.crunW.asked))
	}
	w.complete(done, 2)
	ceNoGPG(t, w)
}

// A stopped renewal leaves a set of three files, and close lists it.
func TestCeAStoppedRenewalOfACertificateRootIsClosed(t *testing.T) {
	w := ceNew(t, ckOptions{both: true, noRecovery: true})
	if _, err := w.run(aoClock, nil); err != nil {
		t.Fatal(err)
	}
	at := w.born.AddDate(0, 10, 0)
	plan, _ := w.plan(at, "", "")
	if _, err := w.renewOn(at, "", "", func(f fsx.FS) fsx.FS { return &ceNoRecord{f} }); err == nil {
		t.Fatal("no stop")
	}
	shown := ccClose(t, w.dir, plan.Name, w.attemptPlan(plan.Name), at.Add(time.Hour))
	if !strings.Contains(shown, "/root-list.jws") || strings.Contains(shown, "keyring") {
		t.Errorf("close says %s", shown)
	}
	done, err := w.renew(at.Add(2*time.Hour), "", "")
	if err != nil || done.TrustSequence != 3 {
		t.Fatalf("%v %+v", err, done)
	}
}

// A root with both halves that lost its GPG half is refused, and the wanted files do not change what the root is: neither way.
func TestCeWhatIsMissingMakesNoCertificateRoot(t *testing.T) {
	w := cwBorn(t)
	due := w.born.AddDate(0, 10, 0)
	refused := func(what, words string) {
		t.Helper()
		found, err := w.find(due, "", "")
		if err == nil || found != nil || !strings.Contains(err.Error(), words) {
			t.Errorf("%s: %v", what, err)
		}
	}
	settings, err := os.ReadFile(filepath.Join(w.dir, "ritueel.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	openpgp, err := os.ReadFile(filepath.Join(w.dir, "want", "roots", "openpgp.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	ceAsk(t, w.dir)
	refused("the wanted files ask for a certificate root now", "the wanted files ask for another")
	if err := os.Remove(filepath.Join(w.dir, ceState(t, w, due).SetDir, "keyring.gpg")); err != nil {
		t.Fatal(err)
	}
	refused("and the keyring is gone", "")
	cbWrite(t, w.dir, "ritueel.yaml", string(settings))
	cbWrite(t, w.dir, "want/roots/openpgp.yaml", string(openpgp))
	refused("only the keyring is gone", "")

	w = ceNew(t, ckOptions{both: true, noRecovery: true})
	if _, err := w.run(aoClock, nil); err != nil {
		t.Fatal(err)
	}
	cbWrite(t, w.dir, "ritueel.yaml", strings.Replace(string(settings), "backup_recovery: true\n", "", 1))
	cbWrite(t, w.dir, "want/roots/openpgp.yaml", string(openpgp))
	refused("the wanted files ask for a GPG release key now", "the wanted files ask for another")
}
