//go:build linux || darwin

package ceremony_test

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
)

// The tests of what the parts of a company's root do together, on the simulated cards after a real birth: a certificate root and an intermediate, and an
// intermediate and a revoked root key.

// cjBorn is a certificate root with a request for an intermediate.
func cjBorn(t *testing.T) *ciW {
	t.Helper()
	c := ceNew(t, ckOptions{noRecovery: true})
	if _, err := c.run(aoClock, nil); err != nil {
		t.Fatalf("%v\n%s", err, c.console.String())
	}
	c.plugged["101"], c.plugged["202"] = true, true
	w := &ciW{cwW: c, request: requesttest.New(t, ciStem, ciName), now: aoClock.AddDate(0, 3, 0)}
	w.edit("ritueel.yaml", "stores: [piv,", "stores: [software, piv,")
	w.request.Write(t, w.dir, "x509", ciName)
	return w
}

// setOf are the names of the files of a trust set.
func (w *cwW) setOf(set string) []string {
	var names []string
	for _, f := range crunNames(w.t, w.dir, set) {
		names = append(names, path.Base(f))
	}
	return names
}

func TestCeACertificateRootSignsAnIntermediate(t *testing.T) {
	base := cjBorn(t)
	w := base.copied(t)
	plan, found, err := w.try(w.now)
	if err != nil {
		t.Fatal(err)
	}
	if words := strings.Join(plan.Words(), "\n"); !strings.Contains(words, "signatures: 4, each with one touch") || strings.Contains(words, "OpenPGP") || strings.Contains(words, "keyring") {
		t.Errorf("the plan:\n%s", words)
	}
	done, err := w.runPlan(plan, found, w.now, false, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	out := w.console.String()
	if w.touch != 4 || !strings.Contains(out, "touch 4 of 4: ") || !strings.Contains(out, done.TrustSet+"/crl-A.pem") || strings.Contains(out, "keyring") {
		t.Errorf("%d touches\n%s", w.touch, out)
	}
	want := []string{"ca-bundle.pem", "crl-A.pem", "root-list.json", "root-list.jws"}
	if got := w.setOf(done.TrustSet); !slices.Equal(got, want) {
		t.Errorf("the set is %q", got)
	}
	if rec := w.record(done.Ceremony); rec.Version != files.ExtendedVersion || len(rec.Signatures) != 4 || len(rec.Requests) != 1 {
		t.Errorf("the record %+v", rec)
	}
	w.clean(2)
	cert, crl := w.read(ciCert), w.read(done.TrustSet+"/crl-A.pem")
	if err := w.request.OpenSSLTakesLeaf(t, "a."+ciName, cert, w.read(done.TrustSet+"/ca-bundle.pem"), crl, w.now.Add(time.Hour)); err != nil {
		t.Errorf("a leaf inside the names: %v", err)
	}

	// the other card renews with two touches and copies the CRL, and then the first signs its CRL again with a third
	at := w.now
	for i, touches := range []int{2, 3} {
		at = at.AddDate(0, 10, 0)
		// At the first of them the intermediate is due with no new request (0007 rule 19); at the second it has ended.
		w.allow = nil
		if i == 0 {
			w.allow = []string{"mesh"}
		}
		done, err := w.renew(at, "", "")
		if err != nil {
			t.Fatalf("renewal %d: %v", i+1, err)
		}
		if same := string(w.read(done.TrustSet+"/crl-A.pem")) == string(crl); w.touch != touches || same != (i == 0) {
			t.Errorf("renewal %d: %d touches, the CRL is the same: %v", i+1, w.touch, same)
		}
		if got := w.setOf(done.TrustSet); !slices.Equal(got, want) {
			t.Errorf("renewal %d: the set is %q", i+1, got)
		}
		w.clean(i + 3)
	}
	ceNoGPG(t, w.cwW)
	if st := ceState(t, w.cwW, at); !st.CertificateOnly || len(st.Keys) != 2 || st.FirstWhat != "the root list" {
		t.Errorf("the state %+v", st)
	}

	// a stop at each touch is closed, and the next run signs
	for n := 1; n <= 4; n++ {
		w := base.copied(t)
		w.noTouch = n
		_, err := w.sign(w.now, nil)
		w.cards["101"].Touch()
		var stop *ceremony.StoppedError
		if !errors.As(err, &stop) || !strings.Contains(stop.Msg, "of 4 signatures") {
			t.Fatalf("touch %d: %v", n, err)
		}
		if err := w.close(stop, w.now.Add(time.Minute)); err != nil {
			t.Fatalf("touch %d: %v", n, err)
		}
		w.clean(2)
		w.noTouch = 0
		if _, err := w.sign(w.now.Add(time.Hour), nil); err != nil {
			t.Errorf("touch %d: %v", n, err)
		}
		w.clean(3)
	}
}

// ask puts a second request beside the first one: a request of another service, with a key of its own.
func (w *ciW) ask(stem, name string) {
	w.t.Helper()
	requesttest.New(w.t, stem, name).Write(w.t, w.dir, "x509", name)
}

func TestCiAnIntermediateAndARevokedKey(t *testing.T) {
	for name, base := range map[string]*ciW{"with a GPG half": ciBorn(t), "a certificate root": cjBorn(t)} {
		gpg := name == "with a GPG half"
		less := 0
		if !gpg {
			less = 1 // no signature of a primary
		}
		signed, err := base.sign(base.now, nil) // key A signs, so the set has the CRL of A
		if err != nil {
			t.Fatal(err)
		}
		crl := string(base.read(signed.TrustSet + "/crl-A.pem"))
		for _, x := range []struct {
			gone, stays, serial string
			crl                 bool
		}{{"A", "B", "202", false}, {"B", "A", "101", true}} {
			t.Run(name+", key "+x.gone+" is lost", func(t *testing.T) {
				w := base.copied(t)
				at := w.now.AddDate(0, 1, 0)
				done, err := w.revoke(cvIn{label: x.gone, at: at})
				if err != nil {
					t.Fatalf("%v\n%s", err, w.console.String())
				}
				// a key that has a CRL signs the next one too, and one that certified nothing has none
				touches, plan := []string{"touch 1 of 1: touch the root card"}, "signs the new root list with key "+x.stays+": its PIN once and one touch"
				if x.crl {
					touches = []string{"for the CRL of key A", "for the root list without key B"}
					plan = "signs its next CRL and the new root list with key A: its PIN once and two touches"
				}
				if w.touch != len(touches) || !slices.Equal(w.asked, []string{x.serial}) {
					t.Errorf("%d touches, asked %v", w.touch, w.asked)
				}
				for _, want := range append(touches, plan, "touch "+strconv.Itoa(len(touches))+" of "+strconv.Itoa(len(touches))+": ") {
					if !strings.Contains(w.console.String(), want) {
						t.Errorf("no %q in\n%s", want, w.console.String())
					}
				}
				set := path.Dir(done.Artifacts[0].Path)
				want := []string{"ca-bundle.pem", "root-list.json", "root-list.jws"}
				if gpg {
					want = append(want, "keyring.gpg")
				}
				if x.crl {
					want = append(want, "crl-A.pem")
					if string(w.read(set+"/crl-A.pem")) == crl {
						t.Error("the CRL of the key that stays was not signed again")
					}
				}
				slices.Sort(want)
				if got := w.setOf(set); !slices.Equal(got, want) {
					t.Errorf("the set is %q, want %q", got, want)
				}
				out := w.console.String()
				if strings.Contains(out, "crl-A.pem (the next CRL of key A") != x.crl {
					t.Errorf("the words about the CRL:\n%s", out)
				}
				for _, word := range []string{"OpenPGP", "keyring", "revocation file"} {
					if strings.Contains(out, word) != gpg {
						t.Errorf("the word %q:\n%s", word, out)
					}
				}
				if rec := w.record(done.Ceremony); rec.CertificateOnly == gpg || rec.Version != files.ExtendedVersion || (rec.Revokes.RevocationSHA256 == "") == gpg {
					t.Errorf("the record %+v %+v", rec, rec.Revokes)
				}
				w.clean(3)
				st := ceState(t, w.cwW, at)
				if len(st.Keys) != 1 || st.Keys[0].Label != x.stays || st.CertificateOnly == gpg {
					t.Errorf("the state %+v", st)
				}

				// the key that is left signs an intermediate for another service, with its CRL, and renews alone from then on
				w.ask("gate", "gate.example.org")
				at = at.AddDate(0, 1, 0)
				alone, _, err := w.try(at)
				if err != nil {
					t.Fatal(err)
				}
				if words := strings.Join(alone.Words(), "\n"); strings.Contains(words, "the other root") || !strings.Contains(words, "no certificate is revoked in it") {
					t.Errorf("the plan of the key that is left:\n%s", words)
				}
				next, err := w.sign(at, nil)
				if err != nil {
					t.Fatalf("%v\n%s", err, w.console.String())
				}
				if w.touch != 5-less || !slices.Equal(w.asked, []string{x.serial}) {
					t.Errorf("the intermediate: %d touches, asked %v", w.touch, w.asked)
				}
				w.clean(4)
				own := "/crl-" + x.stays + ".pem"
				was := string(w.read(next.TrustSet + own))
				if was == crl {
					t.Error("the CRL was not signed again")
				}
				// no service brought a new request (0007 rule 19); mesh stops nothing when only the revoked key signed it
				w.allow = []string{"gate"}
				if x.crl {
					w.allow = append(w.allow, "mesh")
				}
				renewed, err := w.renew(at.AddDate(0, 10, 0), "", "")
				if err != nil {
					t.Fatal(err)
				}
				if w.touch != 4-less || string(w.read(renewed.TrustSet+own)) == was || slices.Contains(w.setOf(renewed.TrustSet), "crl-"+x.gone+".pem") {
					t.Errorf("the renewal: %d touches, the set %q", w.touch, w.setOf(renewed.TrustSet))
				}
				w.clean(5)
			})
		}
	}
}

// A card that is not touched, at either touch, leaves nothing. A stop before the record leaves the set with the new CRL, and
// the same command writes the record without a card. A changed CRL in that set is not taken.
func TestCiARevocationWithACRLThatStops(t *testing.T) {
	base := cjBorn(t)
	if _, err := base.sign(base.now, nil); err != nil {
		t.Fatal(err)
	}
	at := base.now.AddDate(0, 1, 0)
	for n := 1; n <= 2; n++ {
		w := base.copied(t)
		before := w.all()
		w.noTouch = n
		_, err := w.revoke(cvIn{label: "B", at: at})
		if err == nil || !strings.Contains(err.Error(), "did not sign the new root list") || strings.Contains(err.Error(), "the CRL of A was not signed") != (n == 1) || w.touch != n {
			t.Errorf("no touch %d: %d touches, %v", n, w.touch, err)
		}
		w.cards["101"].Touch() // the person is back at the card, which each copy shares
		if !slices.Equal(before, w.all()) {
			t.Errorf("no touch %d: a file was written", n)
		}
	}
	w := base.copied(t)
	done, err := w.revoke(cvIn{label: "B", at: at})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(w.dir, "history", done.Ceremony)); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(w.dir, filepath.FromSlash(path.Dir(done.Artifacts[0].Path)), "crl-A.pem")
	good, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	bad := slices.Clone(good)
	bad[len(bad)/2] ^= 1
	for _, x := range []struct {
		data []byte
		ok   bool
	}{{bad, false}, {good, true}} {
		if err := os.WriteFile(file, x.data, 0o600); err != nil {
			t.Fatal(err)
		}
		again, err := w.revoke(cvIn{label: "B", at: at.Add(time.Hour)})
		if (err == nil) != x.ok || w.touch != 0 {
			t.Fatalf("the set that stands, %v: %d touches, %v", x.ok, w.touch, err)
		}
		if x.ok && len(w.record(again.Ceremony).Signatures) != 2 {
			t.Errorf("the record %+v", w.record(again.Ceremony))
		}
	}
	w.clean(3)
}

func TestCeARevokedKeyOfACertificateRoot(t *testing.T) {
	base := cjBorn(t)
	at := base.now

	w := base.copied(t)
	msg := w.refusedWithNoTrace(cvIn{label: "A", at: at, revocation: []byte("-----BEGIN PGP")}, ceremony.ReasonRevocationInvalid)
	if !strings.Contains(msg, "leave --material out") {
		t.Errorf("a revocation file: %s", msg)
	}
	w.refusedWithNoTrace(cvIn{label: "A", at: at, removal: w.removalOf("B")}, ceremony.ReasonRevocationMismatch)

	// both cards lost: the words name no revocation file and no keyring
	delete(w.plugged, "202")
	w.refusedWithNoTrace(cvIn{label: "A", at: at}, ceremony.ReasonRootAbsent)
	if out := w.console.String(); !strings.Contains(out, "  1. tell every host") || !strings.Contains(out, "  4. keep this bundle") || strings.Contains(out, "revocation file") || strings.Contains(out, "keyring") {
		t.Errorf("both cards lost:\n%s", out)
	}
	w.plugged["202"] = true

	// a stop before the record: the set stands, and the same command writes the record without a card
	done, err := w.revoke(cvIn{label: "A", at: at})
	if err != nil {
		t.Fatal(err)
	}
	w.clean(2)
	if err := os.RemoveAll(filepath.Join(w.dir, "history", done.Ceremony)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.revoke(cvIn{label: "A", at: at.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if w.touch != 0 || len(w.opens) != 0 {
		t.Errorf("%d touches, opened %v", w.touch, w.opens)
	}
	w.clean(2)
	w.refusedWithNoTrace(cvIn{label: "B", at: at.Add(2 * time.Hour)}, ceremony.ReasonLastRoot)
}

// A refused request stops the renewal that is due with it. The refusal says so, and what to do.
func TestCiARefusedRequestNamesTheRenewalThatWaits(t *testing.T) {
	base := ciBorn(t)
	due := base.born.AddDate(0, 10, 0)
	for name, x := range map[string]struct {
		change func(w *ciW)
		reason string
	}{
		"names outside the delegation": {func(w *ciW) { w.edit(ciWant, ciName, "other.example.org") }, ceremony.ReasonRequestRefused},
		"another validity":             {func(w *ciW) { w.edit("ritueel.yaml", "validity_months: 13", "validity_months: 12") }, ""},
		"no proof": {func(w *ciW) {
			if err := os.Remove(filepath.Join(w.dir, "requests", "mesh", "mesh.proof.json")); err != nil {
				w.t.Fatal(err)
			}
		}, ""},
		"an answer that stands": {func(w *ciW) {
			if err := os.WriteFile(filepath.Join(w.dir, filepath.FromSlash(ciSaid)), []byte("{}"), 0o600); err != nil {
				w.t.Fatal(err)
			}
		}, ceremony.ReasonAnswerStands},
	} {
		t.Run(name, func(t *testing.T) {
			w := base.copied(t)
			x.change(w)
			const waits = "the renewal of the company's root is due too"
			if _, _, err := w.try(w.now); err == nil || strings.Contains(err.Error(), waits) {
				t.Errorf("before the renewal is due: %v", err)
			}
			before := w.all()
			_, _, err := w.try(due)
			if err == nil || x.reason != "" && !slices.Contains(ciReasons(err), x.reason) {
				t.Fatalf("%v", err)
			}
			for _, want := range []string{waits + ", by " + base.born.AddDate(0, 13, 0).Format(time.RFC3339), "take the folder requests/mesh out of the bundle and run apply again"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("no %q in %v", want, err)
				}
			}
			if !slices.Equal(before, w.all()) {
				t.Error("a file was written")
			}
			// what the refusal says works
			if err := os.RemoveAll(filepath.Join(w.dir, "requests", "mesh")); err != nil {
				t.Fatal(err)
			}
			if _, err := w.renew(due, "", ""); err != nil {
				t.Errorf("the renewal: %v", err)
			}
			w.clean(2)
		})
	}
}
