//go:build linux || darwin

package ceremony

import (
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/keystore/port"
)

// A root in the cloud key service has one label. The names of this file start with ol.

// olNew is the input of a birth with one label, with software keys that stand in for the service.
func olNew(t *testing.T, certificateOnly bool) *cmKit {
	t.Helper()
	k := cmNew(t, true, false)
	k.in.Labels, k.in.OneLabel, k.in.CertificateOnly = [2]string{"A", ""}, true, certificateOnly
	maps.DeleteFunc(k.in.Attested, func(key CompanyKey, _ []byte) bool {
		return key.Label != "A" || certificateOnly && key.Purpose != port.PurposeX509Root
	})
	delete(k.in.Serials, "B")
	if certificateOnly {
		k.in.Address = "" // a certificate root has no release address
	}
	return k
}

func TestOlOneLabelMakesItsSignaturesAndSignsTheList(t *testing.T) {
	for certificateOnly, want := range map[bool][]string{
		false: {
			"1 A openpgp-primary primary-self-signature ", "2 A openpgp-primary primary-revocation compromised",
			"3 A openpgp-primary primary-revocation superseded", "4 A x509-root root-certificate ",
			"5 A x509-root root-removal ", "6 A x509-root root-list ",
		},
		true: {"1 A x509-root root-certificate ", "2 A x509-root root-removal ", "3 A x509-root root-list "},
	} {
		k := olNew(t, certificateOnly)
		made := k.make(t)
		var got []string
		for _, s := range k.done {
			got = append(got, fmt.Sprintf("%d %s %s %s %s", s.N, s.Label, s.Purpose, s.Kind, s.Reason))
		}
		if !slices.Equal(got, want) {
			t.Errorf("certificate only %v, signatures:\n%s", certificateOnly, strings.Join(got, "\n"))
		}
		if list := string(cmFile(t, made.Files, "root-list.json")); strings.Count(list, `"label"`) != 1 {
			t.Errorf("the list does not name one root: %s", list)
		}
		wantFiles, wantOutside := 4, 3
		if certificateOnly {
			wantFiles, wantOutside = 3, 1
		}
		if len(made.Files) != wantFiles || len(made.Outside) != wantOutside {
			t.Errorf("%d files and %d apart, want %d and %d", len(made.Files), len(made.Outside), wantFiles, wantOutside)
		}
	}
}

func TestOlEveryChangedByteIsRefused(t *testing.T) {
	for _, certificateOnly := range []bool{false, true} {
		k := olNew(t, certificateOnly)
		made := k.make(t)
		for _, files := range [][]CompanyFile{made.Files, made.Outside} {
			for i, f := range files {
				for at := 0; at < len(f.Data); at += 7 {
					data := slices.Clone(f.Data)
					data[at] ^= 1
					files[i].Data = data
					if judgeCompany(k.in, made) == nil {
						t.Errorf("%s is accepted with byte %d changed", f.Path, at)
					}
				}
				files[i].Data = f.Data
			}
		}
		if err := judgeCompany(k.in, made); err != nil {
			t.Fatal(err)
		}
		made.Outside = made.Outside[1:]
		if err := judgeCompany(k.in, made); err == nil || !strings.Contains(err.Error(), "files apart") {
			t.Errorf("a missing file apart: %v", err)
		}
	}
}

func TestOlRefusesBeforeAKeyIsAsked(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*CompanyMakeIn)
		want   string
	}{
		"an empty second label of two cards": {func(in *CompanyMakeIn) { in.OneLabel = false }, "in order"},
		"no label":                           {func(in *CompanyMakeIn) { in.Labels[0] = "" }, "second label"},
		"a second label":                     {func(in *CompanyMakeIn) { in.Labels[1] = "B" }, "second label"},
		"a recovery file":                    {func(in *CompanyMakeIn) { in.Recovery = map[string][]byte{"A": {1}} }, "recovery file"},
		"a second serial":                    {func(in *CompanyMakeIn) { in.Serials["B"] = big.NewInt(9) }, "not those"},
		"no serial":                          {func(in *CompanyMakeIn) { in.Serials = nil }, "not those"},
		"a missing key": {func(in *CompanyMakeIn) {
			delete(in.Attested, CompanyKey{"A", port.PurposeOpenPGPPrimary})
		}, "not those"},
	} {
		k := olNew(t, false)
		c.change(&k.in)
		k.refused(t, c.want)
		if len(k.asked) != 0 {
			t.Error(name, "asked for a signer")
		}
	}
}

// A stop at every signature gives nothing out and asks no later key.
func TestOlAStopAtEachSignatureGivesNothingOut(t *testing.T) {
	for n := 1; n <= 6; n++ {
		k := olNew(t, false)
		after := k.in.After
		k.in.After = func(s CompanySignature, sha string) error {
			if err := after(s, sha); err != nil {
				return err
			}
			if s.N == n {
				return fmt.Errorf("stopped at %d", n)
			}
			return nil
		}
		k.refused(t, fmt.Sprintf("stopped at %d", n))
		if len(k.done) != n {
			t.Errorf("stop at %d: %d signatures", n, len(k.done))
		}
	}
}
