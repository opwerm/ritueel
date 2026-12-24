//go:build linux || darwin

package cli

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/personalset"
)

// addPersonal writes the next ceremony with a personal trust set in the place of the root list: the certificate of the key, and a record that names that key
// as its root.
func (b *hbundle) addPersonal(t testing.TB, k *exporttest.Key) {
	t.Helper()
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	cert := string(fk.Certificate())
	armoured, err := openpgp.ArmourPublicKey([]byte(cert))
	if err != nil {
		t.Fatal(err)
	}
	c := hbMake(len(b.cs)+1, b.end(), false)
	c.noSet = true
	c.set = personalset.SetName(int64(c.n), hbSum(cert))
	base := "trust/" + c.set + "/" + k.Fingerprint
	c.record = strings.NewReplacer(
		`"artifacts":[]`, `"artifacts":[{"path":"`+base+`.asc","sha256":"`+hbSum(string(armoured))+`"},{"path":"`+base+`.pgp","sha256":"`+hbSum(cert)+`"}]`,
		`"transcript_sha256"`, `"root":{"copyable":true,"label":"A","openpgp":"`+k.Fingerprint+`","store":"software"},"transcript_sha256"`,
	).Replace(hbRecord(c, c.prev))
	c.digest = hbSum(c.record)
	hbWriteCeremony(t, b.dir, c)
	hbWrite(t, b.dir, base+".asc", string(armoured))
	hbWrite(t, b.dir, base+".pgp", cert)
	b.cs = append(b.cs, c)
}

// hbPersonal is a personal bundle with one ceremony for each variant of the key. A key is made once for each variant, so that a variant that is there twice
// has the same signatures twice.
func hbPersonal(t testing.TB, variants ...int) *hbundle {
	t.Helper()
	b := newHB(t, 0)
	keys := map[int]*exporttest.Key{}
	for _, v := range variants {
		if keys[v] == nil {
			keys[v] = exporttest.Make(t, exporttest.Spec{Variant: v, Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}})
		}
		b.addPersonal(t, keys[v])
	}
	return b
}

// The control of the case of personal-set-continuity in [faultCases]: the same bundle with one key in both sets has no finding.
func TestCheckHistoryIsCleanWhenTheSetsOfAPersonalBundleFollowEachOther(t *testing.T) {
	b := hbPersonal(t, 0, 0)
	r := chHist(t, b.dir)
	if want := chEnd(2, b.cs[1].digest); r.code != ExitOK || r.stdout != want || r.stderr != "" {
		t.Errorf("exit %d, stdout %q, stderr %q; want 0, %q and nothing", r.code, r.stdout, r.stderr, want)
	}
}
