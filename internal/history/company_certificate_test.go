//go:build linux || darwin

package history_test

import (
	"regexp"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// coCertificate is an empty company bundle whose birth makes a certificate root: no OpenPGP primary (record 0019, rule 2).
func coCertificate(t *testing.T) *companytest.Bundle {
	t.Helper()
	b := coNew(t)
	b.CertificateOnly = true
	return b
}

// A root with both halves that lost its GPG half is refused, whatever is taken away with it: nothing that is missing makes a
// certificate root of it.
func TestARootThatLostItsGPGHalfIsFound(t *testing.T) {
	noPrimaryLine := func(l string) bool { return !strings.Contains(l, `"openpgp-primary"`) }
	noPrint := func(b *companytest.Bundle) {
		for _, l := range []string{"A", "B"} {
			path := "roots/" + l + "/" + files.RootJSONFile
			b.Files[path] = regexp.MustCompile(`"openpgp_(fingerprint|created_at)":"[^"]*",`).ReplaceAll(b.Files[path], nil)
		}
	}
	for name, lose := range map[string]func(b *companytest.Bundle, c *companytest.Ceremony){
		"the file keyring.gpg":              func(b *companytest.Bundle, c *companytest.Ceremony) { delete(b.Files, b.SetDir(c)+"/keyring.gpg") },
		"keyring.gpg and its listing":       func(b *companytest.Bundle, c *companytest.Ceremony) { coDrop(b, c, "/keyring.gpg") },
		"the births of the primaries":       func(b *companytest.Bundle, c *companytest.Ceremony) { coLines(b, c, noPrimaryLine) },
		"the fingerprints of the root.json": func(b *companytest.Bundle, c *companytest.Ceremony) { noPrint(b) },
		"the keyring, the births and the fingerprints": func(b *companytest.Bundle, c *companytest.Ceremony) {
			coDrop(b, c, "/keyring.gpg")
			coLines(b, c, noPrimaryLine)
			noPrint(b)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := coNew(t)
			c := b.Birth("A", "B")
			coClean(t, b)
			lose(b, c)
			b.Write()
			if got := coReport(t, b); got == "" {
				t.Fatal("no finding")
			}
		})
	}
}

// The same for a renewed root: the set of the renewal lost its keyring.
func TestARenewalThatLostItsKeyringIsFound(t *testing.T) {
	b, _ := crBorn(t)
	c := b.Renew("A", companytest.Renewal{})
	coDrop(b, c, "/keyring.gpg")
	b.Write()
	crFinding(t, b, c, "a renewal of a company's root lists the four files of one trust set")
}

func TestTheBirthOfACertificateRootIsClean(t *testing.T) {
	for _, noRecovery := range []bool{false, true} {
		b := coCertificate(t)
		b.NoRecovery = noRecovery
		c := b.Birth("A", "B")
		coClean(t, b)
		if c.Record.Version != files.ExtendedVersion {
			t.Errorf("the record has version %d", c.Record.Version)
		}
		for path := range b.Files {
			if strings.HasSuffix(path, ".gpg") || strings.HasSuffix(path, "/slot-87.pem") {
				t.Errorf("the bundle holds %s", path)
			}
		}
	}
}

func TestTheRenewalsOfACertificateRootAreClean(t *testing.T) {
	b := coCertificate(t)
	b.Birth("A", "B")
	for _, l := range []string{"A", "B", "A"} {
		c := b.Renew(l, companytest.Renewal{})
		coClean(t, b)
		if len(c.Record.Signatures) != 2 || len(c.Record.Artifacts) != 3 {
			t.Fatalf("%d signatures and %d files", len(c.Record.Signatures), len(c.Record.Artifacts))
		}
	}
}

// A birth that finds a half-born OpenPGP key of a stopped birth may delete it, and makes none.
func TestACertificateRootDeletesAHalfBornPrimary(t *testing.T) {
	b := coCertificate(t)
	halfBornBirth(b)
	coClean(t, b)
}

// The set of a closed birth has the three files of a certificate root: a keyring in it is a finding.
func TestTheClosedBirthOfACertificateRoot(t *testing.T) {
	all := coPrefix("trust/", "roots/", "sealed/")
	b := coCertificate(t)
	b.Close(b.Birth("A", "B"), all)
	coClean(t, b)
	b.Birth("C", "D")
	coClean(t, b)

	b = coCertificate(t)
	birth := b.Birth("A", "B")
	set := b.SetDir(birth)
	closing := b.Close(birth, all)
	b.Files[set+"/keyring.gpg"] = []byte("a keyring")
	closing.Record.Artifacts = append(closing.Record.Artifacts, files.FileRef{Path: set + "/keyring.gpg"})
	coWant(t, b, "the closed ceremony writes no file of this name")
}

func TestAChangedBirthOfACertificateRootIsFound(t *testing.T) {
	const marker = `"certificate_only":true,`
	for name, c := range map[string]struct {
		change func(b *companytest.Bundle, c *companytest.Ceremony)
		want   string
	}{
		"the marker of the plan is gone": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			coEdit(b, c.Path(files.PlanFile), marker, "")
		}, "plan"},
		"the marker of the record is gone": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			c.Record.CertificateOnly, c.Record.Version = false, files.FormatVersion
		}, "record-invalid"},
		"the marker of a root.json is gone": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			coEdit(b, "roots/A/root.json", marker, "")
		}, "the root.json of A cannot be read"},
		"a keyring in the trust set": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			b.Files[b.SetDir(c)+"/keyring.gpg"] = []byte("a keyring")
		}, "keyring.gpg"},
		"a listed keyring": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			path := b.SetDir(c) + "/keyring.gpg"
			b.Files[path] = []byte("a keyring")
			c.Record.Artifacts = append(c.Record.Artifacts, files.FileRef{Path: path})
		}, "record-invalid"},
		"a line of the birth of a primary": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			line := b.Files[c.Path(files.BirthsFile)]
			line = line[:strings.IndexByte(string(line), '\n')+1]
			more := strings.Replace(string(line), `"x509-root"`, `"openpgp-primary"`, 1)
			more = regexp.MustCompile(`"public_key_sha256":"[0-9a-f]{64}"`).ReplaceAllString(more, `"public_key_sha256":"`+strings.Repeat("ab", 32)+`"`)
			b.Files[c.Path(files.BirthsFile)] = append([]byte(more), b.Files[c.Path(files.BirthsFile)]...)
		}, "births"},
		"the removal authorisation in the bundle": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			b.Files["roots/A/"+b.Root("A").X509SPKISHA256+".removal.jws"] = []byte("x")
		}, "revocation material"},
	} {
		t.Run(name, func(t *testing.T) {
			b := coCertificate(t)
			birth := b.Birth("A", "B")
			c.change(b, birth)
			coWant(t, b, c.want)
		})
	}
}

// A renewal says by its own marker that the root is a certificate root, and the marker is held to the key that was born.
func TestARenewalAndItsRootAgreeOnTheGPGHalf(t *testing.T) {
	b := coCertificate(t)
	b.Birth("A", "B")
	c := b.Renew("A", companytest.Renewal{})
	was := string(b.Files[c.Path(files.PlanFile)])
	now := strings.Replace(strings.Replace(was, `"certificate_only":true,`, "", 1), `"version":2`, `"version":1`, 1)
	if was == now {
		t.Fatal("the plan has no marker")
	}
	b.Files[c.Path(files.PlanFile)] = []byte(now)
	b.Write()
	crFinding(t, b, c, "its root is not the two keys that its plan names")

	// a root with both halves, whose renewal claims in every file to be of a certificate root
	b, _ = crBorn(t)
	c = b.Renew("A", companytest.Renewal{})
	coDrop(b, c, "/keyring.gpg")
	plan, err := files.ReadPlan(b.Files[c.Path(files.PlanFile)])
	if err != nil {
		t.Fatal(err)
	}
	plan.Version, plan.Renewal.CertificateOnly = files.ExtendedVersion, true
	plan.Root.OpenPGP, c.Record.Root.OpenPGP = "", ""
	plan.Renewal.Items = append(plan.Renewal.Items[:1], plan.Renewal.Items[2:]...)
	plan.Signatures, c.Record.Signatures = plan.Signatures[1:], c.Record.Signatures[1:]
	for i := range plan.Signatures {
		plan.Signatures[i].(map[string]any)["n"] = int64(i + 1)
		c.Record.Signatures[i].(map[string]any)["n"] = int64(i + 1)
	}
	if b.Files[c.Path(files.PlanFile)], err = canonjson.Marshal(plan); err != nil {
		t.Fatal(err)
	}
	_, lines, _ := strings.Cut(string(b.Files[c.Path(files.SignaturesFile)]), "\n")
	b.Files[c.Path(files.SignaturesFile)] = []byte(strings.NewReplacer(`"n":2`, `"n":1`, `"n":3`, `"n":2`).Replace(lines))
	b.Write()
	crFinding(t, b, c, "its root is not the key of a company's label that was born as a certificate root on a card")
}
