//go:build linux || darwin

package history_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
)

func TestTheEndOfARootKeyIsClean(t *testing.T) {
	for _, label := range []string{"A", "B"} {
		b, _ := crBorn(t)
		c := b.Retire(label, companytest.Retirement{})
		coClean(t, b)
		s := coState(t, b)
		if s.NewestListed == nil || "trust/"+s.NewestListed.Name != b.SetDir(c) || len(s.Lists) != 2 {
			t.Fatalf("the newest set after the end of %s is %+v", label, s.NewestListed)
		}
		if keys := s.Lists[1].Keys; len(keys) != 1 || keys[0].Label == label {
			t.Errorf("the root keys after the end of %s are %+v", label, keys)
		}
	}
}

// The end counts for the card of the year of each key that signed, and the key that stays renews alone after it.
func TestACompanyRenewsBeforeAndAfterTheEndOfARootKey(t *testing.T) {
	b, _ := crBorn(t)
	b.Renew("A", companytest.Renewal{})
	b.Retire("A", companytest.Retirement{})
	b.Renew("B", companytest.Renewal{})
	coClean(t, b)
}

func TestTheSetOfAClosedEndOfARootKeyIsNotTrust(t *testing.T) {
	b, _ := crBorn(t)
	c := b.Retire("A", companytest.Retirement{})
	b.Close(c, coPrefix("trust/"))
	coClean(t, b)
	if s := coState(t, b); len(s.Lists) != 1 || !slices.Equal(s.DeadNumbers, []int64{2}) {
		t.Errorf("the set of the closed ceremony is trust, or its number is not taken: %+v %v", s.Lists, s.DeadNumbers)
	}
	// Both keys are active as before, so A can end again.
	if again := b.Retire("A", companytest.Retirement{After: 110 * 24 * time.Hour}); again.Sequence != 3 {
		t.Fatal(again.Sequence)
	}
	coClean(t, b)
}

func TestAChangedEndOfARootKeyIsFound(t *testing.T) {
	type bundle = companytest.Bundle
	type ceremony = companytest.Ceremony
	file := func(name string) func(b *bundle, birth, c *ceremony) {
		return func(b *bundle, birth, c *ceremony) { b.Files[b.SetDir(c)+"/"+name] = b.Files[b.SetDir(birth)+"/"+name] }
	}
	for _, c := range []struct {
		name, want string
		change     func(b *bundle, birth, c *ceremony)
	}{
		{"the root list before", "a host that holds the list before it does not take its root list", func(b *bundle, birth, c *ceremony) {
			file("root-list.json")(b, birth, c)
			file("root-list.jws")(b, birth, c)
		}},
		{"a byte of the root list", "a host that holds the list before it does not take its root list", func(b *bundle, _, c *ceremony) {
			path := b.SetDir(c) + "/root-list.json"
			b.Files[path] = bytes.Replace(b.Files[path], []byte(`"expires_at":"20`), []byte(`"expires_at":"21`), 1)
		}},
		{"the CA bundle before", "its CA bundle, or the one before it, does not fit its root list", file("ca-bundle.pem")},
		{"the keyring before", "its keyring is not the one before it without the primary of A", file("keyring.gpg")},
		{"a byte of the primary that stays", "its keyring is not the one before it without the primary of A", func(b *bundle, _, c *ceremony) {
			path := b.SetDir(c) + "/keyring.gpg"
			b.Files[path] = bytes.Clone(b.Files[path])
			b.Files[path][len(b.Files[path])-1] ^= 1
		}},
		{"another previous set", "previous_set is not the trust set before its own", func(b *bundle, birth, c *ceremony) {
			crPlan(b, c, `"previous_set":"`+b.SetDir(birth), `"previous_set":"trust/1-00000000`)
		}},
		{"another key in the plan", "the signers of its plan are not the root keys of the list before it", func(b *bundle, _, c *ceremony) {
			crPlan(b, c, `"x509":"`+b.Root("A").X509SPKISHA256, `"x509":"`+strings.Repeat("0", 64))
		}},
		{"another card in the plan", "its plan names another card or row for the key B", func(b *bundle, _, c *ceremony) {
			crPlan(b, c, `"card_serial":"7654321"`, `"card_serial":"7654322"`)
		}},
		{"another end of the list", "the end of its root list is not that of its plan", func(b *bundle, _, c *ceremony) {
			crPlan(b, c, `"list_ends":"2028-`, `"list_ends":"2029-`)
		}},
		{"another end of the history", "its plan was made against another end of the history", func(b *bundle, _, c *ceremony) {
			crPlan(b, c, `"last_record_sha256":"`+c.Record.PrevRecordSHA256, `"last_record_sha256":"`+strings.Repeat("0", 64))
		}},
		{"another trust sequence", "its trust_sequence is not that of its plan", func(b *bundle, _, c *ceremony) {
			crPlan(b, c, `"trust_sequence":2`, `"trust_sequence":3`)
		}},
		{"another key that ends", "its plan is not the plan of the end of this root key", func(b *bundle, _, c *ceremony) {
			c.Record.Applied = []any{map[string]any{"change": files.ChangeRetireCompanyKey, "object": "B"}}
		}},
		{"another signature digest", "the root-list of B in its trust set is not the signature that its record names", func(b *bundle, _, c *ceremony) {
			crSigned(b, c, 1, strings.Repeat("0", 64))
		}},
		{"a signature less", "its signatures are not one of each root key for the root list", func(b *bundle, _, c *ceremony) {
			c.Record.Signatures = c.Record.Signatures[:1]
		}},
		{"a key that nobody replaced", "its plan says that the key B took the place of A, and no ceremony before it says so", func(b *bundle, _, c *ceremony) {
			crPlan(b, c, `"previous_set"`, `"overlap_until":"2026-11-20","previous_set"`)
			crPlan(b, c, `"retire_on"`, `"replaced_by":"B","retire_on"`)
		}},
		{"a CRL that no key had", "the CRLs and the vouches of its trust set are not those that follow the set before it", func(b *bundle, _, c *ceremony) {
			path := b.SetDir(c) + "/crl-B.pem"
			b.Files[path] = []byte("no CRL\n")
			c.Record.Artifacts = append(c.Record.Artifacts, files.FileRef{Path: path})
			slices.SortFunc(c.Record.Artifacts, func(x, y files.FileRef) int { return strings.Compare(x.Path, y.Path) })
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, birth := crBorn(t)
			end := b.Retire("A", companytest.Retirement{})
			coClean(t, b)
			c.change(b, birth, end)
			b.Write()
			crFinding(t, b, end, c.want)
		})
	}
}

// reLife is a company whose key C was added to replace B, renewed by A in the overlap, and then without B. day is the day
// that the adding recorded.
func reLife(t *testing.T, b *companytest.Bundle) (end *companytest.Ceremony, day time.Time) {
	t.Helper()
	b.Birth("A", "B")
	day = companytest.Born.AddDate(0, 0, 300).Truncate(24 * time.Hour)
	b.Add("C", "A", companytest.Addition{Replaces: "B", Until: day.Format(time.DateOnly)})
	b.Renew("A", companytest.Renewal{After: 60 * ovDay})
	b.Renew("B", companytest.Renewal{After: 60 * ovDay, Reason: "the card of A is away"})
	end = b.Retire("B", companytest.Retirement{ReplacedBy: "C", Until: day})
	return end, day
}

// The whole life: two keys, a third beside them, renewals in the overlap, and the end of the key that was replaced. The
// keys that stay sign their CRL again and keep the vouches between them; nothing of the ended key is left.
func TestTheEndOfAReplacedRootKeyIsClean(t *testing.T) {
	for _, certificateOnly := range []bool{false, true} {
		b := coNew(t)
		b.CertificateOnly = certificateOnly
		end, _ := reLife(t, b)
		coClean(t, b)
		want := "crl-A.pem vouches/openpgp-C-by-A.pgp vouches/x509-C-by-A.pem"
		if certificateOnly {
			want = "crl-A.pem vouches/x509-C-by-A.pem"
		}
		if got := ovNames(b, end); got != want {
			t.Errorf("certificate only %v: %s", certificateOnly, got)
		}
		if got := len(end.Record.Signatures); got != 4 {
			t.Errorf("%d signatures", got)
		}
		// The overlap is over: no renewal vouches again, and the two keys that stay go on as after a birth.
		c := b.Renew("A", companytest.Renewal{After: 250 * ovDay})
		if got := ovNames(b, c); got != "crl-A.pem" {
			t.Errorf("certificate only %v: %s after the next renewal", certificateOnly, got)
		}
		b.Revoke("A", files.ReasonSuperseded)
		coClean(t, b)
	}
}

// The key that ends can be the one that had vouched for a key that stays, and the set can have lost a key before that.
func TestTheEndOfAKeyThatVouchedOrAfterARevocationIsClean(t *testing.T) {
	b := coNew(t)
	b.Birth("A", "B")
	b.Add("C", "A", companytest.Addition{})
	b.Revoke("A", files.ReasonCompromised)
	coClean(t, b)
	end := b.Retire("B", companytest.Retirement{})
	coClean(t, b)
	if got := ovNames(b, end); got != "" {
		t.Errorf("the set of the last key has %s", got)
	}

	b = coNew(t)
	b.Birth("A", "B")
	day := companytest.Born.AddDate(1, 0, 0).Truncate(24 * time.Hour)
	b.Add("C", "A", companytest.Addition{Replaces: "A", Until: day.Format(time.DateOnly)})
	end = b.Retire("A", companytest.Retirement{ReplacedBy: "C", Until: day, After: 300 * ovDay})
	coClean(t, b)
	if got := ovNames(b, end); got != "" {
		t.Errorf("the set after the end has %s, and only the ended key had vouched", got)
	}
}

func TestAForgedEndOfAReplacedRootKeyIsFound(t *testing.T) {
	type bundle = companytest.Bundle
	type ceremony = companytest.Ceremony
	for name, c := range map[string]struct {
		want   string
		change func(b *bundle, c *ceremony, day string)
	}{
		"another replacement": {"its plan does not say that the key C, which was added to replace B, took its place", func(b *bundle, c *ceremony, _ string) {
			crPlan(b, c, `"replaced_by":"C"`, `"replaced_by":"A"`)
		}},
		"an earlier day": {"its overlap_until is before the day that the ceremony of the key C recorded", func(b *bundle, c *ceremony, day string) {
			crPlan(b, c, `"overlap_until":"`+day, `"overlap_until":"2027-01-01`)
		}},
		"a vouch less": {"the CRLs and the vouches of its trust set are not those that follow the set before it", func(b *bundle, c *ceremony, _ string) {
			delete(b.Files, b.SetDir(c)+"/vouches/x509-C-by-A.pem")
			c.Record.Artifacts = slices.DeleteFunc(c.Record.Artifacts, func(a files.FileRef) bool { return strings.HasSuffix(a.Path, "/x509-C-by-A.pem") })
			delete(b.Files, b.SetDir(c)+"/vouches/openpgp-C-by-A.pgp")
			c.Record.Artifacts = slices.DeleteFunc(c.Record.Artifacts, func(a files.FileRef) bool { return strings.HasSuffix(a.Path, "/openpgp-C-by-A.pgp") })
		}},
		"the CRL before": {"the number of the CRL of A is not its trust_sequence", func(b *bundle, c *ceremony, _ string) {
			b.Files[b.SetDir(c)+"/crl-A.pem"] = b.Files[b.SetDir(b.Ceremonies[len(b.Ceremonies)-2])+"/crl-A.pem"]
		}},
		"another signature of the CRL": {"the crl of A in its trust set is not the signature that its record names", func(b *bundle, c *ceremony, _ string) {
			crSigned(b, c, 0, strings.Repeat("0", 64))
		}},
		"another end of the CRLs": {"crl_ends of its plan is not the end of a CRL that is signed at this ceremony", func(b *bundle, c *ceremony, _ string) {
			crPlan(b, c, `"crl_ends":"2029-`, `"crl_ends":"2030-`)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			b := coNew(t)
			end, day := reLife(t, b)
			coClean(t, b)
			c.change(b, end, day.Format(time.DateOnly))
			b.Write()
			crFinding(t, b, end, c.want)
		})
	}
}

// The attempt of a stopped end names no root: several keys sign.
func TestAnAttemptOfTheEndOfARootKeyWithARootIsFound(t *testing.T) {
	b, _ := crBorn(t)
	c := b.Retire("A", companytest.Retirement{})
	b.Files[c.Path(files.AttemptFile)] = bytes.Replace(b.Files[c.Path(files.AttemptFile)], []byte(`"plan_sha256"`), []byte(`"root":"A","plan_sha256"`), 1)
	b.Close(c, func(string) bool { return false })
	if got := coReport(t, b); !strings.Contains(got, "its attempt names a root, and every root key signs the end of one") {
		t.Errorf("%s", got)
	}
}
