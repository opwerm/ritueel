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
		{"a CRL that no key had", "the trust set before its own has no CRL of B, and its own has one", func(b *bundle, _, c *ceremony) {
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
