package history_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/strictjson"
)

// The tests of the revocation of a company's root key, on software keys in the place of the cards: the check of the
// history, and what a host does with the new list. The names start with cy.

func cySigned(b *companytest.Bundle, set string) rootlist.Signed {
	return rootlist.Signed{JSON: b.Files[set+"/root-list.json"], JWS: b.Files[set+"/root-list.jws"]}
}

func cyHeld(t *testing.T, data []byte) rootlist.Trust {
	t.Helper()
	held, err := rootlist.ParseHeld(data)
	if err != nil {
		t.Fatal(err)
	}
	return rootlist.HeldTrust(held)
}

func TestCyARevokedCompanyKeyIsClean(t *testing.T) {
	for _, label := range []string{"A", "B"} {
		for _, reason := range []string{files.ReasonCompromised, files.ReasonSuperseded} {
			b, birth := crBorn(t)
			c := b.Revoke(label, reason)
			coClean(t, b)
			list, err := rootlist.ParseList(b.Files[b.SetDir(c)+"/root-list.json"])
			if err != nil {
				t.Fatal(err)
			}
			if len(list.Roots) != 1 || list.Roots[0].Label == label || len(list.Removals) != 1 || list.Removals[0].Label != label || list.Sequence != birth.Sequence+1 {
				t.Errorf("%s, %s: %+v", label, reason, list)
			}
		}
	}
	// after renewals, and a renewal by the key that is left
	b, _ := crBorn(t)
	b.Renew("A", companytest.Renewal{})
	b.Revoke("A", files.ReasonCompromised)
	coClean(t, b)
	b.Renew("B", companytest.Renewal{})
	b.Renew("B", companytest.Renewal{})
	coClean(t, b)
}

// A host that took a list of the thief takes the list of the revocation afterwards (record 0006, rule 53).
func TestCyAHostThatTookTheListOfAThiefTakesOurs(t *testing.T) {
	b, birth := crBorn(t)
	now := companytest.Born.AddDate(0, 2, 0)
	first := b.Files[b.SetDir(birth)+"/root-list.json"]
	type thief struct {
		name string
		list rootlist.Signed
	}
	thieves := []thief{
		{"the highest number there is", b.ThiefList("A", strictjson.MaxSafeInt, true)},
		{"the number that ours gets", b.ThiefList("A", 2, true)},
		{"a number above ours", b.ThiefList("A", 3, false)},
	}
	b.Revoke("A", files.ReasonCompromised)
	set := b.SetDir(b.Ceremonies[len(b.Ceremonies)-1])
	ours := cySigned(b, set)
	for _, x := range thieves {
		if v := rootlist.Verify(x.list, cyHeld(t, first), now); !v.Accepted {
			t.Fatalf("%s: the host does not take the list of the thief, so the test shows nothing: %s", x.name, v.Reason)
		}
		v := rootlist.Verify(ours, cyHeld(t, x.list.JSON), now)
		if !v.Accepted || !v.Wayback || v.List == nil || len(v.List.Roots) != 1 || v.List.Roots[0].Label != "B" {
			t.Errorf("%s: %+v", x.name, v)
			continue
		}
		// and afterwards nothing that the stolen key signs
		if again := rootlist.Verify(x.list, cyHeld(t, ours.JSON), now); again.Accepted {
			t.Errorf("%s: a host with our list takes the list of the thief again", x.name)
		}
	}
	// the renewal by the key that is left is a list as every other for that host
	b.Renew("B", companytest.Renewal{})
	next := cySigned(b, b.SetDir(b.Ceremonies[len(b.Ceremonies)-1]))
	list, err := rootlist.ParseList(next.JSON)
	if err != nil {
		t.Fatal(err)
	}
	if v := rootlist.Verify(next, cyHeld(t, ours.JSON), list.SignedAt); !v.Accepted || v.Wayback {
		t.Errorf("the next renewal: %+v", v)
	}
	// a host that only has the pins of the birth, and no list, takes the list of the revocation too
	pins := []string{b.Root("A").X509SPKISHA256, b.Root("B").X509SPKISHA256}
	trust, err := rootlist.PinTrust(pins)
	if err != nil {
		t.Fatal(err)
	}
	if v := rootlist.Verify(ours, trust, now); !v.Accepted {
		t.Errorf("a host with the pins: %+v", v)
	}
}

func TestCyAChangedRevocationIsFound(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, c := range []struct {
		name, want string
		change     func(b *companytest.Bundle, birth, revoke *companytest.Ceremony)
	}{
		{"another revocation", "the revocation is not the one that the root.json", func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			c.Record.Revokes.RevocationSHA256 = digest
		}},
		{"the revocation of the other reason", "the revocation is not the one that the root.json", func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			c.Record.Revokes.Reason = files.ReasonSuperseded
		}},
		{"another removal authorisation", "the removal authorisation is not the one", func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			c.Record.Revokes.RemovalSHA256 = digest
		}},
		{"another pin", "does not name the two keys", func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			c.Record.Revokes.X509SPKISHA256 = digest
		}},
		{"another root", "its root is not the two keys of another label", func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			c.Record.Root.X509 = digest
		}},
		{"no test mark", "the test mark", func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			c.Record.Root.Test = false
		}},
		{"another set before it", "base_set is not the trust set before its own", func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			c.Record.Revokes.BaseSet = "trust/1-aaaaaaaa"
		}},
		{"another signature", "is not the signature that its record names", func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			c.Record.Signatures = files.CompanyRevokeSignatures(files.ListSignature{Label: "B", SHA256: digest})
		}},
		{"a list of the thief in the place of ours", "does not take its root list", func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			set, list := b.SetDir(c), b.ThiefList("B", 2, true)
			b.Files[set+"/root-list.json"], b.Files[set+"/root-list.jws"] = list.JSON, list.JWS
		}},
		{"the CA bundle of the birth", "does not fit its root list", func(b *companytest.Bundle, birth, c *companytest.Ceremony) {
			b.Files[b.SetDir(c)+"/ca-bundle.pem"] = b.Files[b.SetDir(birth)+"/ca-bundle.pem"]
		}},
		{"the keyring of the birth", "does not hold one primary for each key", func(b *companytest.Bundle, birth, c *companytest.Ceremony) {
			b.Files[b.SetDir(c)+"/keyring.gpg"] = b.Files[b.SetDir(birth)+"/keyring.gpg"]
		}},
		{"a byte of the primary that stays", "changes the primary of B", func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			path := b.SetDir(c) + "/keyring.gpg"
			data := bytes.Clone(b.Files[path])
			data[len(data)-1] ^= 1
			b.Files[path] = data
		}},
		{"the signature of another list", "does not take its root list", func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			b.Files[b.SetDir(c)+"/root-list.jws"] = b.ThiefList("B", 9, true).JWS
		}},
		{"the certificate of a later renewal", "changes the certificate of B", func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			set := b.SetDir(c)
			later := b.SetDir(b.Renew("B", companytest.Renewal{}))
			b.Files[set+"/ca-bundle.pem"] = bytes.Replace(b.Files[later+"/ca-bundle.pem"], []byte(" 3"), []byte(" 2"), 1)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, birth := crBorn(t)
			revoke := b.Revoke("A", files.ReasonCompromised)
			c.change(b, birth, revoke)
			b.Write()
			crFinding(t, b, revoke, c.want)
		})
	}
}

// A second record for the same set is a finding.
func TestCyARevocationIsRecordedOnce(t *testing.T) {
	b, _ := crBorn(t)
	b.Revoke("A", files.ReasonCompromised)
	again := *b.Ceremonies[1]
	record := *again.Record
	record.Artifacts = slices.Clone(record.Artifacts)
	again.Record, again.Folder = &record, companytest.Born.AddDate(0, 2, 0).Format("20060102T150405Z")+"-revoke"
	record.Ceremony = again.Folder
	b.Files[again.Path(files.TranscriptFile)] = []byte("transcript")
	b.Ceremonies = append(b.Ceremonies, &again)
	b.Write()
	crFinding(t, b, &again, "another record lists a file of its trust set")
}

// The key that is left is the card of the year, though it signed last.
func TestCyTheKeyThatIsLeftIsTheCardOfTheYear(t *testing.T) {
	b, _ := crBorn(t)
	b.Revoke("A", files.ReasonCompromised)
	b.Renew("B", companytest.Renewal{After: 24 * time.Hour})
	coClean(t, b)
}
