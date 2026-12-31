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
	"ritueel.id/ritueel/internal/ceremony/requesttest"
)

const ovDay = 24 * time.Hour

// ovAdded is a company bundle whose key C was added to replace B, vouched for by A. The three stand on the root list.
func ovAdded(t *testing.T) *companytest.Bundle {
	t.Helper()
	b, _ := crBorn(t)
	b.Add("C", "A", companytest.Addition{Replaces: "B", Until: "2099-12-31"})
	coClean(t, b)
	return b
}

// ovNames are the CRLs and the vouches of the newest set, sorted.
func ovNames(b *companytest.Bundle, c *companytest.Ceremony) string {
	var out []string
	set := b.SetDir(c)
	for label := range b.CRLs(set) {
		out = append(out, files.CRLFile(label))
	}
	for name := range b.Vouches(set) {
		out = append(out, name)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// During the overlap every yearly renewal by another key vouches again for the added key (record 0007, rule 7).
func TestARenewalDuringAnOverlapVouchesAgain(t *testing.T) {
	b := ovAdded(t)
	byB := b.Renew("B", companytest.Renewal{After: 200 * ovDay, Reason: "the card of A is away"})
	coClean(t, b)
	if got := ovNames(b, byB); got != "crl-A.pem crl-B.pem vouches/openpgp-C-by-A.pgp vouches/openpgp-C-by-B.pgp vouches/x509-C-by-A.pem vouches/x509-C-by-B.pem" {
		t.Error(got)
	}
	if got := len(byB.Record.Signatures); got != 6 {
		t.Errorf("%d signatures", got)
	}
	byA := b.Renew("A", companytest.Renewal{After: 100 * ovDay})
	coClean(t, b)
	if was, now := b.Files[b.SetDir(byB)+"/vouches/x509-C-by-A.pem"], b.Files[b.SetDir(byA)+"/vouches/x509-C-by-A.pem"]; bytes.Equal(was, now) {
		t.Error("the vouch of A is not made again")
	}
	for _, name := range []string{"crl-B.pem", "vouches/x509-C-by-B.pem", "vouches/openpgp-C-by-B.pgp"} {
		if !bytes.Equal(b.Files[b.SetDir(byB)+"/"+name], b.Files[b.SetDir(byA)+"/"+name]) {
			t.Error("a renewal by A changes " + name)
		}
	}
}

// The key that renews may sign an intermediate and vouch again in one ceremony: seven signatures, with one CRL.
func TestARenewalDuringAnOverlapSignsAnIntermediateToo(t *testing.T) {
	b := ovAdded(t)
	c := b.Renew("A", companytest.Renewal{After: 100 * ovDay, Request: requesttest.New(t, "mesh", "mesh.example.org"), Names: []string{"mesh.example.org"}})
	coClean(t, b)
	var kinds []string
	for _, s := range c.Record.Signatures {
		kinds = append(kinds, s.(map[string]any)["kind"].(string))
	}
	if got := strings.Join(kinds, " "); got != "primary-self-signature openpgp-vouch root-certificate intermediate-certificate cross-certificate crl root-list" {
		t.Error(got)
	}
	if got := ovNames(b, c); got != "crl-A.pem vouches/openpgp-C-by-A.pgp vouches/x509-C-by-A.pem" {
		t.Error(got)
	}
	crSigned(b, c, 4, strings.Repeat("0", 64))
	b.Write()
	crFinding(t, b, c, "the cross-certificate of its trust set is not the signature")
}

// The added key does not vouch for itself. It carries the vouches of the others on until they end.
func TestTheAddedKeyRenewsWithoutAVouch(t *testing.T) {
	b := ovAdded(t)
	c := b.Renew("C", companytest.Renewal{After: 200 * ovDay, Reason: "the cards of A and B are away"})
	coClean(t, b)
	if got := ovNames(b, c); got != "crl-A.pem vouches/openpgp-C-by-A.pgp vouches/x509-C-by-A.pem" {
		t.Error(got)
	}
	if got := len(c.Record.Signatures); got != 3 {
		t.Errorf("%d signatures", got)
	}
	// Thirteen months after the adding the vouch of A has ended, and the set that is made then has it no more.
	c = b.Renew("C", companytest.Renewal{After: 210 * ovDay, Reason: "the cards of A and B are away"})
	coClean(t, b)
	if got := ovNames(b, c); got != "crl-A.pem" {
		t.Error(got)
	}
}

// Without a key to replace there is no overlap: the vouch is carried on until it ends, and the CRL is signed each year.
func TestARenewalWithoutAnOverlapDoesNotVouch(t *testing.T) {
	b, _ := crBorn(t)
	added := b.Add("C", "A", companytest.Addition{})
	c := b.Renew("A", companytest.Renewal{After: 300 * ovDay})
	coClean(t, b)
	if got := ovNames(b, c); got != "crl-A.pem vouches/openpgp-C-by-A.pgp vouches/x509-C-by-A.pem" {
		t.Error(got)
	}
	if bytes.Equal(b.Files[b.SetDir(added)+"/crl-A.pem"], b.Files[b.SetDir(c)+"/crl-A.pem"]) {
		t.Error("the CRL of A is not signed again")
	}
	if got := len(c.Record.Signatures); got != 4 {
		t.Errorf("%d signatures", got)
	}
}

// After the revoke of a lost key a new one is added, and then the next: each key with a CRL signs its next one, and the
// live vouch of the first added key stays.
func TestARootKeyIsAddedToASetWithVouches(t *testing.T) {
	b, _ := crBorn(t)
	b.Add("C", "A", companytest.Addition{})
	b.Revoke("B", files.ReasonSuperseded)
	b.Renew("A", companytest.Renewal{After: 30 * ovDay})
	coClean(t, b)
	c := b.Add("D", "C", companytest.Addition{After: 30 * ovDay, Replaces: "A", Until: "2099-12-31", Reason: "the card of A is away"})
	coClean(t, b)
	if got := ovNames(b, c); !strings.Contains(got, "crl-C.pem") || !strings.Contains(got, "vouches/x509-D-by-C.pem") {
		t.Error(got)
	}
	next := b.Renew("A", companytest.Renewal{After: 30 * ovDay, Reason: "A signs"})
	coClean(t, b)
	if got := ovNames(b, next); !strings.Contains(got, "vouches/x509-D-by-A.pem") || !strings.Contains(got, "vouches/x509-D-by-C.pem") {
		t.Error(got)
	}
}

func TestARenewalThatDoesNotVouchAsItsOverlapAsksIsFound(t *testing.T) {
	b := ovAdded(t)
	c := b.Renew("A", companytest.Renewal{After: 200 * ovDay, NoVouch: true})
	crFinding(t, b, c, "the key C was added to replace one that is still on the root list, and the renewal does not vouch for it again")

	b, _ = crBorn(t)
	b.Add("C", "A", companytest.Addition{})
	c = b.Renew("A", companytest.Renewal{After: 200 * ovDay, VouchFor: "C"})
	crFinding(t, b, c, "its plan vouches for the key C, and no overlap of that key asks for it")
}

func TestAChangedRenewalDuringAnOverlapIsFound(t *testing.T) {
	flip := func(b *companytest.Bundle, path string, at int) {
		data := bytes.Clone(b.Files[path])
		data[at] ^= 1
		b.Files[path] = data
	}
	type change = func(b *companytest.Bundle, c *companytest.Ceremony, set string)
	for _, c := range []struct {
		name, want string
		change     change
	}{
		{"a CRL less", "a CRL of a key on the list is never lost", func(b *companytest.Bundle, c *companytest.Ceremony, _ string) {
			coDrop(b, c, "/crl-A.pem")
		}},
		{"a carried vouch less", "are not those that follow the set before it", func(b *companytest.Bundle, c *companytest.Ceremony, _ string) {
			coDrop(b, c, "/vouches/openpgp-C-by-A.pgp")
		}},
		{"a carried CRL changed", "its trust set changes crl-A.pem, which this ceremony does not sign again", func(b *companytest.Bundle, _ *companytest.Ceremony, set string) {
			flip(b, set+"/crl-A.pem", 200)
		}},
		{"a carried vouch changed", "its trust set changes vouches/x509-C-by-A.pem", func(b *companytest.Bundle, _ *companytest.Ceremony, set string) {
			flip(b, set+"/vouches/x509-C-by-A.pem", 200)
		}},
		{"a new certification changed", "openpgp-C-by-B.pgp is not one certification of the new primary by B", func(b *companytest.Bundle, _ *companytest.Ceremony, set string) {
			flip(b, set+"/vouches/openpgp-C-by-B.pgp", len(b.Files[set+"/vouches/openpgp-C-by-B.pgp"])-1)
		}},
		{"a new cross-certificate changed", "x509-C-by-B.pem is not the cross-certificate", func(b *companytest.Bundle, _ *companytest.Ceremony, set string) {
			flip(b, set+"/vouches/x509-C-by-B.pem", 200)
		}},
		{"the CRL of another key", "the CRL of its root is not one that its root signed", func(b *companytest.Bundle, _ *companytest.Ceremony, set string) {
			b.Files[set+"/crl-B.pem"] = b.Files[set+"/crl-A.pem"]
		}},
		{"another serial in the plan", "x509-C-by-B.pem is not the cross-certificate", func(b *companytest.Bundle, c *companytest.Ceremony, _ string) {
			crPlan(b, c, `"cross_serial":"`, `"cross_serial":"1`)
		}},
		{"another digest in the record", "is not the signature that its record names", func(b *companytest.Bundle, c *companytest.Ceremony, _ string) {
			crSigned(b, c, 1, strings.Repeat("0", 64))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := ovAdded(t)
			renewal := b.Renew("B", companytest.Renewal{After: 200 * ovDay, Reason: "the card of A is away"})
			coClean(t, b)
			c.change(b, renewal, b.SetDir(renewal))
			b.Write()
			if got := coReport(t, b); !strings.Contains(got, c.want) {
				t.Errorf("no finding says %q:\n%s", c.want, got)
			}
		})
	}
}

// A closed renewal of an overlap may list the CRLs and the vouches of its set, and it is not trust.
func TestAClosedRenewalDuringAnOverlapIsNotTrust(t *testing.T) {
	for name, keep := range map[string]func(string) bool{
		"nothing":     coPrefix(),
		"the set":     coPrefix("trust/3-"),
		"the vouches": func(p string) bool { return strings.Contains(p, "/vouches/") },
	} {
		t.Run(name, func(t *testing.T) {
			b := ovAdded(t)
			b.Close(b.Renew("A", companytest.Renewal{After: 200 * ovDay}), keep)
			coClean(t, b)
			b.Renew("A", companytest.Renewal{After: 220 * ovDay})
			coClean(t, b)
		})
	}
}
