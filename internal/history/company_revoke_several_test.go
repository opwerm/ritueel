//go:build linux || darwin

package history_test

import (
	"bytes"
	"maps"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/rootlist"
)

// During the overlap three keys are active. Each of them can be revoked: the two others sign, and keep what they have. A
// vouched for C, so A signs its CRL too, and the vouch stays as long as both keys do.
func TestARootKeyIsRevokedDuringAnOverlap(t *testing.T) {
	for label, stay := range map[string]string{"A": "BC", "B": "AC", "C": "AB"} {
		t.Run(label, func(t *testing.T) {
			b, _ := crBorn(t)
			added := b.Add("C", "A", companytest.Addition{Replaces: "B", Until: "2099-12-31"})
			c := b.Revoke(label, files.ReasonCompromised)
			coClean(t, b)
			held, err := rootlist.ParseHeld(b.Files[b.SetDir(added)+"/root-list.json"])
			if err != nil {
				t.Fatal(err)
			}
			set := b.SetDir(c)
			list, err := rootlist.ParseList(b.Files[set+"/root-list.json"])
			if err != nil {
				t.Fatal(err)
			}
			v := rootlist.Verify(rootlist.Signed{JSON: b.Files[set+"/root-list.json"], JWS: b.Files[set+"/root-list.jws"]}, rootlist.HeldTrust(held), list.SignedAt)
			signatures := 3
			if label == "A" {
				signatures = 2
			}
			if !v.Accepted || len(list.Roots) != 2 || list.Roots[0].Label+list.Roots[1].Label != stay || c.Record.Root != nil || len(c.Record.Signatures) != signatures {
				t.Errorf("the roots %+v, a host says %+v, signatures %v", list.Roots, v, c.Record.Signatures)
			}
			crl, was := b.Files[set+"/crl-A.pem"], b.Files[b.SetDir(added)+"/crl-A.pem"]
			if (crl != nil) != (label != "A") || bytes.Equal(crl, was) {
				t.Errorf("the set has a CRL of A: %v, the one before: %v", crl != nil, bytes.Equal(crl, was))
			}
			want := map[string][]byte{}
			if label == "B" {
				want = b.Vouches(b.SetDir(added))
			}
			if got := b.Vouches(set); !maps.EqualFunc(got, want, bytes.Equal) || label == "B" && len(got) != 2 {
				t.Errorf("the set has %d vouches, want %d", len(got), len(want))
			}
		})
	}
}

func TestARevocationDuringAnOverlapIsHeldToTheSetBefore(t *testing.T) {
	const zeros = "0000000000000000000000000000000000000000000000000000000000000000"
	for _, c := range []struct {
		name, want string
		change     func(b *companytest.Bundle, birth, added, c *companytest.Ceremony)
	}{
		{"another key with the label", "does not name the two keys of a company's label", func(b *companytest.Bundle, _, _, c *companytest.Ceremony) {
			c.Record.Revokes.X509SPKISHA256 = zeros
		}},
		{"another revocation file", "the revocation is not the one that the root.json", func(b *companytest.Bundle, _, _, c *companytest.Ceremony) {
			c.Record.Revokes.RevocationSHA256 = zeros
		}},
		{"another removal", "the removal authorisation is not the one", func(b *companytest.Bundle, _, _, c *companytest.Ceremony) {
			c.Record.Revokes.RemovalSHA256 = zeros
		}},
		{"another set before it", "base_set is not the trust set before its own", func(b *companytest.Bundle, birth, _, c *companytest.Ceremony) {
			c.Record.Revokes.BaseSet = b.SetDir(birth)
		}},
		{"another signature", "the root-list signature of A in its trust set is not the one", func(b *companytest.Bundle, _, _, c *companytest.Ceremony) {
			c.Record.Signatures[1].(map[string]any)["signature_sha256"] = zeros
		}},
		{"another signature of the CRL", "the CRL of A in its trust set is not the signature that its record names", func(b *companytest.Bundle, _, _, c *companytest.Ceremony) {
			c.Record.Signatures[0].(map[string]any)["signature_sha256"] = zeros
		}},
		{"signed by a label that is not there", "its signatures are not one of each key that stays", func(b *companytest.Bundle, _, _, c *companytest.Ceremony) {
			c.Record.Signatures[2].(map[string]any)["key"] = "D"
			coDrop(b, c, "/vouches/openpgp-C-by-A.pgp") // no vouch is of a key that the record does not name
			coDrop(b, c, "/vouches/x509-C-by-A.pem")
		}},
		{"a changed CRL", "the CRL of A is not one that A signed", func(b *companytest.Bundle, _, _, c *companytest.Ceremony) {
			path := b.SetDir(c) + "/crl-A.pem"
			data := bytes.Clone(b.Files[path])
			data[200] ^= 1
			b.Files[path] = data
		}},
		{"a CRL that was not signed", "the key A has a CRL, or certified the revoked key, and did not sign its next CRL", func(b *companytest.Bundle, _, _, c *companytest.Ceremony) {
			cqNoCRL(b, c, "A")
		}},
		{"a CRL that the record does not list", "are the four files of the new trust set, the CRL of each key", func(b *companytest.Bundle, _, _, c *companytest.Ceremony) {
			coDrop(b, c, "/crl-A.pem")
		}},
		{"the CRL of the set before", "the number of the CRL of A is not its trust_sequence", func(b *companytest.Bundle, _, added, c *companytest.Ceremony) {
			b.Files[b.SetDir(c)+"/crl-A.pem"] = b.Files[b.SetDir(added)+"/crl-A.pem"]
		}},
		{"lost vouches", "loses vouches/openpgp-C-by-A.pgp, a vouch between two keys that stay", func(b *companytest.Bundle, _, _, c *companytest.Ceremony) {
			coDrop(b, c, "/vouches/openpgp-C-by-A.pgp")
			coDrop(b, c, "/vouches/x509-C-by-A.pem")
		}},
		{"a changed vouch", "changes or loses vouches/openpgp-C-by-A.pgp", func(b *companytest.Bundle, _, _, c *companytest.Ceremony) {
			path := b.SetDir(c) + "/vouches/openpgp-C-by-A.pgp"
			b.Files[path] = append(bytes.Clone(b.Files[path]), '\n')
		}},
		{"a byte of a primary that stays", "changes the primary of C", func(b *companytest.Bundle, _, _, c *companytest.Ceremony) {
			path := b.SetDir(c) + "/keyring.gpg"
			data := bytes.Clone(b.Files[path])
			data[len(data)-1] ^= 1
			b.Files[path] = data
		}},
		{"the CA bundle of the set before", "does not fit its root list", func(b *companytest.Bundle, _, added, c *companytest.Ceremony) {
			b.Files[b.SetDir(c)+"/ca-bundle.pem"] = b.Files[b.SetDir(added)+"/ca-bundle.pem"]
		}},
		{"a list of the thief", "does not take its root list", func(b *companytest.Bundle, _, _, c *companytest.Ceremony) {
			set, list := b.SetDir(c), b.ThiefList("A", 3, true)
			b.Files[set+"/root-list.json"], b.Files[set+"/root-list.jws"] = list.JSON, list.JWS
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, birth := crBorn(t)
			added := b.Add("C", "A", companytest.Addition{})
			revoke := b.Revoke("B", files.ReasonCompromised)
			c.change(b, birth, added, revoke)
			b.Write()
			crFinding(t, b, revoke, c.want)
		})
	}
}
