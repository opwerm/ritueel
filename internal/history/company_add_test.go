//go:build linux || darwin

package history_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/rootlist"
)

func TestAnAddedRootKeyIsClean(t *testing.T) {
	b, _ := crBorn(t)
	if c := b.Add("C", "A", companytest.Addition{Replaces: "B", Until: "2099-12-31"}); c.Sequence != 2 {
		t.Fatal(c.Sequence)
	}
	coClean(t, b)

	// After a renewal by A the card of the year is B, and a set may grow with no key replaced and no recovery keys.
	b = coNew(t)
	b.NoRecovery = true
	b.Birth("B", "D")
	b.Renew("B", companytest.Renewal{})
	b.Add("C", "D", companytest.Addition{}) // the new key stands between the two old ones
	coClean(t, b)
}

func TestAnAddedRootKeyVouchedByTheOtherCardNeedsAReason(t *testing.T) {
	b, _ := crBorn(t)
	crFinding(t, b, b.Add("C", "B", companytest.Addition{}), "the key B vouches, the card of the year was A, and it has no root_reason")

	b, _ = crBorn(t)
	b.Add("C", "B", companytest.Addition{Reason: "the first card is away"})
	coClean(t, b)
}

// After a revocation one key is left. The new key is added beside it, and the label of the revoked key is not used again.
func TestARootKeyIsAddedAfterARevocation(t *testing.T) {
	b, _ := crBorn(t)
	b.Revoke("A", files.ReasonCompromised)
	c := b.Add("C", "B", companytest.Addition{})
	if c.Sequence != 3 || len(c.Record.Signatures) != 10 {
		t.Errorf("number %d with %d signatures", c.Sequence, len(c.Record.Signatures))
	}
	coClean(t, b)
	list, err := rootlist.ParseList(b.Files[b.SetDir(c)+"/root-list.json"])
	if err != nil || len(list.Roots) != 2 || list.Roots[0].Label != "B" || list.Roots[1].Label != "C" || len(list.Removals) != 0 {
		t.Errorf("the root list %+v, %v", list, err)
	}
	// Forged by hand: the label of the revoked key once more, for another key.
	revoked := b.Root("A")
	b.EditRoot("A", func(r *files.RootJSON) { r.X509SPKISHA256 = b.Root("C").X509SPKISHA256 })
	if b.Write(); coReport(t, b) == "" {
		t.Errorf("the label A names another key than %s, and nothing is found", revoked.X509SPKISHA256)
	}
}

func TestAChangedAddedRootKeyIsFound(t *testing.T) {
	flip := func(b *companytest.Bundle, path string, at int) {
		data := bytes.Clone(b.Files[path])
		data[at] ^= 1
		b.Files[path] = data
	}
	// again writes the digests of the two vouch files into the root.json of C, as a person who forges them would.
	again := func(b *companytest.Bundle, set string) {
		b.EditRoot("C", func(r *files.RootJSON) {
			r.Vouches = &files.Vouches{OpenPGPSHA256: files.Digest(b.Files[set+"/vouches/openpgp-C-by-A.pgp"]),
				X509SHA256: files.Digest(b.Files[set+"/vouches/x509-C-by-A.pem"])}
		})
	}
	type change = func(b *companytest.Bundle, c *companytest.Ceremony, set string)
	plan := func(old, with string) change {
		return func(b *companytest.Bundle, c *companytest.Ceremony, _ string) { crPlan(b, c, old, with) }
	}
	for _, c := range []struct {
		name, want string
		change     change
	}{
		{"a primary that was there", "changes the certificate or the primary of A, a key that was there", func(b *companytest.Bundle, _ *companytest.Ceremony, set string) {
			// A byte of the user ID of A, the first key of the keyring.
			flip(b, set+"/keyring.gpg", bytes.Index(b.Files[set+"/keyring.gpg"], []byte("Example Co")))
		}},
		{"a certificate that was there", "changes the certificate or the primary of B, a key that was there", func(b *companytest.Bundle, c *companytest.Ceremony, set string) {
			// The certificate that B got from a renewal later stands in the place of the one that it had.
			later := b.SetDir(b.Renew("B", companytest.Renewal{}))
			const begin = "-----BEGIN"
			mine, now := strings.Split(string(b.Files[set+"/ca-bundle.pem"]), begin), strings.Split(string(b.Files[later+"/ca-bundle.pem"]), begin)
			mine[2] = now[2]
			b.Files[set+"/ca-bundle.pem"] = []byte(strings.Join(mine, begin))
		}},
		{"a byte of the root list", "a host that holds the list before it does not take its root list", func(b *companytest.Bundle, _ *companytest.Ceremony, set string) {
			coEdit(b, set+"/root-list.json", `"expires_at":"20`, `"expires_at":"21`)
		}},
		{"a changed vouch", "does not name the two vouch files of its trust set", func(b *companytest.Bundle, _ *companytest.Ceremony, set string) {
			flip(b, set+"/vouches/openpgp-C-by-A.pgp", len(b.Files[set+"/vouches/openpgp-C-by-A.pgp"])-1)
		}},
		{"a forged vouch", "openpgp-C-by-A.pgp is not one certification of the new primary by A", func(b *companytest.Bundle, _ *companytest.Ceremony, set string) {
			flip(b, set+"/vouches/openpgp-C-by-A.pgp", len(b.Files[set+"/vouches/openpgp-C-by-A.pgp"])-1)
			again(b, set)
		}},
		{"the root certificate as the cross-certificate", "x509-C-by-A.pem is not the cross-certificate of the new key by A", func(b *companytest.Bundle, _ *companytest.Ceremony, set string) {
			all := string(b.Files[set+"/ca-bundle.pem"])
			b.Files[set+"/vouches/x509-C-by-A.pem"] = []byte(all[strings.LastIndex(all, "-----BEGIN"):])
			again(b, set)
		}},
		{"another CRL", "crl-A.pem is not the first CRL of A", func(b *companytest.Bundle, _ *companytest.Ceremony, set string) {
			flip(b, set+"/crl-A.pem", 200)
		}},
		{"another key vouches in root.json", "does not name the two vouch files of its trust set and the key that made them", func(b *companytest.Bundle, _ *companytest.Ceremony, _ string) {
			b.EditRoot("C", func(r *files.RootJSON) { r.VouchedBy = "B" })
		}},
		{"another card in root.json", "names another card or row than the plan", func(b *companytest.Bundle, _ *companytest.Ceremony, _ string) {
			b.EditRoot("C", func(r *files.RootJSON) { r.StoreRef.Serial = "9999999" })
		}},
		{"another time in root.json", "has not the time of the ceremony", func(b *companytest.Bundle, _ *companytest.Ceremony, _ string) {
			b.EditRoot("C", func(r *files.RootJSON) { r.CreatedAt = "2026-11-14T10:00:00Z" })
		}},
		{"a root.json with no vouch", "is not that of a company's key of this label that was added on a card", func(b *companytest.Bundle, _ *companytest.Ceremony, _ string) {
			b.EditRoot("C", func(r *files.RootJSON) { r.Version, r.VouchedBy, r.Vouches = 1, "", nil })
		}},
		{"an added key in a birth", "the root.json of B is not that of a company's key of this label", func(b *companytest.Bundle, _ *companytest.Ceremony, _ string) {
			b.EditRoot("B", func(r *files.RootJSON) {
				r.Version, r.VouchedBy = files.ExtendedVersion, "A"
				r.Vouches = &files.Vouches{OpenPGPSHA256: strings.Repeat("a", 64), X509SHA256: strings.Repeat("b", 64)}
			})
		}},
		{"the key of an old label", "one key is named by two labels", func(b *companytest.Bundle, _ *companytest.Ceremony, _ string) {
			was := b.Root("B")
			b.EditRoot("C", func(r *files.RootJSON) { r.X509SPKISHA256 = was.X509SPKISHA256 })
		}},
		{"another day in the record", "its overlap_until is not that of its plan", func(_ *companytest.Bundle, c *companytest.Ceremony, _ string) {
			c.Record.OverlapUntil = "2098-12-31"
		}},
		{"a reason in the record only", "its root_reason is not that of its plan", func(_ *companytest.Bundle, c *companytest.Ceremony, _ string) {
			c.Record.RootReason = "none"
		}},
		{"another voucher in the plan", "the key that vouches is not the one of its plan", plan(`"vouched_by":"A"`, `"vouched_by":"B"`)},
		{"another end of the history", "its plan was made against another end of the history", func(b *companytest.Bundle, c *companytest.Ceremony, _ string) {
			crPlan(b, c, c.Record.PrevRecordSHA256, strings.Repeat("0", 64))
		}},
		{"another set before", "previous_set is not the trust set before its own", func(b *companytest.Bundle, c *companytest.Ceremony, _ string) {
			crPlan(b, c, b.SetDir(b.Ceremonies[0]), "trust/1-00000000")
		}},
		{"another card of an old key", "names another card or row for the key B", plan(`"card_serial":"7654321"`, `"card_serial":"7654322"`)},
		{"an old key with another pin", "the signers of its plan are not the root keys of the list before it", func(b *companytest.Bundle, c *companytest.Ceremony, _ string) {
			crPlan(b, c, b.Root("A").X509SPKISHA256, strings.Repeat("0", 64))
		}},
		{"another end of the vouches", "openpgp-C-by-A.pgp is not one certification", plan(`"vouch_ends":"2028-`, `"vouch_ends":"2029-`)},
		{"another serial of the vouch", "x509-C-by-A.pem is not the cross-certificate", plan(`"cross_serial":"5`, `"cross_serial":"6`)},
		{"another end of the CRL", "crl-A.pem is not the first CRL", plan(`"crl_ends":"2029-`, `"crl_ends":"2030-`)},
		{"another end of the key", "does not start at the ceremony time and end when its plan says", plan(`"ends":"2030-`, `"ends":"2031-`)},
		{"another name", "has not the serial and the name that its plan names", plan(`"certificate_name":"Example`, `"certificate_name":"Xxample`)},
		{"another user ID", "the new primary is not one key with one self-signature", plan(`"user_id":"Example`, `"user_id":"Xxample`)},
		{"another cross signature", "the cross-certificate of A in its trust set is not the signature that its record names", func(b *companytest.Bundle, c *companytest.Ceremony, _ string) {
			crSigned(b, c, 6, strings.Repeat("0", 64))
		}},
		{"another revocation signature", "the revocation signature compromised of C is not the one that its root.json names", func(b *companytest.Bundle, c *companytest.Ceremony, _ string) {
			crSigned(b, c, 1, strings.Repeat("0", 64))
		}},
		{"a signature about another key", "its signature 6 is not the openpgp-vouch by the key A", func(_ *companytest.Bundle, c *companytest.Ceremony, _ string) {
			c.Record.Signatures[5].(map[string]any)["subject"] = "B"
		}},
		{"a signature less", "it holds 10 signatures, and adding a root key beside 2 takes 11", func(_ *companytest.Bundle, c *companytest.Ceremony, _ string) {
			c.Record.Signatures = c.Record.Signatures[:10]
		}},
		{"no sealed file", "it does not list the sealed file of the card of the new key", func(b *companytest.Bundle, c *companytest.Ceremony, _ string) {
			coDrop(b, c, ".age")
		}},
		{"no proof of the recovery key", "does not say that the recovery key of C was made and then proven", func(b *companytest.Bundle, c *companytest.Ceremony, _ string) {
			coLines(b, c, func(l string) bool { return !strings.Contains(l, files.PurposeRecoveryProven) })
		}},
		{"no attestation of the card", "roots/C/attestation/card.pem", func(b *companytest.Bundle, c *companytest.Ceremony, _ string) {
			coDrop(b, c, "roots/C/attestation/card.pem")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, _ := crBorn(t)
			added := b.Add("C", "A", companytest.Addition{Replaces: "B", Until: "2099-12-31"})
			coClean(t, b)
			c.change(b, added, b.SetDir(added))
			b.Write()
			if got := coReport(t, b); !strings.Contains(got, c.want) {
				t.Errorf("no finding says %q:\n%s", c.want, got)
			}
		})
	}
}

// What a stopped ceremony left is not trust: the next one starts from the set of the birth, with a new label.
func TestAClosedAddedRootKeyIsNotTrust(t *testing.T) {
	all := coPrefix("trust/2-", "roots/C/", "sealed/")
	for name, c := range map[string]struct {
		keep   func(string) bool
		number int64
	}{
		"nothing stands":     {coPrefix(), 2},
		"the sealed file":    {coPrefix("sealed/"), 2},
		"the papers":         {coPrefix("roots/C/", "sealed/"), 2},
		"the whole set":      {all, 3},
		"without the list":   {func(p string) bool { return all(p) && !strings.Contains(p, "root-list") }, 3},
		"the vouches only":   {func(p string) bool { return strings.Contains(p, "/vouches/") }, 3},
		"the first CRL only": {func(p string) bool { return strings.Contains(p, "/crl-A.pem") }, 3},
	} {
		t.Run(name, func(t *testing.T) {
			b, _ := crBorn(t)
			b.Close(b.Add("C", "A", companytest.Addition{}), c.keep)
			coClean(t, b)
			if next := b.Add("D", "A", companytest.Addition{After: 200 * 24 * time.Hour}); next.Sequence != c.number {
				t.Errorf("number %d, want %d", next.Sequence, c.number)
			}
			coClean(t, b)
		})
	}
}

func TestWhatAClosedAddedRootKeyMayNotList(t *testing.T) {
	b, _ := crBorn(t)
	added := b.Add("C", "A", companytest.Addition{})
	set := b.SetDir(added)
	closing := b.Close(added, coPrefix("trust/2-", "roots/C/", "sealed/"))
	coClean(t, b)
	path := set + "/crl-B.pem"
	b.Files[path] = []byte("x")
	closing.Record.Artifacts = append(closing.Record.Artifacts, files.FileRef{Path: path})
	coWant(t, b, path+": a closing record lists it, and the closed ceremony writes no file of this name")

	b, _ = crBorn(t)
	added = b.Add("C", "A", companytest.Addition{})
	coEdit(b, added.Path(files.AttemptFile), `,"version":1`, `,"root":"A","version":1`)
	b.Close(added, coPrefix())
	coWant(t, b, "it closes the adding of a root key, and its attempt names a root, and several keys sign when a root key is added")
}

// A renewal after an added key would write a set without its vouches, and this version does not carry them on.
func TestARenewalAfterAnAddedRootKeyIsFound(t *testing.T) {
	b, _ := crBorn(t)
	b.Add("C", "A", companytest.Addition{})
	c := b.Renew("A", companytest.Renewal{})
	crFinding(t, b, c, "the trust set before its own has the vouches of an added key, and this version of ritueel does not carry them on")
}
