//go:build linux || darwin

package history_test

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/port"
)

// crBorn is a company bundle after the birth of the keys A and B.
func crBorn(t *testing.T) (*companytest.Bundle, *companytest.Ceremony) {
	t.Helper()
	b := coNew(t)
	return b, b.Birth("A", "B")
}

// crFinding expects a finding about the record of the ceremony that says want.
func crFinding(t *testing.T, b *companytest.Bundle, c *companytest.Ceremony, want string) {
	t.Helper()
	got := coReport(t, b)
	if !strings.Contains(got, c.Path(files.RecordFile)) || !strings.Contains(got, want) {
		t.Errorf("no finding about the renewal says %q:\n%s", want, got)
	}
}

func TestACompanyRenewalIsClean(t *testing.T) {
	b, _ := crBorn(t)
	first := b.Renew("A", companytest.Renewal{}) // a birth counts both, so A is the card of the year
	coClean(t, b)
	b.Renew("B", companytest.Renewal{})
	coClean(t, b)
	b.Renew("A", companytest.Renewal{})
	coClean(t, b)
	if first.Sequence != 2 {
		t.Fatal(first.Sequence)
	}
}

func TestACompanyRenewalByTheOtherCardNeedsAReason(t *testing.T) {
	b, _ := crBorn(t)
	c := b.Renew("B", companytest.Renewal{})
	crFinding(t, b, c, "the card of the year was A, and it has no root_reason")

	b, _ = crBorn(t)
	b.Renew("B", companytest.Renewal{Reason: "the first card is away"})
	coClean(t, b)

	// After a renewal by B alone, the card of the year is still A.
	c = b.Renew("B", companytest.Renewal{})
	crFinding(t, b, c, "the card of the year was A")
}

func TestAChangedCompanyRenewalIsFound(t *testing.T) {
	// root is the certificate of a label in a set: the blocks of the bundle are in list order.
	blocks := func(data []byte) [][]byte {
		const end = "-----END CERTIFICATE-----\n"
		parts := bytes.SplitAfter(data, []byte(end))
		return parts[:len(parts)-1]
	}
	for _, c := range []struct {
		name, want string
		change     func(b *companytest.Bundle, birth, renewal *companytest.Ceremony)
	}{
		{"the certificate of the other root", "changes the certificate of another key", func(b *companytest.Bundle, birth, renewal *companytest.Ceremony) {
			// A later renewal by B makes another certificate of the same key, which is put into the set before it.
			set := b.SetDir(renewal)
			later := b.SetDir(b.Renew("B", companytest.Renewal{}))
			b.Files[set+"/ca-bundle.pem"] = append(bytes.Clone(blocks(b.Files[set+"/ca-bundle.pem"])[0]), blocks(b.Files[later+"/ca-bundle.pem"])[1]...)
		}},
		{"the whole bundle before", "does not fit its root list", func(b *companytest.Bundle, birth, renewal *companytest.Ceremony) {
			b.Files[b.SetDir(renewal)+"/ca-bundle.pem"] = b.Files[b.SetDir(birth)+"/ca-bundle.pem"]
		}},
		{"the certificate before", "has the serial of the one before", func(b *companytest.Bundle, birth, renewal *companytest.Ceremony) {
			set := b.SetDir(renewal)
			// The first line is that of the new set, the block of A is that of the set before.
			mine, was := blocks(b.Files[set+"/ca-bundle.pem"]), blocks(b.Files[b.SetDir(birth)+"/ca-bundle.pem"])
			head, _, _ := bytes.Cut(mine[0], []byte("-----BEGIN"))
			_, block, _ := bytes.Cut(was[0], []byte("-----BEGIN"))
			b.Files[set+"/ca-bundle.pem"] = slices.Concat(head, []byte("-----BEGIN"), block, mine[1])
		}},
		{"the keyring before", "not the one before it with one self-signature added", func(b *companytest.Bundle, birth, renewal *companytest.Ceremony) {
			b.Files[b.SetDir(renewal)+"/keyring.gpg"] = b.Files[b.SetDir(birth)+"/keyring.gpg"]
		}},
		{"a byte of the other primary", "primary of another key", func(b *companytest.Bundle, birth, renewal *companytest.Ceremony) {
			data := bytes.Clone(b.Files[b.SetDir(renewal)+"/keyring.gpg"])
			data[len(data)-1] ^= 1
			b.Files[b.SetDir(renewal)+"/keyring.gpg"] = data
		}},
		{"another end of an item", "the items of its plan", func(b *companytest.Bundle, birth, renewal *companytest.Ceremony) {
			crPlan(b, renewal, `"ends":"2030-`, `"ends":"2031-`)
		}},
		{"another previous set", "previous_set is not the trust set before its own", func(b *companytest.Bundle, birth, renewal *companytest.Ceremony) {
			crPlan(b, renewal, `"previous_set":"`+b.SetDir(birth), `"previous_set":"trust/1-00000000`)
		}},
		{"another key in the root", "not the two keys of a company's label", func(b *companytest.Bundle, birth, renewal *companytest.Ceremony) {
			was, now := renewal.Record.Root.X509, strings.Repeat("0", 64)
			renewal.Record.Root.X509 = now
			crPlanAll(b, renewal, was, now)
			for _, name := range []string{files.SignaturesFile} {
				b.Files[renewal.Path(name)] = bytes.ReplaceAll(b.Files[renewal.Path(name)], []byte(was), []byte(now))
			}
		}},
		{"a sequence with a gap", "are not its trust_sequence", func(b *companytest.Bundle, birth, renewal *companytest.Ceremony) {
			renewal.Record.TrustSequence = 3
			crPlan(b, renewal, `"trust_sequence":2`, `"trust_sequence":3`)
		}},
		{"a root.json among the files", "no root.json", func(b *companytest.Bundle, birth, renewal *companytest.Ceremony) {
			path := "roots/A/" + files.RootJSONFile
			renewal.Record.Artifacts = append([]files.FileRef{{Path: path}}, renewal.Record.Artifacts...)
		}},
		{"a journal with a signature less", "do not hold the three signatures", func(b *companytest.Bundle, birth, renewal *companytest.Ceremony) {
			path := renewal.Path(files.SignaturesFile)
			lines := bytes.SplitAfter(b.Files[path], []byte("\n"))
			b.Files[path] = slices.Concat(lines[0], lines[2])
		}},
		{"another signature digest", "is not the signature that its record names", func(b *companytest.Bundle, birth, renewal *companytest.Ceremony) {
			crSigned(b, renewal, 1, strings.Repeat("0", 64))
		}},
		{"a byte of the root list", "a host that holds the list before it does not take its root list", func(b *companytest.Bundle, birth, renewal *companytest.Ceremony) {
			path := b.SetDir(renewal) + "/root-list.json"
			b.Files[path] = bytes.Replace(b.Files[path], []byte(`"expires_at":"20`), []byte(`"expires_at":"21`), 1)
		}},
		{"only the root list", "what it applied is not what its plan applies", func(b *companytest.Bundle, birth, renewal *companytest.Ceremony) {
			renewal.Record.Applied = renewal.Record.Applied[1:]
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, birth := crBorn(t)
			renewal := b.Renew("A", companytest.Renewal{After: 300 * 24 * time.Hour})
			coClean(t, b)
			c.change(b, birth, renewal)
			b.Write()
			if got := coReport(t, b); !strings.Contains(got, c.want) {
				t.Errorf("no finding says %q:\n%s", c.want, got)
			}
		})
	}
}

// A certificate that the key of the root signed itself, and that the record names, is still held to the one before.
func TestAForgedCertificateOfACompanyRenewalIsFound(t *testing.T) {
	for _, c := range []struct {
		name, want string
		change     func(cert *x509.Certificate)
	}{
		{"a shorter end", "does not start at the ceremony time and end 36 months later", func(cert *x509.Certificate) {
			cert.NotAfter = cert.NotAfter.AddDate(-2, 0, 0)
		}},
		{"another subject", "changes the subject, the key or the constraints", func(cert *x509.Certificate) {
			cert.RawSubject = nil
			cert.Subject = pkix.Name{CommonName: "Another Co"}
		}},
		{"one extension more", "changes the subject, the key or the constraints", func(cert *x509.Certificate) {
			cert.ExtraExtensions = append(cert.ExtraExtensions, pkix.Extension{Id: []int{1, 3, 6, 1, 4, 1, 99999, 1}, Value: []byte{5, 0}})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, _ := crBorn(t)
			renewal := b.Renew("A", companytest.Renewal{})
			path := b.SetDir(renewal) + "/ca-bundle.pem"
			block, _ := pem.Decode(b.Files[path])
			was, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{SerialNumber: was.SerialNumber, RawSubject: was.RawSubject, NotBefore: was.NotBefore,
				NotAfter: was.NotAfter, SignatureAlgorithm: was.SignatureAlgorithm, ExtraExtensions: slices.Clone(was.Extensions)}
			c.change(template)
			key := b.Signer("A", port.PurposeX509Root)
			der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			forged, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			b.Files[path] = bytes.Replace(b.Files[path], pem.EncodeToMemory(block), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 1)
			crSigned(b, renewal, 1, files.Digest(forged.Signature))
			b.Write()
			if got := coReport(t, b); !strings.Contains(got, c.want) {
				t.Errorf("no finding says %q:\n%s", c.want, got)
			}
		})
	}
}

// crSigned gives the signature at i of the record and its journal another digest.
func crSigned(b *companytest.Bundle, c *companytest.Ceremony, i int, digest string) {
	m := c.Record.Signatures[i].(map[string]any)
	path := c.Path(files.SignaturesFile)
	b.Files[path] = bytes.ReplaceAll(b.Files[path], []byte(m["signature_sha256"].(string)), []byte(digest))
	m["signature_sha256"] = digest
}

// crRefresh gives the attempt the digest of the plan.
func crRefresh(b *companytest.Bundle, c *companytest.Ceremony) {
	path := c.Path(files.AttemptFile)
	attempt := b.Files[path]
	_, rest, _ := bytes.Cut(attempt, []byte(`"plan_sha256":"`))
	b.Files[path] = bytes.Replace(attempt, rest[:64], []byte(files.Digest(b.Files[c.Path(files.PlanFile)])), 1)
}

func crPlan(b *companytest.Bundle, c *companytest.Ceremony, old, with string) {
	coEdit(b, c.Path(files.PlanFile), old, with)
	crRefresh(b, c)
}

func crPlanAll(b *companytest.Bundle, c *companytest.Ceremony, old, with string) {
	b.Files[c.Path(files.PlanFile)] = bytes.ReplaceAll(b.Files[c.Path(files.PlanFile)], []byte(old), []byte(with))
	crRefresh(b, c)
}

func TestTheSetOfAClosedCompanyRenewalIsNotTrust(t *testing.T) {
	b, birth := crBorn(t)
	renewal := b.Renew("A", companytest.Renewal{})
	set := b.SetDir(renewal)
	b.Close(renewal, coPrefix("trust/"))
	coClean(t, b)
	s := coState(t, b)
	if s.NewestListed == nil || s.NewestListed.Name != strings.TrimPrefix(b.SetDir(birth), "trust/") || len(s.Lists) != 1 || !slices.Equal(s.DeadNumbers, []int64{2}) {
		t.Errorf("the set of the closed renewal %s is trust, or its number is not as expected: %+v %v", set, s.Lists, s.DeadNumbers)
	}
	// The renewal after it takes the next number, and the one of the closed ceremony is then dead.
	again := b.Renew("A", companytest.Renewal{After: 340 * 24 * time.Hour})
	coClean(t, b)
	if again.Sequence != 3 {
		t.Fatal(again.Sequence)
	}
	if s := coState(t, b); len(s.DeadNumbers) != 1 || s.DeadNumbers[0] != 2 {
		t.Errorf("the dead numbers are %v, want 2", s.DeadNumbers)
	}
}
