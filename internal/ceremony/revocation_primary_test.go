package ceremony_test

import (
	"path"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
)

// The revocation files of a birth are read and merged as they were written, and their digests are those of root.json.
func TestTheRevocationFilesOfABirthGoIntoItsCertificates(t *testing.T) {
	b := mmkNew(t, 2)
	made, err := b.run(t).make()
	if err != nil {
		t.Fatal(err)
	}
	// Both by fingerprint: the certificates of the trust set, and the revocations of each root.json.
	certs, roots := map[string][]byte{}, map[string]map[string]string{}
	for _, f := range made.Files {
		switch {
		case path.Dir(f.Path) == made.SetDir && strings.HasSuffix(f.Path, ".pgp"):
			own, _, err := openpgp.SplitCertifications(f.Data)
			if err != nil {
				t.Fatal(err)
			}
			held, err := openpgp.ParseHeldDigest(files.Digest(own))
			if err != nil {
				t.Fatal(err)
			}
			k, err := openpgp.ReadForeignCertificate(own, held)
			if err != nil {
				t.Fatal(err)
			}
			certs[k.Primary.Fingerprint] = f.Data
		case strings.HasSuffix(f.Path, "root.json"):
			root, err := files.ReadRootJSON(f.Data)
			if err != nil {
				t.Fatal(err)
			}
			roots[root.OpenPGPFingerprint] = root.Revocations
		}
	}
	merged := 0
	for _, f := range made.RevocationFiles {
		r, err := openpgp.ReadKeyRevocation(f.Data)
		if err != nil {
			t.Fatal(err)
		}
		if want := roots[r.Issuer()][r.Reason().Text]; want == "" || want != r.SHA256() || f.Path != r.Issuer()+"."+r.Reason().Text+".asc" {
			t.Errorf("%s: the digest %s, root.json has %q", f.Path, r.SHA256(), want)
		}
		out, err := openpgp.MergeKeyRevocation(certs[r.Issuer()], r, r.Reason())
		if err != nil {
			t.Fatalf("%s: %v", f.Path, err)
		}
		if err := openpgp.CertExtends(certs[r.Issuer()], out); err != nil {
			t.Error(err)
		}
		merged++
	}
	if merged != 4 {
		t.Errorf("%d revocations", merged)
	}
}
