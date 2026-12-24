//go:build linux

package cli

import (
	"context"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/personalstate"
)

// The facts of the verified certificate that a comparison of the wanted files needs: which user ID is the primary, which are retired, and the digest of
// the certificate. They come from the real adoption of a key that has a user ID that the wanted files retire. The names start with pf.
func TestTheStateHoldsThePrimaryTheRetiredUserIDsAndTheDigestOfTheCertificate(t *testing.T) {
	const person, gone = "Quokka Tester <quokka@example.org>", "Zoe Other <zoe@example.org>"
	k := exporttest.Make(t, exporttest.Spec{
		Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}, {Name: "Zoe Other", Email: "zoe@example.org"}},
		Subkeys:    exporttest.EncryptionAndSigning,
	})
	dir := apBundle(t, map[string]string{
		"ritueel.yaml":            aiSettings,
		"want/roots/openpgp.yaml": strings.Replace(aiRootFmt, "%q", `"`+k.Fingerprint+`"`, 1),
		"want/openpgp.yaml":       "version: 1\nuser_ids:\n  - {name: Zoe Other, address: zoe@example.org, retire: true}\n",
	})
	file := aiExport(t, "key.gpg", k.File)
	plan, digest := adPlan(t, dir, file)
	r := adRun(t, nil, "--dir", dir, "apply", plan, "--import", file, "--key-dir", apKeys(t), "--confirm", digest, "--passphrase-fd", adPipe(t, "", adNewPass))
	if r.code != ExitOK {
		t.Fatalf("the adoption: (%d, %q)", int(r.code), r.stderr)
	}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	st, err := personalstate.Read(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	if st.PrimaryUserID != person || !slices.Equal(st.UserIDs, []string{person}) || !slices.Equal(st.RetiredUserIDs, []string{gone}) {
		t.Errorf("primary %q, live %q, retired %q", st.PrimaryUserID, st.UserIDs, st.RetiredUserIDs)
	}
	if st.CertificateSHA256 != files.Digest(st.Certificate) || len(st.CertificateSHA256) != 64 {
		t.Errorf("the digest of the certificate: %q", st.CertificateSHA256)
	}
}
