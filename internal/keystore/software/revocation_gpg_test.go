package software

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

// gpgRevokes gives gpg, in a home of its own, the certificate and then file, and holds gpg to it that
// the key is revoked afterwards and was not before. file is what a person pipes to `gpg --import`.
func gpgRevokes(t *testing.T, cert, file []byte) {
	t.Helper()
	h := verifier.NewGPGHome(t)
	validity := func() string {
		t.Helper()
		out, status, err := h.Run(nil, "--with-colons", "--list-keys")
		if err != nil {
			t.Fatalf("gpg --list-keys: %v: %s", err, status)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if f := strings.Split(line, ":"); f[0] == "pub" {
				return f[1]
			}
		}
		t.Fatal("gpg lists no key")
		return ""
	}
	if _, status, err := h.Run(cert, "--import"); err != nil {
		t.Fatalf("gpg --import of the certificate: %v: %s", err, status)
	}
	if v := validity(); v == "r" {
		t.Fatal("the key is revoked before the import")
	}
	_, status, err := h.Run(file, "--import")
	if err != nil {
		t.Fatalf("gpg --import of the revocation: %v: %s", err, status)
	}
	if v := validity(); v != "r" {
		t.Errorf("the validity of the key is %q, want r (revoked): %s", v, status)
	}
}

func TestGPGImportsTheStoredRevocationOfATestRoot(t *testing.T) {
	for _, r := range allReasons {
		t.Run(r.Text, func(t *testing.T) {
			s, _, keys := openStore(t)
			k := mustGenerate(t)
			if err := s.SaveRevocation("A", r.Text, revocationFor(t, k, r)); err != nil {
				t.Fatal(err)
			}
			gpgRevokes(t, certFor(t, k), readKeyFile(t, keys, "A.revocation."+r.Text+".asc"))
		})
	}
}

// The encrypted file holds the binary packet: `age -d FILE | gpg --import`.
func TestGPGImportsTheStoredRevocationThatAgeOpens(t *testing.T) {
	lowWork(t)
	bundle, keys := newBundle(t)
	s, err := Open(Config{KeyDir: keys, BundleDir: bundle, Mode: ModePassphrase, Passphrases: ReaderSource(strings.NewReader(testPass + "\n"))})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	k := mustGenerate(t)
	if err := s.SaveRevocation("A", openpgp.Compromised.Text, revocationFor(t, k, openpgp.Compromised)); err != nil {
		t.Fatal(err)
	}
	r, err := openScrypt([]byte(testPass), readKeyFile(t, keys, "A.revocation.compromised.pgp.age"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	gpgRevokes(t, certFor(t, k), opened)
}

// A file of the earlier form, a PGP SIGNATURE block, is used with `gpg --dearmor < FILE | gpg --import`.
func TestGPGImportsAnOldRevocationFileAfterDearmor(t *testing.T) {
	k := mustGenerate(t)
	old, err := armorEncode("PGP SIGNATURE", revocationFor(t, k, openpgp.Compromised))
	if err != nil {
		t.Fatal(err)
	}
	h := verifier.NewGPGHome(t)
	_, status, err := h.Run(old, "--import")
	if err == nil {
		t.Errorf("gpg --import takes the old form as it is: %s", status)
	}
	t.Logf("gpg --import of the old form: %v: %s", err, status)
	packet, status, err := h.Run(old, "--dearmor")
	if err != nil || bytes.HasPrefix(packet, []byte("-----")) {
		t.Fatalf("gpg --dearmor: %v: %s", err, status)
	}
	gpgRevokes(t, certFor(t, k), packet)
}
