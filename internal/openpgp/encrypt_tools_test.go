package openpgp_test

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

// gpg is the reader that matters: it must encrypt to the subkey that the certificate binds, take the secret block and
// decrypt with it. Each gpg runs in a home of its own, with no card daemon (verifier.NewGPGHome).

func gpgMust(t testing.TB, h *verifier.GPGHome, stdin []byte, args ...string) ([]byte, string) {
	t.Helper()
	out, status, err := h.Run(stdin, args...)
	if err != nil {
		t.Fatalf("gpg %v: %v: %q", args, err, status)
	}
	return out, status
}

func TestGpgEncryptsToTheSubkeyAndDecryptsWithTheSecretBlock(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		now := nowSec()
		e := encMake(t, b, now.Add(-3*time.Hour), now.Add(-2*time.Hour))
		block, err := openpgp.EncryptionSecretBlock(e.cert, fkDigest(e.cert), e.scalar)
		if err != nil {
			t.Fatalf("EncryptionSecretBlock: %v", err)
		}
		primary := e.primary
		keyID := strings.ToUpper(e.sub.Fingerprint()[24:])
		message := []byte("mail for the person\n")

		sender := verifier.NewGPGHome(t)
		gpgMust(t, sender, e.cert, "--import")
		sealed, status := gpgMust(t, sender, message, "--trust-model", "always", "--recipient", primary, "--encrypt")
		// GnuPG picks the new subkey by itself, over the older encryption subkey that the key had.
		listed, _ := gpgMust(t, sender, nil, "--with-colons", "--fingerprint", "--list-keys", primary)
		assertSubkeyLine(t, string(listed), e.sub.Fingerprint())
		if _, _, err := sender.Run(sealed, "--decrypt"); err == nil {
			t.Fatalf("a home with the certificate alone decrypts: %q", status)
		}

		gpgMust(t, sender, block, "--import")
		plain, status := gpgMust(t, sender, sealed, "--decrypt")
		if !bytes.Equal(plain, message) || !strings.Contains(status, "ENC_TO "+keyID) || !strings.Contains(status, "DECRYPTION_OKAY") {
			t.Fatalf("decrypt after the import of the block: %q, %q", plain, status)
		}

		// By hand on an empty home: the block first, then the certificate.
		fresh := verifier.NewGPGHome(t)
		gpgMust(t, fresh, block, "--import")
		gpgMust(t, fresh, e.cert, "--import")
		if plain, _ := gpgMust(t, fresh, sealed, "--decrypt"); !bytes.Equal(plain, message) {
			t.Fatalf("decrypt on a fresh home = %q", plain)
		}
		// The block alone is a key that GnuPG encrypts to and decrypts with.
		alone := verifier.NewGPGHome(t)
		gpgMust(t, alone, block, "--import")
		own, _ := gpgMust(t, alone, message, "--trust-model", "always", "--recipient", e.sub.Fingerprint()+"!", "--encrypt")
		if plain, _ := gpgMust(t, alone, own, "--decrypt"); !bytes.Equal(plain, message) {
			t.Fatalf("decrypt with the block alone = %q", plain)
		}
	})
}

// A second encryption subkey: gpg picks the newer one, and the block of the older one still builds from the certificate
// that holds both, and decrypts what was sent to the older one.
func TestGpgPicksTheNewerEncryptionSubkeyAndTheOlderStillDecrypts(t *testing.T) {
	b := fkNamed(t, "p384")
	now := nowSec()
	e := encMake(t, b, now.Add(-4*time.Hour), now.Add(-3*time.Hour))
	message := []byte("mail for the person\n")
	encrypt := func(cert []byte) ([]byte, string) {
		h := verifier.NewGPGHome(t)
		gpgMust(t, h, cert, "--import")
		return gpgMust(t, h, message, "--trust-model", "always", "--recipient", e.primary, "--encrypt")
	}
	old, _ := encrypt(e.cert)

	_, a := encIssuer(t, b, e.cert)
	scalar, err := openpgp.GenerateEncryptionScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := openpgp.NewEncryptionSubkey(scalar, now.Add(-2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	binding, err := openpgp.BindAdoptedEncryptionSubkey(rand.Reader, a, sub, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	cert := abMerge(t, e.cert, binding)
	newer, _ := encrypt(cert)

	for what, c := range map[string]struct {
		scalar, sealed, not []byte
		fp                  string
	}{
		"the older block": {e.scalar, old, newer, e.sub.Fingerprint()},
		"the newer block": {scalar, newer, old, sub.Fingerprint()},
	} {
		block, err := openpgp.EncryptionSecretBlock(cert, fkDigest(cert), c.scalar)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		h := verifier.NewGPGHome(t)
		gpgMust(t, h, block, "--import")
		gpgMust(t, h, cert, "--import")
		plain, status := gpgMust(t, h, c.sealed, "--decrypt")
		if !bytes.Equal(plain, message) || !strings.Contains(status, "ENC_TO "+strings.ToUpper(c.fp[24:])) {
			t.Errorf("%s: %q, %q", what, plain, status)
		}
		if _, _, err := h.Run(c.not, "--decrypt"); err == nil {
			t.Errorf("%s decrypts the mail to the other subkey", what)
		}
	}
}

// assertSubkeyLine requires the listing to hold the subkey as ECDH (18) on cv25519 that encrypts, with our fingerprint.
func assertSubkeyLine(t testing.TB, listing, fp string) {
	t.Helper()
	lines := strings.Split(listing, "\n")
	for i, l := range lines {
		if !strings.HasPrefix(l, "fpr:") || strings.Split(l, ":")[9] != strings.ToUpper(fp) || i == 0 {
			continue
		}
		f := strings.Split(lines[i-1], ":")
		if len(f) < 17 || f[0] != "sub" || f[3] != "18" || f[11] != "e" || f[16] != "cv25519" {
			t.Fatalf("the subkey line of gpg = %q", lines[i-1])
		}
		return
	}
	t.Fatalf("gpg lists no subkey with the fingerprint %s:\n%s", fp, listing)
}

// A key that gpg made itself is the vector: from its scalar and creation time this package writes the public subkey
// packet that gpg writes, with the same fingerprint and the same KDF parameters.
func TestTheSubkeyOfAScalarIsTheOneThatGpgMakes(t *testing.T) {
	h := verifier.NewGPGHome(t)
	// %no-protection: gpg makes the keys with no passphrase and asks for none.
	gpgMust(t, h, []byte("%no-protection\nKey-Type: eddsa\nKey-Curve: ed25519\nKey-Usage: cert\n"+
		"Subkey-Type: ecdh\nSubkey-Curve: cv25519\nSubkey-Usage: encrypt\n"+
		"Name-Real: Quokka Vector\nName-Email: vector@example.org\nExpire-Date: 0\n%commit\n"), "--generate-key")
	listed, _ := gpgMust(t, h, nil, "--with-colons", "--fingerprint", "--list-keys")
	primary := firstFingerprint(t, string(listed))
	exported, _ := gpgMust(t, h, nil, "--export-secret-subkeys", primary)

	var secret []byte
	for _, p := range splitPackets(t, exported) {
		if p.Tag == 7 {
			secret = p.Body
		}
	}
	const public = 56 // version, time, algorithm, curve, point, KDF
	if len(secret) < public+1+2+2 || secret[public] != 0 {
		t.Fatalf("gpg exported no unprotected secret subkey of %d public bytes (%d bytes)", public, len(secret))
	}
	bits := int(binary.BigEndian.Uint16(secret[public+1:]))
	n := (bits + 7) / 8
	if n > openpgp.EncryptionScalarLen || len(secret) != public+1+2+n+2 {
		t.Fatalf("the secret of gpg is a number of %d bits", bits)
	}
	// GnuPG keeps the number big-endian.
	scalar := make([]byte, openpgp.EncryptionScalarLen)
	copy(scalar[len(scalar)-n:], secret[public+3:public+3+n])
	slices.Reverse(scalar)
	created := time.Unix(int64(binary.BigEndian.Uint32(secret[1:5])), 0).UTC()

	sub, err := openpgp.NewEncryptionSubkey(scalar, created)
	if err != nil {
		t.Fatalf("NewEncryptionSubkey of the scalar of gpg (%s): %v", strconv.Itoa(bits)+" bits", err)
	}
	if got := splitPackets(t, sub.Packet())[0].Body; !bytes.Equal(got, secret[:public]) {
		t.Errorf("the public subkey packet\n got %x\nwant %x", got, secret[:public])
	}
	assertSubkeyLine(t, string(listed), sub.Fingerprint())
}

// firstFingerprint is the fingerprint of the first key of a colon listing.
func firstFingerprint(t testing.TB, listing string) string {
	t.Helper()
	for _, l := range strings.Split(listing, "\n") {
		if strings.HasPrefix(l, "fpr:") {
			return strings.Split(l, ":")[9]
		}
	}
	t.Fatalf("no fingerprint in %q", listing)
	return ""
}
