package software

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/testrepo"
)

// The files in testdata/released-files were written by the released versions of ritueel (its README says how).
// A later build must open each of them: a file that is sealed today is read years later.

// releasedPassphrase opens every one of them. It is written here and not taken from testPass, so that a change of
// the other tests does not change what these files need.
const releasedPassphrase = "plover quartz-lamp hedgerow tumbles"

// releasedFacts is what the release that wrote the files saw in them.
type releasedFacts struct {
	X509SPKI    string `json:"x509_spki_sha256"`
	OpenPGPSPKI string `json:"openpgp_spki_sha256"`
	Fingerprint string `json:"adopted_fingerprint"`
	Created     int64  `json:"adopted_created"`
	Cert        []byte `json:"adopted_cert"`
	EncPrimary  string `json:"encryption_primary"`
	EncSubkey   string `json:"encryption_subkey"`
	EncSecret   string `json:"encryption_secret_sha256"`
}

type releasedSource struct{}

func (releasedSource) Passphrase(context.Context, Purpose) ([]byte, error) {
	return []byte(releasedPassphrase), nil
}

func hexSHA256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func spkiSHA256(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return hexSHA256(der)
}

func TestTheFilesOfTheReleasedVersionsStillOpen(t *testing.T) {
	for _, version := range []string{"0.1.0", "0.2.0"} {
		t.Run(version, func(t *testing.T) {
			from := testrepo.Path(t, "testdata", "released-files", version, "keys")
			read := func(name string) []byte {
				t.Helper()
				data, err := os.ReadFile(filepath.Join(from, name))
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			var want releasedFacts
			if err := json.Unmarshal(read("facts.json"), &want); err != nil {
				t.Fatal(err)
			}

			// The key files are opened from a key folder outside every work tree, as a person's are.
			bundle, keys := newBundle(t)
			for _, name := range []string{"A.x509.key.age", "A.openpgp.key.age", "B.openpgp.key.age"} {
				if err := os.WriteFile(filepath.Join(keys, name), read(name), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			s, err := Open(Config{KeyDir: keys, BundleDir: bundle, Mode: ModePassphrase, Passphrases: releasedSource{}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			ctx := context.Background()

			root, err := s.OpenX509(ctx, "A")
			if err != nil {
				t.Fatalf("the X.509 key file: %v", err)
			}
			t.Cleanup(func() { _ = root.Close() })
			if got := spkiSHA256(t, root.Public()); got != want.X509SPKI {
				t.Errorf("the X.509 key file holds the key %s, want %s", got, want.X509SPKI)
			}

			primary, err := s.OpenOpenPGP(ctx, "A")
			if err != nil {
				t.Fatalf("the OpenPGP key file: %v", err)
			}
			t.Cleanup(func() { _ = primary.Key.Close() })
			if got := spkiSHA256(t, primary.Key.Public()); got != want.OpenPGPSPKI {
				t.Errorf("the OpenPGP key file holds the key %s, want %s", got, want.OpenPGPSPKI)
			}

			adopted, err := s.OpenAdopted(ctx, "B", Expect{
				Fingerprint: want.Fingerprint, Created: time.Unix(want.Created, 0).UTC(), Cert: want.Cert,
			})
			if err != nil {
				t.Fatalf("the key file of an adopted key: %v", err)
			}
			t.Cleanup(func() { _ = adopted.Close() })

			content, err := OpenRecoveryFile([]byte(releasedPassphrase), read("recovery.age"))
			if err != nil {
				t.Fatalf("the recovery file: %v", err)
			}
			if got, want := string(content), `{"made_up":"content of a recovery file","v":1}`; got != want {
				t.Errorf("the recovery file holds %q, want %q", got, want)
			}

			cards, err := OpenCardSecrets([]byte(releasedPassphrase), read("card-secrets.age"), func(c *CardSecrets) error {
				if c.Card != "daily" || c.Serial != "123" || c.Generation != 1 || c.Ceremony != "2026-01-02-apply" || len(c.Secrets) != 1 {
					t.Errorf("the sealed file of a card names %q, %q, %d, %q and %d secrets", c.Card, c.Serial, c.Generation, c.Ceremony, len(c.Secrets))
				}
				return nil
			})
			if err != nil {
				t.Fatalf("the sealed file of a card: %v", err)
			}
			cards.Wipe()

			enc, err := OpenEncryptionKey([]byte(releasedPassphrase), read("encryption-key.age"), func(*EncryptionKey) error { return nil })
			if err != nil {
				t.Fatalf("the backup of the encryption key: %v", err)
			}
			t.Cleanup(enc.Wipe)
			if enc.Primary != want.EncPrimary || enc.Fingerprint != want.EncSubkey || hexSHA256(enc.SecretKey.Value()) != want.EncSecret {
				t.Errorf("the backup holds the subkey %s of %s, want %s of %s with the recorded secret", enc.Fingerprint, enc.Primary, want.EncSubkey, want.EncPrimary)
			}
		})
	}
}
