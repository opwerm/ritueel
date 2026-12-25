package ceremony_test

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"testing"

	"filippo.io/age"

	"ritueel.id/ritueel/internal/verifier"
)

// The steps of the guide that bring a backup into GnuPG by hand, on the backup that a make wrote: age opens the file, the member openpgp is
// imported, then the certificate of the newest trust set, and GnuPG reads mail to the new subkey with no card.
func TestAMakeKeyRunWritesABackupThatGpgTakesByHand(t *testing.T) {
	w := mkNew(t)
	_, done, err := w.mkRun(mkPerson())
	if err != nil {
		t.Fatal(err)
	}
	backup := w.mkMade("the make", done)

	// age -d sealed/encryption/<file> | jq -r .openpgp
	identity, err := age.NewScryptIdentity(mkPass)
	if err != nil {
		t.Fatal(err)
	}
	r, err := age.Decrypt(bytes.NewReader(w.read(backup)), identity)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	var content struct {
		Fingerprint string `json:"fingerprint"`
		OpenPGP     string `json:"openpgp"`
	}
	if err := json.Unmarshal(opened, &content); err != nil {
		t.Fatal(err)
	}
	var cert []byte
	for _, a := range done.Artifacts {
		if filepath.Ext(a.Path) == ".asc" {
			cert = w.read(a.Path)
		}
	}
	if cert == nil {
		t.Fatalf("no armoured certificate in %+v", done.Artifacts)
	}

	gpg := func(h *verifier.GPGHome, stdin []byte, args ...string) []byte {
		t.Helper()
		out, status, err := h.Run(stdin, args...)
		if err != nil {
			t.Fatalf("gpg %v: %v: %q", args, err, status)
		}
		return out
	}
	message := []byte("mail for the person\n")
	sender := verifier.NewGPGHome(t)
	gpg(sender, cert, "--import")
	sealed := gpg(sender, message, "--trust-model", "always", "--recipient", content.Fingerprint+"!", "--encrypt")

	// a new home, as the guide makes one
	mine := verifier.NewGPGHome(t)
	gpg(mine, []byte(content.OpenPGP), "--import")
	gpg(mine, cert, "--import")
	if got := gpg(mine, sealed, "--decrypt"); !bytes.Equal(got, message) {
		t.Errorf("decrypted %q", got)
	}
}
