package atoomsoftware_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"atoom.id/common/call"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/purpose"
	"atoom.id/key/software"
	"atoom.id/socket"

	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/testrepo"
)

// The keys of a test root in testdata/released-files were written by the released versions of ritueel, by the
// software driver of that time. The driver of this build must read each of them as the key of its certificate.
// ritueel itself never takes such a folder again (a key in it is never adopted), so the driver is started here.
func TestTheTestRootKeysOfTheReleasedVersionsStillOpen(t *testing.T) {
	for _, version := range []string{"0.1.0", "0.2.0"} {
		t.Run(version, func(t *testing.T) {
			recorded := testrepo.Path(t, "testdata", "released-files", version)
			state := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(state, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(state, 0o700); err != nil {
				t.Fatal(err)
			}
			var decls []purpose.Declaration
			for _, name := range []string{"x509-root-a", "x509-root-b"} {
				data, err := os.ReadFile(filepath.Join(recorded, "test-only-keys", name+".p8"))
				if err != nil {
					t.Fatal(err)
				}
				file := filepath.Join(state, name+".p8")
				if err := os.WriteFile(file, data, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(file, 0o600); err != nil {
					t.Fatal(err)
				}
				decls = append(decls, purpose.Declaration{Name: name, Algorithm: purpose.ES384, Operations: []purpose.Operation{purpose.Sign}})
			}
			svc, err := software.New(software.Options{StateDir: state, Purposes: decls})
			if err != nil {
				t.Fatalf("the driver refuses the folder: %v", err)
			}
			path, h := svc.Handler()
			hc, stop := socket.InProcess(path, h)
			t.Cleanup(stop)
			client := keyv1alpha1connect.NewKeyStoreServiceClient(hc, "http://key", call.ClientOptions()...)

			anchors := anchorKeys(t, recorded)
			if len(anchors) != 2 {
				t.Fatalf("the trust set holds %d certificates, want 2", len(anchors))
			}
			digest := sha512.Sum384([]byte("ritueel"))
			for _, d := range decls {
				key, err := port.NewKey(context.Background(), client, d.Name)
				if err != nil {
					t.Fatalf("%s: %v", d.Name, err)
				}
				pub, ok := key.Public().(*ecdsa.PublicKey)
				if !ok {
					t.Fatalf("%s: not an ECDSA key", d.Name)
				}
				found := false
				for _, a := range anchors {
					found = found || a.Equal(pub)
				}
				if !found {
					t.Errorf("%s: no certificate of the trust set has this key", d.Name)
				}
				sig, err := key.Sign(rand.Reader, digest[:], crypto.SHA384)
				if err != nil || !ecdsa.VerifyASN1(pub, digest[:], sig) {
					t.Errorf("%s: the key does not sign: %v", d.Name, err)
				}
			}
		})
	}
}

// anchorKeys are the public keys of the certificates in the trust set of the recorded bundle.
func anchorKeys(t *testing.T, recorded string) []*ecdsa.PublicKey {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(recorded, "bundle", "trust", "*", "ca-bundle.pem"))
	if err != nil || len(files) != 1 {
		t.Fatalf("the trust set of the recorded bundle: %v %v", files, err)
	}
	rest, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var out []*ecdsa.PublicKey
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return out
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			t.Fatal("a certificate with no ECDSA key")
		}
		out = append(out, pub)
	}
}
