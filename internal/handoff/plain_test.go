package handoff_test

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/testrepo"
)

func TestAPlainRequestIsReadWhenNoProofIsBesideIt(t *testing.T) {
	root, _ := diskRoot(t, strs(map[string]string{
		"d/x.csr.pem": "C", "d/x.cert.pem": "an older answer", "d/x-1.proof.json": "of another request", "d/xx.proof.json": "of another request",
		"d/proof.json": "of no request", "d/x.csr.pem.bak": "B", "y.csr.pem": "Y", "big/x.csr.pem": strings.Repeat("a", handoff.MaxFileSize),
	}))
	for _, c := range []struct{ dir, stem, want string }{{"d", "x", "C"}, {".", "y", "Y"}} {
		got, err := handoff.LoadPlainRequest(root, c.dir, c.stem)
		if err != nil || string(got) != c.want {
			t.Errorf("%s/%s: %q, %v", c.dir, c.stem, got, err)
		}
	}
	if got, err := handoff.LoadPlainRequest(root, "big", "x"); err != nil || len(got) != handoff.MaxFileSize {
		t.Errorf("a file of exactly the limit: %d bytes, %v", len(got), err)
	}
}

// A proof that is there is always judged: whatever stands under its name, the request is never handed over as a plain one.
func TestAPlainRequestIsNeverReadBesideAProof(t *testing.T) {
	refuse := func(t *testing.T, dir string) {
		t.Helper()
		got, err := handoff.LoadPlainRequest(openRoot(t, dir), "d", "x")
		if got != nil || !errors.Is(err, handoff.ErrHasProof) || errors.Is(err, handoff.ErrLoad) || errors.Is(err, handoff.ErrNoProof) {
			t.Errorf("%q, %v, want ErrHasProof", got, err)
		}
		if err != nil {
			for _, c := range err.Error() {
				if c < 0x20 || c > 0x7e {
					t.Errorf("the text is not printable ASCII: %q", err.Error())
				}
			}
		}
	}
	for _, name := range []string{
		"x.proof.json", "X.PROOF.JSON", "x.Proof.json", "x.proof.json.bak", "x.proof.json~", "x.proof.json ", "x.proof", "x.proof.txt", "x.proof\x1b[2J\xff",
		"x.subkey.pgp", "x.sshca.pub", "x.SSHCA.sig",
	} {
		t.Run(name, func(t *testing.T) {
			for _, content := range []string{"", "{", `{"handoff":1}`} {
				_, dir := diskRoot(t, strs(map[string]string{"d/x.csr.pem": "C", "d/" + name: content}))
				refuse(t, dir)
			}
		})
	}
	proof := func(t *testing.T) (dir, name string) {
		_, dir = diskRoot(t, strs(map[string]string{"d/x.csr.pem": "C", "secret": "S"}))
		return dir, filepath.Join(dir, "d", "x.proof.json")
	}
	t.Run("a folder", func(t *testing.T) {
		dir, name := proof(t)
		if err := os.Mkdir(name, 0o700); err != nil {
			t.Fatal(err)
		}
		refuse(t, dir)
	})
	t.Run("a link", func(t *testing.T) {
		dir, name := proof(t)
		link(t, filepath.Join(dir, "secret"), name)
		refuse(t, dir)
	})
	t.Run("a link to nothing", func(t *testing.T) {
		dir, name := proof(t)
		link(t, filepath.Join(dir, "nowhere"), name)
		refuse(t, dir)
	})
	t.Run("a file that nobody may read", func(t *testing.T) {
		dir, name := proof(t)
		if err := os.WriteFile(name, []byte("{}"), 0o000); err != nil {
			t.Fatal(err)
		}
		refuse(t, dir)
	})
	t.Run("a file over the limit", func(t *testing.T) {
		dir, name := proof(t)
		if err := os.WriteFile(name, make([]byte, handoff.MaxFileSize+1), 0o600); err != nil {
			t.Fatal(err)
		}
		refuse(t, dir)
	})
}

func TestAPlainRequestThatCannotBeRead(t *testing.T) {
	root, dir := diskRoot(t, strs(map[string]string{
		"d/x.csr.pem": "C", "secret": "SECRET", "big/x.csr.pem": strings.Repeat("a", handoff.MaxFileSize+1), "folder/x.csr.pem/f": "F",
	}))
	if err := os.Mkdir(filepath.Join(dir, "linked"), 0o700); err != nil {
		t.Fatal(err)
	}
	link(t, filepath.Join(dir, "secret"), filepath.Join(dir, "linked", "x.csr.pem"))
	link(t, filepath.Join(dir, "d"), filepath.Join(dir, "e"))
	for _, c := range []struct{ name, dir, stem string }{
		{"a stem with a path", "d", "../d/x"}, {"an empty stem", "d", ""}, {"a stem in capitals", "d", "X"},
		{"a folder outside the root", "..", "x"}, {"a folder that is not there", "nowhere", "x"}, {"no request", "d", "y"},
		{"a file over the limit", "big", "x"}, {"a folder in the place of the file", "folder", "x"},
		{"a link in the place of the file", "linked", "x"}, {"a link in the place of the folder", "e", "x"},
	} {
		got, err := handoff.LoadPlainRequest(root, c.dir, c.stem)
		if got != nil || !errors.Is(err, handoff.ErrLoad) || errors.Is(err, handoff.ErrHasProof) {
			t.Errorf("%s: %q, %v, want ErrLoad", c.name, got, err)
		}
	}
	if got, err := handoff.LoadPlainRequest(nil, "d", "x"); got != nil || !errors.Is(err, handoff.ErrLoad) {
		t.Errorf("no root: %q, %v", got, err)
	}
}

// plainReasons are the reasons of the manifest of testdata/hand-off/plain, each with words of the refusal that ritueel gives. The
// last one is the refusal of the load.
var plainReasons = map[string]string{
	"limits-differ":       "other name constraints than the limits",
	"purposes-differ":     "other key purposes than the limits",
	"key-too-old":         "more than 36 months old",
	"not-a-ca":            "it is not for a CA",
	"extension-twice":     "twice",
	"challenge-password":  "challenge password",
	"key-type":            "not ECDSA on P-384",
	"signature-algorithm": "not signed with ecdsa-with-SHA384",
	"signature-wrong":     "does not verify with its own key",
	"subject-empty":       "is empty",
	"name-of-a-root":      "is the name of the issuer",
	"proof-is-there":      "has a proof file",
}

// plainLimits are the limits of a case, as both manifests write them.
type plainLimits struct {
	DNS     []string       `json:"dns"`
	URI     []string       `json:"uri"`
	IP      []netip.Prefix `json:"ip"`
	Servers bool           `json:"servers"`
	Clients bool           `json:"clients"`
}

// plainParams loads and reads the request of the stem in the folder of root, and gives the parameters of its certificate.
func plainParams(root fsx.FS, stem string, issuer pki.RootRef, at, first time.Time, serial *big.Int, l plainLimits) (pki.PlainParams, error) {
	file, err := handoff.LoadPlainRequest(root, ".", stem)
	if err != nil {
		return pki.PlainParams{}, err
	}
	req, err := pki.ParsePlainRequestFile(file)
	if err != nil {
		return pki.PlainParams{}, err
	}
	return pki.PlainParams{
		IntermediateParams: pki.IntermediateParams{
			CSR: req.DER(), IssuerSubject: issuer.Subject, IssuerKey: issuer.Key, CeremonyTime: at, Serial: serial,
			Roots: []pki.RootRef{issuer},
		},
		Limits:      pki.PlainLimits{DNS: l.DNS, URI: l.URI, IP: l.IP, Servers: l.Servers, Clients: l.Clients},
		FirstSigned: first,
	}, nil
}

// TestThePlainVectors runs every case of testdata/hand-off/plain from the file to the body that a root would sign, and checks
// that the manifest names every file of the folder and no other. (A folder inside it is another set.)
func TestThePlainVectors(t *testing.T) {
	var manifest struct {
		About        string    `json:"about"`
		CeremonyTime time.Time `json:"ceremony_time"`
		Root         string    `json:"root"`
		Cases        []struct {
			ID          string      `json:"id"`
			Request     string      `json:"request"`
			Proof       string      `json:"proof"`
			FirstSigned time.Time   `json:"first_signed"`
			Limits      plainLimits `json:"limits"`
			Expect      string      `json:"expect"`
			Reason      string      `json:"reason"`
		} `json:"cases"`
	}
	dec := json.NewDecoder(bytes.NewReader(testrepo.Read(t, "testdata", "hand-off", "plain", "manifest.json")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		t.Fatal(err)
	}
	folder := testrepo.Path(t, "testdata", "hand-off", "plain")
	pemRoot, err := os.ReadFile(filepath.Join(folder, filepath.FromSlash(manifest.Root)))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemRoot)
	if block == nil {
		t.Fatal("the root is not a PEM file")
	}
	issuer, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	serial := new(big.Int).Lsh(big.NewInt(5), 90)
	root := openRoot(t, folder)
	named, ids, reasons := map[string]bool{"manifest.json": true}, map[string]bool{}, map[string]bool{}
	for _, c := range manifest.Cases {
		if ids[c.ID] {
			t.Errorf("the case %s stands twice", c.ID)
		}
		ids[c.ID], named[c.Request] = true, true
		if c.Proof != "" {
			named[c.Proof] = true
		}
		t.Run(c.ID, func(t *testing.T) {
			words, known := plainReasons[c.Reason]
			if (c.Expect != "signed" && c.Expect != "refused") || known != (c.Expect == "refused") || (c.Expect == "signed" && c.Reason != "") {
				t.Fatalf("the case expects %q with the reason %q", c.Expect, c.Reason)
			}
			reasons[c.Reason] = true
			stem, ok := strings.CutSuffix(c.Request, "."+handoff.FileCSR)
			if !ok {
				t.Fatalf("the request %q", c.Request)
			}
			first := c.FirstSigned
			if first.IsZero() {
				first = manifest.CeremonyTime
			}
			body, err := func() ([]byte, error) {
				p, err := plainParams(root, stem, pki.RootRef{Subject: issuer.RawSubject, Key: issuer.PublicKey}, manifest.CeremonyTime, first, serial, c.Limits)
				if err != nil {
					return nil, err
				}
				return pki.PlainTBS(p)
			}()
			if c.Expect == "signed" {
				if err != nil || len(body) == 0 {
					t.Errorf("refused: %v", err)
				}
				return
			}
			if err == nil || body != nil || !strings.Contains(err.Error(), words) {
				t.Errorf("the refusal is %v, want %q", err, words)
			}
		})
	}
	for r := range plainReasons {
		if !reasons[r] {
			t.Errorf("no case has the reason %s", r)
		}
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	var there []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		there = append(there, e.Name())
		if !named[e.Name()] {
			t.Errorf("no case names the file %s", e.Name())
		}
	}
	for n := range named {
		if !slices.Contains(there, n) {
			t.Errorf("the file %s is not there", n)
		}
	}
}

// TestTheRealPlainRequests runs every request of testdata/hand-off/plain/real, made by OpenBao and cert-manager
// (tools/plainrequests), from the file to a finished certificate of a test root, or to the refusal that its manifest
// expects. The manifest names every file of the folder and no other.
func TestTheRealPlainRequests(t *testing.T) {
	// The members that say how a request was made are held to the files by the tests of tools/plainrequests.
	var manifest struct {
		Cases []struct {
			ID      string      `json:"id"`
			Request string      `json:"request"`
			Limits  plainLimits `json:"limits"`
			Expect  string      `json:"expect"`
			Reason  string      `json:"reason"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(testrepo.Read(t, "testdata", "hand-off", "plain", "real", "manifest.json"), &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Cases) == 0 {
		t.Fatal("the manifest has no case")
	}
	folder := testrepo.Path(t, "testdata", "hand-off", "plain", "real")
	root := openRoot(t, folder)
	issuer := newRoot(t, "Example Test Root")
	serial := new(big.Int).Lsh(big.NewInt(5), 90)
	named := map[string]bool{"manifest.json": true}
	for _, c := range manifest.Cases {
		if named[c.Request] {
			t.Errorf("the request %s stands twice", c.Request)
		}
		named[c.Request] = true
		t.Run(c.ID, func(t *testing.T) {
			words, known := plainReasons[c.Reason]
			if (c.Expect != "signed" && c.Expect != "refused") || known != (c.Expect == "refused") || (c.Expect == "signed" && c.Reason != "") {
				t.Fatalf("the case expects %q with the reason %q", c.Expect, c.Reason)
			}
			stem, ok := strings.CutSuffix(c.Request, "."+handoff.FileCSR)
			if !ok {
				t.Fatalf("the request %q", c.Request)
			}
			// Every case is the first certificate for its key.
			p, err := plainParams(root, stem, issuer.ref(), testNow, testNow, serial, c.Limits)
			var body []byte
			if err == nil {
				body, err = pki.PlainTBS(p)
			}
			if c.Expect == "refused" {
				if err == nil || body != nil || !strings.Contains(err.Error(), words) {
					t.Errorf("the refusal is %v, want %q", err, words)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			signature, err := pki.SignPlain(rand.Reader, issuer.key, p, body)
			if err != nil {
				t.Fatalf("SignPlain: %v", err)
			}
			cert, err := pki.AssemblePlain(p, body, signature)
			if err != nil {
				t.Fatalf("AssemblePlain: %v", err)
			}
			if err := pki.CheckPlainCertificate(cert, p); err != nil {
				t.Errorf("CheckPlainCertificate: %v", err)
			}
		})
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	there := map[string]bool{}
	for _, e := range entries {
		there[e.Name()] = true
		if !named[e.Name()] {
			t.Errorf("no case names the file %s", e.Name())
		}
	}
	for n := range named {
		if !there[n] {
			t.Errorf("the file %s is not there", n)
		}
	}
}
