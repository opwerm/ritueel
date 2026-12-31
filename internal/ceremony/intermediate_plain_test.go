//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // the identifier that OpenBao shows is SHA-1
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/testrepo"
	"ritueel.id/ritueel/internal/verifier"
)

// The tests of the ceremony that signs an intermediate from a plain request (record 0024): the whole way on the simulated cards.
// The names start with cp1. The kit is that of the request with a proof (ci).

const cp1Proof = "requests/mesh/mesh.proof.json"

// cp1Of is w with a plain request in the place of the one with a proof.
func cp1Of(t *testing.T, w *ciW) *ciW {
	t.Helper()
	if err := os.RemoveAll(filepath.Join(w.dir, "requests", ciStem)); err != nil {
		t.Fatal(err)
	}
	w.request = requesttest.NewPlain(t, ciStem)
	w.request.Write(t, w.dir, "x509", ciName)
	return w
}

func cp1Born(t *testing.T) *ciW { return cp1Of(t, ciBorn(t)) }

func (w *ciW) put(name string, data []byte) {
	w.t.Helper()
	path := filepath.Join(w.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *ciW) has(name string) bool {
	_, err := os.Lstat(filepath.Join(w.dir, filepath.FromSlash(name)))
	return err == nil
}

// cert is the certificate of the answer.
func (w *ciW) cert() *x509.Certificate {
	w.t.Helper()
	block, _ := pem.Decode(w.read(ciCert))
	if block == nil {
		w.t.Fatal("the answer is no PEM")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

func TestCp1ARootSignsAPlainRequest(t *testing.T) {
	for name, born := range map[string]func(*testing.T) *ciW{"with a GPG half": ciBorn, "a certificate root": cjBorn} {
		t.Run(name, func(t *testing.T) {
			w := cp1Of(t, born(t))
			before := w.all()
			plan, found, err := w.try(w.now)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(before, w.all()) {
				t.Error("a plan wrote a file")
			}
			in := plan.Plan.Intermediate
			pub, err := w.request.Key.PublicKey.ECDH()
			if err != nil {
				t.Fatal(err)
			}
			sum := sha1.Sum(pub.Bytes()) //nolint:gosec // see the import
			shown := strings.ReplaceAll(fmt.Sprintf("% x", sum[:]), " ", ":")
			if in.SubjectKeyID != shown {
				t.Errorf("the key identifier %s, want %s", in.SubjectKeyID, shown)
			}
			words := strings.Join(plan.Words(), "\n")
			for _, want := range []string{
				"for the service mesh, from the request requests/mesh", "no proof is beside it", "ritueel cannot check where this key lives.",
				"SHA-256 " + in.Key, shown, "compare one of these two", "DNS names that it may sign for: " + ciName, "IP ranges that it may sign for: none",
				"its certificates are for servers and clients", "it ends " + in.ValidUntil, "the request also asks for a key usage (2.5.29.15)", "It is not copied",
				"can be copied", ciCSR, ciCert,
			} {
				if !strings.Contains(words, want) {
					t.Errorf("the words lack %q", want)
				}
			}
			for _, not := range []string{ciSaid, "in the store", cp1Proof} {
				if strings.Contains(words, not) {
					t.Errorf("the words have %q", not)
				}
			}
			if t.Failed() {
				t.Log(words)
			}

			done, err := w.runPlan(plan, found, w.now, true, nil)
			if err != nil {
				t.Fatal(err)
			}
			if done.TrustSequence != 2 || done.Records != 2 || !w.has(ciCert) || w.has(ciSaid) {
				t.Errorf("set %d, %d records, files %v", done.TrustSequence, done.Records, w.all())
			}
			if out := w.console.String(); !strings.Contains(out, "give the service mesh its certificate "+ciCert) || strings.Contains(out, ciSaid) {
				t.Errorf("%s", out)
			}
			w.clean(2)
			rec := w.record(done.Ceremony)
			if rec.Version != files.ExtendedVersion || len(rec.Requests) != 1 {
				t.Fatalf("the record: version %d, %+v", rec.Version, rec.Requests)
			}
			q := rec.Requests[0]
			if !q.Plain || !slices.Equal(q.NotRun, []int64{1, 3, 6, 7, 8}) || q.ProofSHA256 != "" || q.Store != "" || len(q.Artifacts) != 1 || q.Artifacts[0].Path != ciCert {
				t.Errorf("the request in the record: %+v", q)
			}
			cert := w.cert()
			if months := w.now.AddDate(0, 13, 0); !cert.NotAfter.Equal(months) || !cert.MaxPathLenZero || len(cert.Extensions) != 6 {
				t.Errorf("it ends %s, want %s; %d extensions", cert.NotAfter, months, len(cert.Extensions))
			}
			bundle, crl := w.read(done.TrustSet+"/ca-bundle.pem"), w.read(done.TrustSet+"/crl-A.pem")
			if err := w.request.OpenSSLTakesLeaf(t, "a."+ciName, w.read(ciCert), bundle, crl, w.now.Add(time.Hour)); err != nil {
				t.Errorf("a leaf inside the names: %v", err)
			}
			if err := w.request.OpenSSLTakesLeaf(t, "a.example.net", w.read(ciCert), bundle, crl, w.now.Add(time.Hour)); err == nil {
				t.Error("OpenSSL takes a leaf outside the names")
			}

			again, err := w.find(w.now.Add(time.Hour), "", "")
			if err != nil || again.SignsIntermediate() || !again.Nothing() {
				t.Errorf("the same request again: %v", err)
			}
			// the renewal of the root after it stands on this history; the service brought no new request
			w.allow = []string{"mesh"}
			if _, err := w.renew(w.now.AddDate(0, 10, 0), "", ""); err != nil {
				t.Fatal(err)
			}
			w.clean(3)
		})
	}
}

// The command that the plan names for the copy of the service prints the SHA-256 of the plan.
func TestCp1TheCommandOfThePlanPrintsTheFingerprint(t *testing.T) {
	verifier.Require(t, "openssl")
	w := cp1Born(t)
	plan, _, err := w.try(w.now)
	if err != nil {
		t.Fatal(err)
	}
	_, command, ok := strings.Cut(strings.Join(plan.Words(), "\n"), "of its key there: ")
	if !ok {
		t.Fatal("the plan names no command")
	}
	command, _, _ = strings.Cut(command, "\n")
	cmd := exec.Command("sh", "-c", command)
	cmd.Dir = filepath.Join(w.dir, "requests", ciStem)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.HasSuffix(strings.TrimSpace(string(out)), "= "+plan.Plan.Intermediate.Key) {
		t.Errorf("%v: %s, want %s", err, out, plan.Plan.Intermediate.Key)
	}
}

func TestCp1ThePlanIsTheYes(t *testing.T) {
	base := cp1Born(t)
	other := requesttest.NewPlain(t, ciStem)
	changes := map[string]func(w *ciW){
		"another request":                 func(w *ciW) { w.put(ciCSR, other.CSR) },
		"no request":                      func(w *ciW) { _ = os.RemoveAll(filepath.Join(w.dir, "requests", ciStem)) },
		"a proof":                         func(w *ciW) { w.put(cp1Proof, []byte("{}")) },
		"a file that may be a proof":      func(w *ciW) { w.put(cp1Proof+".bak", nil) },
		"wider limits":                    func(w *ciW) { w.edit(ciWant, "  - "+ciName+"\n", "  - "+ciName+"\n  - other.example.org\n") },
		"other purposes":                  func(w *ciW) { w.edit(ciWant, "certificates_for: both", "certificates_for: servers") },
		"the delegation takes no request": func(w *ciW) { w.edit(ciWant, "plain_request: true\ncertificates_for: both\n", "") },
	}
	for name, change := range changes {
		for _, when := range []string{"before the run", "at the yes", "at the PIN"} {
			t.Run(name+" "+when, func(t *testing.T) {
				w := base.copied(t)
				plan, found, err := w.try(w.now)
				if err != nil {
					t.Fatal(err)
				}
				var stands []string
				do := func() { change(w); stands = w.all() }
				switch when {
				case "before the run":
					do()
				case "at the yes":
					w.typed = do
				default:
					w.atPIN = do
				}
				_, err = w.runPlan(plan, found, w.now.Add(2*time.Minute), true, nil)
				var stop *ceremony.StoppedError
				if err == nil || errors.As(err, &stop) || stands == nil {
					t.Fatalf("%v", err)
				}
				if w.touch != 0 || !slices.Equal(stands, w.all()) {
					t.Errorf("%d touches, files %v", w.touch, w.all())
				}
			})
		}
	}
}

// A proof that comes while the card signs stops the run before the trust set and the record are written.
func TestCp1AProofThatComesWhileTheCardSigns(t *testing.T) {
	w := cp1Born(t)
	w.atOpen = func(n int) {
		if n == 5 { // the card was proven with four openings
			w.put(cp1Proof, []byte("{}"))
		}
	}
	_, err := w.sign(w.now, nil)
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || stop.Step != ceremony.StepLookAgain || !strings.Contains(stop.Msg, "is no plain request any more") {
		t.Fatalf("%v", err)
	}
	if err := w.close(stop, w.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	w.clean(2)
}

func TestCp1WhatIsNotSigned(t *testing.T) {
	base := cp1Born(t)
	proven := requesttest.New(t, ciStem, ciName)
	caBundle, err := filepath.Glob(filepath.Join(base.dir, "trust", "1-*", "ca-bundle.pem"))
	if err != nil || len(caBundle) != 1 {
		t.Fatal(caBundle, err)
	}
	roots, err := os.ReadFile(caBundle[0])
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(roots)
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{RawSubject: root.RawSubject, SignatureAlgorithm: x509.ECDSAWithSHA384}, requesttest.NewKey(t))
	if err != nil {
		t.Fatal(err)
	}
	named := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	noPlain := func(w *ciW) { w.edit(ciWant, "plain_request: true\ncertificates_for: both\n", "") }
	for name, x := range map[string]struct {
		change func(w *ciW)
		reason string
		texts  []string
	}{
		"the delegation takes no plain request": {noPlain, ceremony.ReasonRequestRefused, []string{"want/delegations/mesh.yaml says plain_request: true"}},
		"a broken proof":                        {func(w *ciW) { w.put(cp1Proof, []byte("{")) }, ceremony.ReasonRequestRefused, []string{"proof"}},
		"an empty proof":                        {func(w *ciW) { w.put(cp1Proof, nil) }, ceremony.ReasonRequestRefused, []string{"proof"}},
		"the proof of another request":          {func(w *ciW) { w.put(cp1Proof, proven.Proof) }, ceremony.ReasonRequestRefused, []string{"is refused"}},
		"a proof that was put aside": {func(w *ciW) { w.put(cp1Proof+".bak", proven.Proof) }, ceremony.ReasonRequestRefused,
			[]string{"is not read as a plain one", "take that file out of the bundle"}},
		"a file of another kind of request": {func(w *ciW) { w.put("requests/mesh/mesh.subkey.pgp", []byte("x")) }, ceremony.ReasonRequestRefused, []string{"is not read as a plain one"}},
		"a proof whose purposes are wider": {func(w *ciW) {
			w.put(ciCSR, proven.CSR)
			w.put(cp1Proof, proven.Proof)
			w.edit(ciWant, "certificates_for: both", "certificates_for: servers")
		}, ceremony.ReasonRequestRefused, []string{"certificates_for", "servers"}},
		"the name of the root": {func(w *ciW) { w.put(ciCSR, named) }, "", []string{"is the name of the issuer"}},
		"an answer that stands": {func(w *ciW) { w.put(ciCert, []byte("x")) }, ceremony.ReasonAnswerStands,
			[]string{"take it out of the bundle"}},
		"no request": {func(w *ciW) { w.put(ciCSR, []byte("x")) }, ceremony.ReasonRequestRefused, []string{"is refused"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := base.copied(t)
			x.change(w)
			before := w.all()
			_, _, err := w.try(w.now)
			if err == nil || x.reason != "" && !slices.Contains(ciReasons(err), x.reason) {
				t.Fatalf("%v", err)
			}
			for _, text := range x.texts {
				if !strings.Contains(err.Error(), text) {
					t.Errorf("no %q in %v", text, err)
				}
			}
			if !slices.Equal(before, w.all()) {
				t.Error("a refusal wrote a file")
			}
		})
	}
}

// A proof under a delegation that takes a plain request is judged like every proof, and gets the answer of one.
func TestCp1AProofIsJudgedWhereAPlainRequestIsAllowed(t *testing.T) {
	w := cp1Born(t)
	proven := requesttest.New(t, ciStem, ciName)
	w.put(ciCSR, proven.CSR)
	w.put(cp1Proof, proven.Proof)
	plan, found, err := w.try(w.now)
	if err != nil {
		t.Fatal(err)
	}
	if words := strings.Join(plan.Words(), "\n"); plan.Plan.Intermediate.Plain || strings.Contains(words, "plain request") {
		t.Errorf("%s", words)
	}
	done, err := w.runPlan(plan, found, w.now, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if q := w.record(done.Ceremony).Requests[0]; q.Plain || len(q.NotRun) != 0 || q.ProofSHA256 == "" || !w.has(ciSaid) {
		t.Errorf("%+v", q)
	}
	w.clean(2)

	// the key that was signed with a proof is not signed again without one, under any name
	requesttest.PlainOf(t, "again", proven.Key).Write(t, w.dir, "x509", "again.example.org")
	if _, _, err := w.try(w.now.Add(time.Hour)); !slices.Contains(ciReasons(err), ceremony.ReasonRequestRefused) || !strings.Contains(err.Error(), "signed already") {
		t.Errorf("a key that was signed: %v", err)
	}
}

func TestCp1AKeyIsSignedOnceWhateverItsRequest(t *testing.T) {
	w := cp1Born(t)
	if _, err := w.sign(w.now, nil); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]*requesttest.Request{
		"plain": requesttest.PlainOf(t, "again", w.request.Key), "with a proof": requesttest.Of(t, "again", w.request.Key, "again.example.org"),
	} {
		w := w.copied(t)
		r.Write(t, w.dir, "x509", "again.example.org")
		if _, _, err := w.try(w.now.Add(time.Hour)); !slices.Contains(ciReasons(err), ceremony.ReasonRequestRefused) || !strings.Contains(err.Error(), "signed already") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// an answered plain request that changes later is found by the check of the history
	w.edit(ciCSR, "-----BEGIN", "\n-----BEGIN")
	if _, err := w.find(w.now.Add(time.Hour), "", ""); err == nil {
		t.Error("a changed request of a completed ceremony is not found")
	}
}

// A stop at the touch of the intermediate and at the last one. The other touches are those of TestCiAStopAtEachTouchIsClosedAndRunAgain.
func TestCp1AStopAtATouchIsClosedAndRunAgain(t *testing.T) {
	base := cp1Born(t)
	for _, n := range []int{3, 5} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			w := base.copied(t)
			w.noTouch = n
			_, err := w.sign(w.now, nil)
			w.cards["101"].Touch()
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) || stop.Step != ceremony.StepCompanySign || !stop.Attempt || w.has(ciCert) {
				t.Fatalf("%v", err)
			}
			if err := w.close(stop, w.now.Add(2*time.Minute)); err != nil {
				t.Fatal(err)
			}
			w.clean(2)
			w.noTouch = 0
			if _, err := w.sign(w.now.Add(time.Hour), nil); err != nil {
				t.Fatal(err)
			}
			w.clean(3)
		})
	}
}

// Every write of a run from the answer on fails once. close settles what stands, a certificate that no record lists is named and refused, and the next apply signs.
func TestCp1EveryWriteFromTheAnswerOnThatFailsIsLeftForTheNextRun(t *testing.T) {
	base := cp1Born(t)
	gone := errors.New("test: the disk is gone")
	dry := &qsFSState{kind: "write", err: gone}
	if _, err := base.copied(t).sign(base.now, func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }); err != nil {
		t.Fatal(err)
	}
	writes := slices.DeleteFunc(slices.Clone(dry.ops()), func(op string) bool { return !strings.HasPrefix(op, "write ") })
	// The writes before the answer are those of TestCiEveryWriteThatFailsIsLeftForTheNextRun.
	first := slices.IndexFunc(writes, func(op string) bool { return strings.Contains(op, "requests/mesh/") })
	if first < 0 {
		t.Fatalf("no write of the answer in %q", writes)
	}
	left := 0
	for i, op := range writes {
		if i < first {
			continue
		}
		t.Run(strconv.Itoa(i+1), func(t *testing.T) {
			w := base.copied(t)
			st := &qsFSState{kind: "write", at: i + 1, err: gone}
			_, err := w.sign(w.now, func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} })
			if err == nil {
				t.Fatalf("%s failed and the run did not say so", op)
			}
			records := 1
			var stop *ceremony.StoppedError
			if errors.As(err, &stop) {
				folder := "history/" + stop.Ceremony + "/"
				if w.has(folder + files.RecordFile) {
					w.clean(2)
					return
				}
				if w.has(folder + files.AttemptFile) {
					if err := w.close(stop, w.now.Add(time.Minute)); err != nil {
						t.Fatalf("%s: close: %v", op, err)
					}
					records++
					w.clean(records)
					if w.has(ciCert) {
						left++
						if words := w.console.String(); !strings.Contains(stop.Msg, ciCert) || !strings.Contains(words, "take "+ciCert+" out of the bundle") || strings.Contains(words, ciSaid) {
							t.Errorf("%s: %s\n%s", op, stop.Msg, words)
						}
						if _, _, err := w.try(w.now.Add(time.Hour)); !slices.Contains(ciReasons(err), ceremony.ReasonAnswerStands) {
							t.Errorf("%s: an answer stands: %v", op, err)
						}
						if err := os.Remove(filepath.Join(w.dir, filepath.FromSlash(ciCert))); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			if _, err := w.sign(w.now.Add(time.Hour), nil); err != nil {
				t.Fatalf("%s, then %v", op, err)
			}
			w.clean(records + 1)
		})
	}
	if left == 0 {
		t.Error("no failed write left an answer")
	}
}

// The words of each refusal in the manifest of testdata/hand-off/plain. "key-too-old" needs an older certificate of the same key, which no bundle has yet
// (TestAPlainKeyIsSignedForThreeYears), and "name-of-a-root" is about a root that is not that of this bundle (TestCp1WhatIsNotSigned).
var cp1Reasons = map[string]string{
	"limits-differ":       "other name constraints than the limits",
	"purposes-differ":     "other key purposes than the limits",
	"not-a-ca":            "it is not for a CA",
	"extension-twice":     "twice",
	"challenge-password":  "challenge password",
	"key-type":            "not ECDSA on P-384",
	"signature-algorithm": "not signed with ecdsa-with-SHA384",
	"signature-wrong":     "does not verify with its own key",
	"subject-empty":       "is empty",
	"proof-is-there":      "the proof",
}

type cp1Case struct {
	ID          string `json:"id"`
	Request     string `json:"request"`
	Proof       string `json:"proof"`
	FirstSigned string `json:"first_signed"`
	Limits      struct {
		DNS     []string `json:"dns"`
		URI     []string `json:"uri"`
		IP      []string `json:"ip"`
		Servers bool     `json:"servers"`
		Clients bool     `json:"clients"`
	} `json:"limits"`
	Expect string `json:"expect"`
	Reason string `json:"reason"`
}

// want is the wanted file of the limits of the case.
func (c cp1Case) want() []byte {
	text := "version: 1\ntype: x509-intermediate\nroot: x509\nplain_request: true\n"
	switch {
	case c.Limits.Servers && c.Limits.Clients:
		text += "certificates_for: both\n"
	case c.Limits.Servers:
		text += "certificates_for: servers\n"
	default:
		text += "certificates_for: clients\n"
	}
	for _, l := range []struct {
		name string
		all  []string
	}{{"permitted_dns_names", c.Limits.DNS}, {"permitted_uri_hosts", c.Limits.URI}, {"permitted_ip_ranges", c.Limits.IP}} {
		if len(l.all) > 0 {
			text += l.name + ":\n"
			for _, one := range l.all {
				text += "  - \"" + one + "\"\n"
			}
		}
	}
	return []byte(text)
}

// Every request of the two folders goes the whole way: the plan, the yes, the card, the certificate, and the check of the history after it. The
// requests in real/ are those that OpenBao and cert-manager made.
func TestCp1TheVectorsGoThroughTheCeremony(t *testing.T) {
	base := cp1Born(t)
	signed := 0
	for _, folder := range []string{"", "real"} {
		var manifest struct {
			Cases []cp1Case `json:"cases"`
		}
		if err := json.Unmarshal(testrepo.Read(t, "testdata", "hand-off", "plain", folder, "manifest.json"), &manifest); err != nil {
			t.Fatal(err)
		}
		if len(manifest.Cases) < 9 {
			t.Fatalf("%d cases in %q", len(manifest.Cases), folder)
		}
		for _, c := range manifest.Cases {
			if c.FirstSigned != "" || c.Reason == "name-of-a-root" {
				continue
			}
			t.Run(folder+"/"+c.ID, func(t *testing.T) {
				w := base.copied(t)
				w.put(ciCSR, testrepo.Read(t, "testdata", "hand-off", "plain", folder, c.Request))
				if c.Proof != "" {
					w.put(cp1Proof, testrepo.Read(t, "testdata", "hand-off", "plain", folder, c.Proof))
				}
				w.put(ciWant, c.want())
				plan, found, err := w.try(w.now)
				if c.Expect == "refused" {
					want, known := cp1Reasons[c.Reason]
					if folder == "real" {
						known = true
					}
					if !known || !slices.Contains(ciReasons(err), ceremony.ReasonRequestRefused) || !strings.Contains(err.Error(), want) {
						t.Errorf("%s: %v", c.Reason, err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if _, err := w.runPlan(plan, found, w.now, false, nil); err != nil {
					t.Fatal(err)
				}
				signed++
				w.clean(2)
				cert := w.cert()
				key := sha1.Sum(cp1Point(t, cert)) //nolint:gosec // see the import
				if got := strings.ReplaceAll(plan.Plan.Intermediate.SubjectKeyID, ":", ""); got != hex.EncodeToString(key[:]) {
					t.Errorf("the key identifier %s", got)
				}
				if !slices.Equal(cert.PermittedDNSDomains, c.Limits.DNS) || len(cert.PermittedIPRanges) != len(c.Limits.IP) || len(cert.DNSNames) != 0 {
					t.Errorf("the limits of the certificate: %v %v", cert.PermittedDNSDomains, cert.PermittedIPRanges)
				}
			})
		}
	}
	if signed < 12 {
		t.Errorf("%d vectors were signed", signed)
	}
}

func cp1Point(t *testing.T, cert *x509.Certificate) []byte {
	t.Helper()
	k, ok := cert.PublicKey.(interface{ Bytes() ([]byte, error) })
	if !ok {
		t.Fatal("the key has no point")
	}
	point, err := k.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Clone(point)
}

// A plan of a plain request is saved, read again and run by its digest, as the window and the command do it.
func TestCp1ASavedPlanRuns(t *testing.T) {
	w := cp1Born(t)
	plan, found, err := w.try(w.now)
	if err != nil {
		t.Fatal(err)
	}
	read, err := files.ReadPlan(plan.JSON)
	if err != nil {
		t.Fatal(err)
	}
	if !read.Intermediate.Plain || len(read.Intermediate.Asked) != 1 || !read.Intermediate.Asked[0].Critical {
		t.Errorf("%+v", read.Intermediate)
	}
	// the plan that is made again from the bundle is the same one
	again, err := ceremony.MakeCompanyIntermediatePlan(context.Background(), found, ceremony.ChangeInputs{}, cwEnv(w.now))
	if err != nil || strings.Join(again.Words(), "\n") == "" || again.Plan.Intermediate.Key != plan.Plan.Intermediate.Key {
		t.Errorf("%v", err)
	}
	if _, err := w.runPlan(plan, found, w.now.Add(time.Minute), false, nil); err != nil {
		t.Fatal(err)
	}
	w.clean(2)
}
