//go:build linux || darwin

package ceremony_test

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootlist"
)

// A machine that holds an intermediate is stolen. The holder ends the root key that signed it, and the root key that stays
// signs the intermediates of the other machines again, over their keys. The names start with fw.

// fwBoard is one machine: its request, the certificate that key A gave, and a leaf that its key signed under it.
type fwBoard struct {
	name, dns string
	request   *requesttest.Request
	cert      *x509.Certificate
	leaf      *x509.Certificate
}

type fwW struct {
	*loW
	boards []*fwBoard
	// bundle is the CA bundle as it was before the theft.
	bundle []byte
}

// fwBoards is a company with the requests of these boards and no other, none signed.
func fwBoards(t *testing.T, w *ciW, names ...string) *fwW {
	t.Helper()
	for _, name := range []string{ciWant, "requests/mesh"} {
		if err := os.RemoveAll(filepath.Join(w.dir, filepath.FromSlash(name))); err != nil {
			t.Fatal(err)
		}
	}
	f := &fwW{loW: &loW{ciW: w, az: &azW{crunW: w.crunW, first: w.out}, at: w.now}}
	for _, name := range names {
		f.boards = append(f.boards, f.newBoard(name))
	}
	return f
}

// newBoard writes the request and the wanted file of one more board.
func (f *fwW) newBoard(name string) *fwBoard {
	f.t.Helper()
	b := &fwBoard{name: name, dns: name + ".example.org"}
	b.request = requesttest.New(f.t, name, b.dns)
	b.request.Write(f.t, f.dir, "x509", b.dns)
	return b
}

// fwNew is a company whose key A signed the intermediates of three boards, each with a leaf.
func fwNew(t *testing.T, w *ciW) *fwW {
	t.Helper()
	f := fwBoards(t, w, "board1", "board2", "board3")
	for _, b := range f.boards {
		if label := f.signBy("A"); label != "A" {
			t.Fatalf("%s was signed by %s", b.name, label)
		}
		b.cert = f.certAt("requests/" + b.name + "/" + b.name + ".cert.pem")
		b.leaf = fwLeaf(t, b, b.cert, f.at)
		f.later()
	}
	f.bundle = slices.Clone(f.read(newestSetFile(t, f.dir, "ca-bundle.pem")))
	return f
}

// signBy signs the next request and returns the label of the key that signed. Key A is asked for with --with when it is not
// the card of the year.
func (f *fwW) signBy(label string) string {
	f.t.Helper()
	with, reason := "", ""
	if label == "A" && ceState(f.t, f.cwW, f.at).Year != "A" {
		with, reason = "root-a", "a test: key A signs"
	}
	found, err := f.find(f.at, with, reason)
	if err != nil {
		f.t.Fatal(err)
	}
	if !found.SignsIntermediate() {
		f.t.Fatalf("nothing is signed: %v", found.Notes)
	}
	plan, err := ceremony.MakeCompanyIntermediatePlan(f.t.Context(), found, ceremony.ChangeInputs{}, cwEnv(f.at))
	if err != nil {
		f.t.Fatal(err)
	}
	done, err := f.runPlan(plan, found, f.at, false, nil)
	if err != nil {
		f.t.Fatalf("%v\n%s", err, f.console.String())
	}
	return f.record(done.Ceremony).Root.Label
}

func (f *fwW) copyOf(t *testing.T) *fwW {
	t.Helper()
	w := f.ciW.copied(t)
	return &fwW{loW: &loW{ciW: w, az: &azW{crunW: w.crunW, first: w.out}, at: f.at}, boards: f.boards, bundle: f.bundle}
}

// fwLeaf is a certificate that the key of a board signed under the certificate issuer.
func fwLeaf(t *testing.T, b *fwBoard, issuer *x509.Certificate, at time.Time) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(91), Subject: pkix.Name{CommonName: "leaf"}, DNSNames: []string{b.dns},
		NotBefore: at.Add(-time.Hour), NotAfter: at.AddDate(3, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &requesttest.NewKey(t).PublicKey, b.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// fwPath is the error of a program that has the CA bundle roots and looks for a path from cert.
func fwPath(t *testing.T, cert *x509.Certificate, roots []byte, at time.Time, between ...*x509.Certificate) error {
	t.Helper()
	pool, middle := x509.NewCertPool(), x509.NewCertPool()
	if !pool.AppendCertsFromPEM(roots) {
		t.Fatal("the bundle holds no certificate")
	}
	for _, c := range between {
		middle.AddCert(c)
	}
	_, err := cert.Verify(x509.VerifyOptions{Roots: pool, Intermediates: middle, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err
}

// signAgain brings a new request for the key of the board into a folder of another name and signs it: a fresh request, or
// the bytes of the first one. It returns the new certificate.
func (f *fwW) signAgain(b *fwBoard, folder string, fresh bool) *x509.Certificate {
	f.t.Helper()
	r := b.request
	if fresh {
		r = requesttest.Of(f.t, b.name, b.request.Key, b.dns)
		if string(r.CSR) == string(b.request.CSR) {
			f.t.Fatal("the fresh request is the first one")
		}
	}
	f.again(folder, r)
	f.signBy("B")
	return f.certAt("requests/" + folder + "/" + folder + ".cert.pem")
}

// holds checks the paths after board2 and board3 were signed again.
func (f *fwW) holds(certs []*x509.Certificate) {
	f.t.Helper()
	t := f.t
	set := path.Dir(newestSetFile(t, f.dir, "ca-bundle.pem"))
	bundle := f.read(set + "/ca-bundle.pem")
	at := f.at.Add(time.Hour)
	for i, b := range f.boards {
		if err := fwPath(t, b.cert, bundle, at); err == nil {
			t.Errorf("%s: the certificate that key A gave holds against the new bundle", b.name)
		}
		if err := fwPath(t, b.leaf, bundle, at, b.cert); err == nil {
			t.Errorf("%s: the leaf holds through the old certificate", b.name)
		}
		// a program that keeps the old root file still takes it: the stolen board too
		if err := fwPath(t, b.leaf, f.bundle, at, b.cert); err != nil {
			t.Errorf("%s: with the old root file: %v", b.name, err)
		}
		if i == 0 {
			continue
		}
		again := certs[i-1]
		if err := fwPath(t, again, bundle, at); err != nil {
			t.Errorf("%s: the new certificate: %v", b.name, err)
		}
		if err := fwPath(t, b.leaf, bundle, at, again); err != nil {
			t.Errorf("%s: the leaf through the new certificate: %v", b.name, err)
		}
		issued := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: again.Raw})
		if err := b.request.OpenSSLTakesLeaf(t, b.dns, issued, bundle, f.read(set+"/crl-B.pem"), at); err != nil {
			t.Errorf("%s: OpenSSL: %v", b.name, err)
		}
	}
	files := f.setOf(set)
	if slices.Contains(files, "crl-A.pem") {
		t.Errorf("the set has a CRL of A: %q", files)
	}
	block, _ := pem.Decode(f.read(set + "/crl-B.pem"))
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil || len(crl.RevokedCertificateEntries) != 0 {
		t.Errorf("the CRL of B: %v", err)
	}
}

// fwPins counts the PIN entries in the order of an adding.
func fwPins(order []string) (n int) {
	for _, o := range order {
		if strings.HasPrefix(o, "pin ") {
			n++
		}
	}
	return n
}

const fwRevoked = "critical intermediate-root-revoked  delegations/"

func TestFwTheOtherRootSignsAgain(t *testing.T) {
	for kind, born := range map[string]func(*testing.T) *ciW{"with a GPG half": ciBorn, "a certificate root": cjBorn} {
		t.Run(kind, func(t *testing.T) {
			base := fwNew(t, born(t))
			base.later()
			base.clean(4)
			for _, x := range []struct {
				name   string
				reason openpgp.Reason
				fresh  bool
				whole  bool
			}{
				{"compromised, a fresh request", openpgp.Compromised, true, true},
				{"compromised, the same bytes", openpgp.Compromised, false, false},
				{"superseded, a fresh request", openpgp.Superseded, true, false},
				{"superseded, the same bytes", openpgp.Superseded, false, false},
			} {
				t.Run(x.name, func(t *testing.T) {
					f := base.copyOf(t)
					if _, err := f.revoke(cvIn{label: "A", reason: x.reason, at: f.at}); err != nil {
						t.Fatalf("%v\n%s", err, f.console.String())
					}
					t.Logf("revoke: %d touches, PIN of %v, 1 typed yes", f.touch, f.asked)
					f.later()
					if got := f.findings(); !slices.Equal(got, []string{fwRevoked + "board1", fwRevoked + "board2", fwRevoked + "board3", "alert root-set A roots/A"}) {
						t.Errorf("status after the revocation: %q", got)
					}
					var certs []*x509.Certificate
					for _, b := range f.boards[1:] {
						certs = append(certs, f.signAgain(b, b.name+"-again", x.fresh))
						t.Logf("%s signed again: %d touches, PIN of %v, 1 yes", b.name, f.touch, f.asked)
						f.holds2(b, certs[len(certs)-1])
						f.later()
					}
					f.holds(certs)
					f.unwanted(t, x.reason)
					f.clean(7)
					f.hostsCatchUp()
					if got := f.findings(); !slices.Equal(got, []string{fwRevoked + "board1", "alert root-set A roots/A"}) {
						t.Errorf("status after both: %q", got)
					}
					if x.whole {
						f.boardOneAndKeyC(t)
					}
				})
			}
		})
	}
}

// holds2 holds that the subject and the key identifier of the new certificate are those of the old one, which a leaf needs.
func (f *fwW) holds2(b *fwBoard, again *x509.Certificate) {
	f.t.Helper()
	if !again.PublicKey.(*ecdsa.PublicKey).Equal(b.cert.PublicKey) || string(again.RawSubject) != string(b.cert.RawSubject) || string(again.SubjectKeyId) != string(b.cert.SubjectKeyId) {
		f.t.Errorf("%s: another key, subject or key identifier", b.name)
	}
}

// unwanted takes the wanted file of board2 out, whose certificate of key B is valid: status says that hosts go on
// accepting it, when key A was stolen and not only replaced.
func (f *fwW) unwanted(t *testing.T, reason openpgp.Reason) {
	t.Helper()
	const says = "the service board2, which you no longer want, still has a certificate of the root key B that is valid until "
	c := f.copyOf(t)
	if out := fwStatus(t, c, c.at); strings.Contains(out, "no longer want") {
		t.Errorf("status with every wanted file:\n%s", out)
	}
	if err := os.Remove(filepath.Join(c.dir, "want", "delegations", "board2.yaml")); err != nil {
		t.Fatal(err)
	}
	out := fwStatus(t, c, c.at)
	if got := strings.Contains(out, says); got != (reason == openpgp.Compromised) {
		t.Errorf("status says %t of board2 that is not wanted:\n%s", got, out)
	}
	if strings.Contains(out, "the service board1, which you no longer want") {
		t.Errorf("a certificate that only key A signed is said to be accepted:\n%s", out)
	}
	// once the certificate has ended there is nothing to say
	if out := fwStatus(t, c, c.at.AddDate(6, 0, 0)); strings.Contains(out, "no longer want") {
		t.Errorf("status years later:\n%s", out)
	}
}

// fwStatus is what ritueel status prints, both streams.
func fwStatus(t *testing.T, f *fwW, at time.Time) string {
	t.Helper()
	out := qwCLI(t, qwCall{now: at}, "--dir", f.dir, "status")
	return out.stdout + out.stderr
}

// boardOneAndKeyC is the rest of the story: board1 is not signed again, and a key C is added.
func (f *fwW) boardOneAndKeyC(t *testing.T) {
	t.Helper()
	one := f.boards[0]
	const waits = "only a root key that signs no more signed the intermediate of the service board1"

	// what a person sees while the wanted file of board1 stands
	const leave = "if the service must not go on, take its file want/delegations/board1.yaml out"
	saSays(t, f.notes(), waits, "ask the service for a new request for the same key", leave)
	out := qwCLI(t, qwCall{now: f.at}, "--dir", f.dir, "status")
	t.Logf("status (exit %d):\n%s%s", out.code, out.stdout, out.stderr)
	saSays(t, out.stdout, leave, "alert: root-set: ")
	short := qwCLI(t, qwCall{now: f.at}, "--dir", f.dir)
	t.Logf("ritueel (exit %d):\n%s%s", short.code, short.stdout, short.stderr)
	saSays(t, strings.Join(strings.Fields(short.stdout), " "), "take its file want/delegations/board1.yaml out.")
	// and once the certificate has ended
	saSays(t, fwStatus(t, f, f.at.AddDate(0, 14, 0)), "the intermediate of the service board1 ended on ", leave)
	out = qwCLI(t, qwCall{now: f.at}, "--dir", f.dir, "apply", "--plan-only")
	t.Logf("apply --plan-only (exit %d):\n%s%s", out.code, out.stdout, out.stderr)
	if found, err := f.find(f.at, "", ""); err != nil || found.SignsIntermediate() || found.RenewsCompany() {
		t.Errorf("apply has work: %v", err)
	}

	// a later renewal asks for the requests of board2 and board3, and not for that of board1
	c := f.copyOf(t)
	later := c.at.AddDate(0, 10, 0)
	_, _, err := c.without(later)
	if !slices.Equal(ciReasons(err), []string{ceremony.ReasonRequestMissing}) || strings.Contains(err.Error(), "board1") ||
		!strings.Contains(err.Error(), "board2") || !strings.Contains(err.Error(), "board3") {
		t.Errorf("the renewal: %v", err)
	}
	var usage *ceremony.UsageError
	if _, _, err := c.without(later, "board1", "board2", "board3"); !errors.As(err, &usage) {
		t.Errorf("--allow-missing board1: %v", err)
	}
	if _, _, err := c.without(later, "board2", "board3"); err != nil {
		t.Errorf("without board2 and board3: %v", err)
	}
	// after the end of the certificate of board1 the finding stays, under another name
	got := strings.Join(c.findingsAt(c.at.AddDate(0, 14, 0)), "\n")
	saSays(t, got, "intermediate-ended  delegations/board1")

	// with the wanted file in place a new request of the stolen key is still signed: nothing says that it is stolen
	c = f.copyOf(t)
	c.again("board1-again", one.request)
	if found, err := c.find(c.at, "", ""); err != nil || !found.SignsIntermediate() {
		t.Errorf("the stolen key, its wanted file in place: %v", err)
	}

	// the person takes the wanted file out
	if err := os.Remove(filepath.Join(f.dir, "want", "delegations", "board1.yaml")); err != nil {
		t.Fatal(err)
	}
	if got := f.findings(); !slices.Equal(got, []string{"alert root-set A roots/A"}) {
		t.Errorf("status without the wanted file: %q", got)
	}
	saNotSaid(t, f.notes(), "board1")
	f.clean(7)
	c = f.copyOf(t)
	c.again("board1-again", one.request)
	if found, err := c.find(c.at, "", ""); err != nil || found.SignsIntermediate() {
		t.Errorf("the stolen key, no wanted file: %v", err)
	}

	// a fresh request with another subject is taken as a renewal too, and the leaves of before find no path through it
	c = f.copyOf(t)
	two := f.boards[1]
	c.again("board2-other", requesttest.Of(t, "board2-other", two.request.Key, two.dns))
	words := c.planWords(t)
	saSays(t, words, "the key is the same and the name is new. Before, the subject was: CN=Example board2 CA",
		"certificates which the service issued under the old name do not verify through the new certificate")
	saNotSaid(t, words, "this renews an intermediate")
	// a name that differs in the case of its letters alone is the same name to the contract
	same := f.copyOf(t)
	same.again("board2-case", requesttest.Of(t, "BOARD2", two.request.Key, two.dns))
	saSays(t, same.planWords(t), "this renews an intermediate")
	c.signBy("B")
	other := c.certAt("requests/board2-other/board2-other.cert.pem")
	err = fwPath(t, two.leaf, c.read(newestSetFile(t, c.dir, "ca-bundle.pem")), c.at.Add(time.Hour), other)
	t.Logf("another subject %q is signed; the leaf of before: %v", other.Subject, err)
	if err == nil {
		t.Error("the leaf holds although the subject changed")
	}

	// the key C is added in the place of A
	f.edit("ritueel.yaml", "  - {label: A, card: root-a}\n", "  - {label: C, card: root-c}\n")
	f.az.third()
	f.pin["303"] = azPIN
	if err := os.Remove(filepath.Join(f.dir, "want/cards/root-a.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := f.adds(0, "202", "303"); err != nil {
		t.Fatalf("%v\n%s", err, f.console.String())
	}
	t.Logf("adding C: %d touches, %d PIN entries (%q), 1 yes", f.az.count, fwPins(f.az.order), f.az.order)
	f.later()
	f.clean(8)
	f.hostsCatchUp()
	if got := f.findings(); len(got) != 0 {
		t.Errorf("status with B and C: %q", got)
	}

	// B and then C sign in their turns, over the keys of board2 and board3
	f.at = f.at.AddDate(0, 9, 0)
	// both are due, so both requests come first: one alone is refused as request-missing for the other
	for _, b := range f.boards[1:] {
		f.again(b.name+"-next", requesttest.Of(t, b.name, b.request.Key, b.dns))
	}
	for i, b := range f.boards[1:] {
		folder, want := b.name+"-next", []string{"B", "C"}[i]
		found, err := f.find(f.at, "", "")
		if err != nil || !found.SignsIntermediate() {
			t.Fatalf("%s: %v", b.name, err)
		}
		plan, err := ceremony.MakeCompanyIntermediatePlan(t.Context(), found, ceremony.ChangeInputs{}, cwEnv(f.at))
		if err != nil {
			t.Fatal(err)
		}
		// the plan of a renewal that two root cards can sign names the other one
		card := []string{"root-c", "root-b"}[i]
		saSays(t, strings.Join(plan.Words(), "\n"), "the root card "+card+" can sign in its place: ritueel apply --with "+card+" --reason TEXT")
		done, err := f.runPlan(plan, found, f.at, false, nil)
		if err != nil {
			t.Fatalf("%v\n%s", err, f.console.String())
		}
		if got := f.record(done.Ceremony).Root.Label; got != want {
			t.Errorf("%s is signed by %s, want %s", b.name, got, want)
		}
		cert := f.certAt("requests/" + folder + "/" + folder + ".cert.pem")
		bundle := f.read(newestSetFile(t, f.dir, "ca-bundle.pem"))
		if err := fwPath(t, b.leaf, bundle, f.at.Add(time.Hour), cert); err != nil {
			t.Errorf("%s: the leaf through the certificate of %s: %v", b.name, want, err)
		}
		f.later()
	}
	f.clean(10)
	if got := f.findings(); len(got) != 0 {
		t.Errorf("status at the end: %q", got)
	}
}

// planWords are the words of the plan of the next signature.
func (f *fwW) planWords(t *testing.T) string {
	t.Helper()
	found, err := f.find(f.at, "", "")
	if err != nil || !found.SignsIntermediate() {
		t.Fatalf("nothing is signed: %v", err)
	}
	plan, err := ceremony.MakeCompanyIntermediatePlan(t.Context(), found, ceremony.ChangeInputs{}, cwEnv(f.at))
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Join(plan.Words(), "\n")
	// one root key signs here, so no other card is named
	saNotSaid(t, words, "can sign in its place")
	return words
}

// hostsCatchUp holds what a host with the list of before the revocation (set 4) takes: not the newest list at once, but the
// list of the revocation (set 5), and from it the newest.
func (f *fwW) hostsCatchUp() {
	t := f.t
	t.Helper()
	list := func(set string) rootlist.Signed {
		sets, err := filepath.Glob(filepath.Join(f.dir, "trust", set+"-*", "root-list.json"))
		if err != nil || len(sets) != 1 {
			t.Fatalf("%s: %q %v", set, sets, err)
		}
		name, err := filepath.Rel(f.dir, sets[0])
		if err != nil {
			t.Fatal(err)
		}
		name = filepath.ToSlash(name)
		return rootlist.Signed{JSON: f.read(name), JWS: f.read(strings.TrimSuffix(name, "json") + "jws")}
	}
	held, err := rootlist.ParseHeld(list("4").JSON)
	if err != nil {
		t.Fatal(err)
	}
	newest := newestSetFile(t, f.dir, "root-list.json")
	signed := rootlist.Signed{JSON: f.read(newest), JWS: f.read(strings.TrimSuffix(newest, "json") + "jws")}
	if v := rootlist.Verify(signed, rootlist.HeldTrust(held), f.at); v.Accepted {
		t.Errorf("a host that missed the list of the revocation takes %s", newest)
	} else {
		t.Logf("a host with the list of before the revocation and the newest list: check %d, %s", v.Check, v.Reason)
	}
	if v := rootlist.Verify(list("5"), rootlist.HeldTrust(held), f.at); !v.Accepted {
		t.Errorf("the list of the revocation: check %d, %s", v.Check, v.Reason)
	}
	f.hostTakes("5")
}

// findingsAt are [loW.findings] on another day.
func (f *fwW) findingsAt(at time.Time) []string {
	was := f.at
	defer func() { f.at = was }()
	f.at = at
	return f.findings()
}
