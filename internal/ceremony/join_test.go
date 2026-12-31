//go:build linux || darwin

package ceremony_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/status"
)

// The tests of what must hold where a root in the cloud key service, the renewal of an intermediate and an added root key meet.

// listSubjects requires that each signature of a root list in each record of the bundle has the subject root-list, and
// returns how many there are.
func listSubjects(t *testing.T, dir string) (n int) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "history", "*", files.RecordFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := files.ReadRecord(data)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range rec.Signatures {
			if m, _ := e.(map[string]any); m["kind"] == files.KindRootList {
				if n++; m["subject"] != files.CompanyListSubject {
					t.Errorf("%s: a root list has the subject %v", filepath.Base(filepath.Dir(path)), m["subject"])
				}
			}
		}
	}
	return n
}

func TestJoinARootInTheCloudGetsNoSecondKey(t *testing.T) {
	w, _ := klBorn(t, false)
	const one = "  - {label: A, store: aws-kms}\n"
	for name, c := range map[string]struct{ keys, want string }{
		"two keys in the cloud":     {one + "  - {label: B, store: aws-kms}\n", "is one entry of root_keys"},
		"a key on a card beside it": {one + "  - {label: B, card: root-b}\n", "is one entry of root_keys"},
		"two keys on cards":         {"  - {label: A, card: root-a}\n  - {label: B, card: root-b}\n", "was made in the cloud key service"},
		"another label":             {"  - {label: B, store: aws-kms}\n", "the wanted files ask for another"},
	} {
		t.Run(name, func(t *testing.T) {
			cbWrite(t, w.dir, "ritueel.yaml", strings.Replace(klSettings("A", false), one, c.keys, 1))
			before := crunNames(t, w.dir, ".")
			_, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(t, w.dir), Now: cwEnv(aoClock.Add(time.Hour)).Now})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("the refusal does not say %q: %v", c.want, err)
			}
			if !slices.Equal(before, crunNames(t, w.dir, ".")) {
				t.Error("a refusal wrote a file")
			}
		})
	}
	cbWrite(t, w.dir, "ritueel.yaml", klSettings("B", false))
	if _, codes, _ := csRun(t, w.dir, aoClock.Add(time.Hour)); slices.Contains(codes, status.InfoRootKeyNotMade) {
		t.Errorf("status says that a key of a cloud root is not made: %q", codes)
	}
}

// joinRenews is the renewal that is due at the time at, without a new request of the service mesh.
func joinRenews(t *testing.T, w *ciW, at time.Time) *ceremony.PlanOut {
	t.Helper()
	w.allow = nil
	stops, err := w.find(at, "", "")
	if err != nil || !stops.RenewsCompany() || stops.AddsCompanyKey() {
		t.Fatalf("the renewal does not come first: %v", err)
	}
	if _, err := ceremony.MakeCompanyRenewalPlan(context.Background(), stops, cwEnv(at)); !slices.Equal(ciReasons(err), []string{ceremony.ReasonRequestMissing}) {
		t.Fatalf("the renewal does not stop for the request: %v", err)
	}
	w.allow = []string{ciStem}
	defer func() { w.allow = nil }()
	plan, found := w.plan(at, "", "")
	if found.AddsCompanyKey() {
		t.Fatal("a key is added while a renewal is due")
	}
	done, err := ceremony.Run(context.Background(), joinRunIn(t, w, at, plan, found))
	if err != nil {
		t.Fatal(err)
	}
	if rec := w.record(done.Ceremony); !slices.Equal(rec.WithoutRequests, []string{ciStem}) {
		t.Errorf("the record: %v", rec.WithoutRequests)
	}
	return plan
}

func joinRunIn(t *testing.T, w *ciW, at time.Time, plan *ceremony.PlanOut, found *ceremony.Found) ceremony.RunIn {
	t.Helper()
	w.console.Reset()
	w.stdout.Reset()
	w.touch, w.asked, w.opens = 0, nil, nil
	writer := &fsx.Writer{FS: pfOpen(t, w.dir)}
	t.Cleanup(func() { _ = writer.Close() })
	env := cwEnv(at)
	env.Out = ceremony.NewConsole(&w.console, &w.stdout)
	return ceremony.RunIn{Writer: writer, Env: env, Plan: plan, Wanted: found.Wanted, BundleDir: w.dir,
		Confirm:        ceremony.Confirm{Flag: true, Digest: plan.SHA256},
		CompanyRenewal: ceremony.CompanyRenewalRunIn{Prompts: w, Open: w.open}}
}

// A root key is added to a company whose intermediate, with ranges of addresses, was renewed; then the new key renews it.
func TestJoinAKeyIsAddedBesideARenewedIntermediate(t *testing.T) {
	w := cp1Born(t)
	ranges := []string{"192.0.2.0/24"}
	w.edit(ciWant, "plain_request: true\n", "plain_request: true\npermitted_ip_ranges: [192.0.2.0/24]\n")
	if _, err := w.sign(w.now, nil); err != nil {
		t.Fatal(err)
	}
	w.again(ciNext, w.request)
	second := w.now.AddDate(0, 9, 0)
	if _, err := w.sign(second, nil); err != nil {
		t.Fatal(err)
	}

	az := &azW{crunW: w.crunW, first: w.out}
	az.third()
	w.edit("ritueel.yaml", "  - {label: A, card: root-a}\n",
		"  - {label: A, card: root-a}\n  - {label: C, card: root-c, replaces: A, overlap_until: \"2035-06-30\"}\n")
	w.pin["303"] = azPIN
	plug := func() {
		for _, s := range []string{"101", "202", "303"} {
			w.plugged[s] = true
			w.cards[s].Touch()
		}
	}

	// the renewal that is due comes before the add, also while it stops for a request (rule 19)
	later := second.AddDate(0, 10, 0)
	joinRenews(t, w, later)

	// then the add is offered, and no name can be left out of it
	at := later.Add(time.Hour)
	w.allow = []string{ciStem}
	var usage *ceremony.UsageError
	if _, err := w.find(at, "", ""); !errors.As(err, &usage) {
		t.Errorf("--allow-missing for the add: %v", err)
	}
	w.allow = nil
	before := w.read(ciCert)
	old := w.read(newestSetFile(t, w.dir, "ca-bundle.pem"))
	az.fresh()
	done, err := az.add(at, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, az.console.String())
	}
	if left := az.plan.LeavesOut; slices.ContainsFunc(left, func(l ceremony.LeftOut) bool {
		return l.Object == "requests/"+ciStem || l.Object == "requests/"+ciNext
	}) {
		t.Errorf("an intermediate that has its answer is left out: %v", left)
	}
	bundle := w.read(done.TrustSet + "/ca-bundle.pem")
	for rest := old; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if !strings.Contains(string(bundle), string(pem.EncodeToMemory(b))) {
			t.Error("a certificate of the set before is not copied byte for byte")
		}
	}
	cross := joinCert(t, w.read(done.TrustSet+"/vouches/x509-C-by-"+az.plan.Plan.CompanyAdd.VouchedBy+".pem"))
	if len(cross.PermittedIPRanges)+len(cross.ExcludedIPRanges)+len(cross.PermittedDNSDomains) != 0 || cross.PermittedDNSDomainsCritical {
		t.Error("the cross-certificate has limits of names")
	}
	if string(w.read(ciCert)) != string(before) {
		t.Error("the add changed an answer")
	}

	// the new key renews the intermediate, which keeps its ranges
	plug()
	const third = "mesh-2028"
	w.again(third, w.request)
	signed := at.Add(time.Hour)
	found, err := w.find(signed, "root-c", "the other cards are away")
	if err != nil || !found.SignsIntermediate() {
		t.Fatalf("the new key signs no intermediate: %v", err)
	}
	plan, err := ceremony.MakeCompanyIntermediatePlan(context.Background(), found, ceremony.ChangeInputs{}, cwEnv(signed))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.runPlan(plan, found, signed, false, nil); err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	cert := w.certAt("requests/" + third + "/" + third + ".cert.pem")
	var got []string
	for _, r := range cert.PermittedIPRanges {
		got = append(got, r.String())
	}
	if !slices.Equal(got, ranges) || cert.Issuer.String() != cross.Subject.String() {
		t.Errorf("the certificate of the new key: %v, issued by %s", got, cert.Issuer)
	}
	// its end counts, as the key that was added is active
	r, _, _ := csRun(t, w.dir, signed.Add(time.Hour))
	if in := r.Company.State.Intermediates; len(in) != 1 || in[0].RevokedOnly || !in[0].End.Equal(cert.NotAfter) {
		t.Errorf("the intermediates of the state: %+v, want the end %s", in, cert.NotAfter)
	}

	// a renewal on top of the add carries the vouches on, beside a name that it leaves out
	plug()
	renewal := joinRenews(t, w, signed.AddDate(0, 10, 0))
	p := renewal.Plan
	if p.Renewal.VouchesFor != "C" || p.Version != files.ExtendedVersion || !slices.Equal(p.WithoutRequests, []string{ciStem}) ||
		p.Touches != int64(len(renewal.CompanyRenewal)) {
		t.Errorf("the renewal after the add: vouches for %q, left out %v, %d touches for %d signatures", p.Renewal.VouchesFor,
			p.WithoutRequests, p.Touches, len(renewal.CompanyRenewal))
	}
	w.clean(7)
	// birth, two intermediates, a renewal, the add with two keys or three, one intermediate and one renewal
	if n := listSubjects(t, w.dir); n < 7 {
		t.Errorf("%d root lists in the records", n)
	}
}

// newestSetFile is the file of this name in the trust set with the highest number.
func newestSetFile(t *testing.T, dir, name string) string {
	t.Helper()
	sets := crunNames(t, dir, "trust")
	sets = slices.DeleteFunc(sets, func(p string) bool { return !strings.HasSuffix(p, "/"+name) })
	slices.Sort(sets)
	if len(sets) == 0 {
		t.Fatalf("no %s", name)
	}
	return sets[len(sets)-1]
}

func joinCert(t *testing.T, data []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("no PEM")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// joinCertOfKey is the certificate of the key of the label in a CA bundle of the bundle.
func joinCertOfKey(t *testing.T, b *companytest.Bundle, label string) *x509.Certificate {
	t.Helper()
	public := b.Signer(label, port.PurposeX509Root).Public().(*ecdsa.PublicKey)
	for name, data := range b.Files {
		if !strings.HasSuffix(name, "/ca-bundle.pem") {
			continue
		}
		for rest := data; ; {
			var block *pem.Block
			if block, rest = pem.Decode(rest); block == nil {
				break
			}
			if c, err := x509.ParseCertificate(block.Bytes); err == nil && public.Equal(c.PublicKey) {
				return c
			}
		}
	}
	t.Fatalf("no certificate of the key %s", label)
	return nil
}

// While the add is next, --with and --reason name the card that vouches. While only the adoption of the new card is due,
// no card of a root key signs, so they are refused, and so is --allow-missing in both.
func TestJoinTheFlagsOfAnAddAndOfItsAdoption(t *testing.T) {
	find := func(dir string, now time.Time, in ceremony.FindInput) (*ceremony.Found, error) {
		in.FS, in.Now = pfOpen(t, dir), cwEnv(now).Now
		return ceremony.Find(context.Background(), in)
	}
	var usage *ceremony.UsageError
	w := azNew(t)
	now := aoClock.AddDate(0, 3, 0)
	found, err := find(w.dir, now, ceremony.FindInput{With: "root-b", Reason: "the first card is away"})
	if err != nil || !found.AddsCompanyKey() {
		t.Errorf("--with and --reason for the add: %v", err)
	}
	if _, err := find(w.dir, now, ceremony.FindInput{WithoutRequest: []string{"mesh"}}); !errors.As(err, &usage) {
		t.Errorf("--allow-missing for the add: %v", err)
	}

	_, co := azCertificate(t)
	now = co.now.AddDate(0, 3, 0)
	if found, err := find(co.dir, now, ceremony.FindInput{}); err != nil || found.AddsCompanyKey() {
		t.Fatalf("the adoption comes first: %v", err)
	}
	for name, in := range map[string]ceremony.FindInput{
		"--with and --reason": {With: "root-b", Reason: "the first card is away"},
		"--allow-missing":     {WithoutRequest: []string{"mesh"}},
	} {
		if _, err := find(co.dir, now, in); !errors.As(err, &usage) {
			t.Errorf("%s for the adoption: %v", name, err)
		}
	}
}

// joinRequest puts a plain request with this name of a subject and this key into the bundle, with its delegation.
func joinRequest(t *testing.T, dir string, subject []byte, key *ecdsa.PrivateKey) {
	t.Helper()
	usage, err := asn1.Marshal(asn1.BitString{Bytes: []byte{0x04}, BitLength: 6})
	if err != nil {
		t.Fatal(err)
	}
	r := requesttest.PlainOf(t, ciStem, key)
	if subject != nil {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{RawSubject: subject,
			SignatureAlgorithm: x509.ECDSAWithSHA384, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: usage}}}, key)
		if err != nil {
			t.Fatal(err)
		}
		r.CSR = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	}
	r.Write(t, dir, "x509", ciName)
}

func TestJoinARequestWithTheNameOrTheKeyOfAnAddedRootIsRefused(t *testing.T) {
	for name, want := range map[string]string{"its key": "the key of a root of the bundle", "its name": "the name of a root of the bundle"} {
		t.Run(name, func(t *testing.T) {
			b := saBundle(t)
			b.Add("C", "A", companytest.Addition{})
			b.Files["ritueel.yaml"] = []byte(strings.Replace(saSettings, "  - {label: B, card: root-2}\n", "  - {label: B, card: root-2}\n  - {label: C, card: added-c}\n", 1))
			b.Files["want/cards/added-c.yaml"] = []byte(strings.Replace(string(b.Files["want/cards/root-1.yaml"]), "1234567", "8800002", 1))
			b.Write()
			key := requesttest.NewKey(t)
			var subject []byte
			if name == "its key" {
				key = b.Signer("C", port.PurposeX509Root).(*ecdsa.PrivateKey)
			} else {
				subject = joinCertOfKey(t, b, "C").RawSubject
			}
			joinRequest(t, b.Dir, subject, key)
			now := ovAdded.AddDate(0, 0, 10)
			before := crunNames(t, b.Dir, ".")
			found, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(t, b.Dir), Now: cwEnv(now).Now})
			if err == nil {
				_, err = ceremony.MakeCompanyIntermediatePlan(context.Background(), found, ceremony.ChangeInputs{}, cwEnv(now))
			}
			if !slices.Equal(before, crunNames(t, b.Dir, ".")) {
				t.Error("a refusal wrote a file")
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("the refusal does not say %q: %v", want, err)
			}
		})
	}
}

// A closed adding left a cross-certificate that the key that vouched must revoke. Its CRL keeps the entry when the same
// ceremony signs a renewed intermediate.
func TestJoinTheCRLOfAnIntermediateKeepsTheCrossCertificate(t *testing.T) {
	b := saBundle(t)
	added := b.Add("C", "A", companytest.Addition{})
	cross := joinCert(t, b.Files[b.SetDir(added)+"/vouches/x509-C-by-A.pem"])
	b.Close(added, func(string) bool { return true })
	b.Write()
	w := &ovW{t: t, b: b}
	key := requesttest.NewKey(t)
	joinRequest(t, b.Dir, nil, key)
	now := ovAdded.AddDate(0, 0, 10)
	for _, stem := range []string{ciStem, ciNext} {
		if stem == ciNext {
			r := requesttest.PlainOf(t, stem, key)
			cbWrite(t, b.Dir, "requests/"+stem+"/"+stem+".csr.pem", string(r.CSR))
			now = now.AddDate(0, 6, 0)
		}
		found, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(t, b.Dir), Now: cwEnv(now).Now})
		if err != nil || !found.SignsIntermediate() {
			t.Fatalf("%s: no intermediate is planned: %v", stem, err)
		}
		plan, err := ceremony.MakeCompanyIntermediatePlan(context.Background(), found, ceremony.ChangeInputs{}, cwEnv(now))
		if err != nil {
			t.Fatal(err)
		}
		writer := &fsx.Writer{FS: pfOpen(t, b.Dir)}
		t.Cleanup(func() { _ = writer.Close() })
		env := cwEnv(now)
		env.Out = ceremony.NewConsole(&w.console, &w.stdout)
		done, err := ceremony.Run(context.Background(), ceremony.RunIn{Writer: writer, Env: env, Plan: plan, Wanted: found.Wanted, BundleDir: b.Dir,
			Confirm:        ceremony.Confirm{Flag: true, Digest: plan.SHA256},
			CompanyRenewal: ceremony.CompanyRenewalRunIn{Prompts: w, Open: w.open}})
		if err != nil {
			t.Fatalf("%s: %v\n%s", stem, err, w.console.String())
		}
		data, err := os.ReadFile(filepath.Join(b.Dir, filepath.FromSlash(done.TrustSet), "crl-A.pem"))
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(crl.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool { return e.SerialNumber.Cmp(cross.SerialNumber) == 0 }) {
			t.Errorf("%s: the CRL of A does not revoke the cross-certificate of the closed adding", stem)
		}
	}
}
