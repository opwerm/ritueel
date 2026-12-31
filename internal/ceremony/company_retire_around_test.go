//go:build linux || darwin

package ceremony_test

import (
	"context"
	"crypto/x509"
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
	"ritueel.id/ritueel/internal/pki"
)

// The tests of what stands around the end of a root key of a company: the entries of a key that ended, the
// cross-certificates for it, the key that signs a request while another one has an end day, and a stop over a set with CRLs
// and vouches. The kit and the names are those of company_retire_run_test.go.

// gone removes a file of the bundle.
func (w *keW) gone(path string) {
	w.t.Helper()
	delete(w.b.Files, path)
	if err := os.Remove(filepath.Join(w.b.Dir, filepath.FromSlash(path))); err != nil {
		w.t.Fatal(err)
	}
}

// The entry and the card file of a key that ended may stay or go: with two keys of which one is left, and beside replaces
// that names the ended key. The yearly renewal goes on each time.
func TestKeTheEntryOfAKeyThatEndedMayGo(t *testing.T) {
	const day = `, retire_on: "2027-04-30", retire_reason: one card is enough`
	at := time.Date(2027, 5, 1, 8, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		made           func(t *testing.T) *keW
		before, after  []string
		renews, stands string
	}{
		"one key is left": {
			made:   func(t *testing.T) *keW { return &keW{ovW: &ovW{t: t, b: saBundle(t)}, away: map[string]bool{}} },
			before: []string{keA + day, keB}, after: []string{keB}, renews: "B", stands: "B",
		},
		"replaces names it": {made: keNew, before: []string{keA + day, keB, keC}, after: []string{keB, keC}, renews: "B", stands: "B C"},
	} {
		t.Run(name, func(t *testing.T) {
			w := c.made(t)
			w.wants(c.before...)
			w.retire(at)
			after := at.Add(time.Hour)
			card := string(w.b.Files["want/cards/root-1.yaml"])

			_ = w.notes(after) // all stays
			w.wants(c.after...)
			_ = w.notes(after) // the entry goes, the card file stays
			cbWrite(t, w.b.Dir, "want/cards/root-1.yaml", strings.Replace(card, "1234567", "8800009", 1))
			_ = w.notes(after) // another card has the name now
			w.gone("want/cards/root-1.yaml")
			if notes := w.notes(after); strings.Contains(notes, "root key A") || strings.Contains(notes, "root_keys") {
				t.Errorf("the notes: %s", notes)
			}
			done, plan, err := w.renew(at.AddDate(0, 10, 0), "", "", nil)
			if err != nil {
				t.Fatalf("%v\n%s", err, w.console.String())
			}
			if got := keLabels(t, w.read(done.TrustSet+"/root-list.json")); plan.Plan.Root.Label != c.renews || got != c.stands {
				t.Errorf("%s renews, and the list holds %s", plan.Plan.Root.Label, got)
			}
			w.clean(len(w.sets()))
		})
	}
}

// certs are the certificates of a file of PEM blocks.
func (w *keW) certs(name string) (out []*x509.Certificate) {
	w.t.Helper()
	for block, rest := pem.Decode(w.read(name)); block != nil; block, rest = pem.Decode(rest) {
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			w.t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

// revokes are the entries of the CRL of the key in the set.
func (w *keW) revokes(set, label string) []pki.CRLEntry {
	w.t.Helper()
	for _, c := range w.certs(set + "/ca-bundle.pem") {
		if crl, err := pki.ReadCRL(w.read(set+"/"+files.CRLFile(label)), c.Raw); err == nil {
			return crl.Entries
		}
	}
	w.t.Fatalf("no root of %s signed the CRL of %s", set, label)
	return nil
}

// The key C was added with a vouch by A, and C ends: A revokes its cross-certificate for C in the same ceremony, and each
// later CRL of A says it too.
func TestKeTheEndRevokesTheCrossCertificatesForTheKey(t *testing.T) {
	w := keNew(t)
	w.wants(keA, keB, keC+`, retire_on: "2027-04-30", retire_reason: the new card is broken`)
	at := time.Date(2027, 5, 1, 8, 0, 0, 0, time.UTC)
	cross := w.certs(w.sets()[1] + "/vouches/x509-C-by-A.pem")[0]
	serial, until := cross.SerialNumber.Text(16), cross.NotAfter.UTC().Format(time.RFC3339)

	done, plan := w.retire(at)
	r := plan.Plan.CompanyRetire
	if want := []files.CompanyRevokedCertificate{{By: "A", CertificateSerial: serial, Until: until}}; r.Label != "C" || !slices.Equal(r.RevokedCertificates, want) ||
		!slices.Equal(r.CRLLabels(), []string{"A"}) || r.CRLEnds == "" || w.touch != 4 {
		t.Errorf("%d touches, %+v", w.touch, r)
	}
	saSays(t, strings.Join(plan.Words(), "\n"),
		"the CRL of the key A REVOKES the cross-certificate for C of serial "+serial+", which is valid until "+until+", with the reason cessationOfOperation")
	holds := func(set string, at time.Time) {
		t.Helper()
		e := w.revokes(set, "A")
		if len(e) != 1 || e[0].Serial.Cmp(cross.SerialNumber) != 0 || e[0].Reason != pki.CRLCessationOfOperation || !e[0].RevokedAt.Equal(at) {
			t.Errorf("%s: the CRL of A holds %+v", set, e)
		}
	}
	holds(done.TrustSet, at)
	if got := ovExtras(w.ovW, done.TrustSet); !slices.Equal(got, []string{"crl-A.pem"}) {
		t.Errorf("the set holds %q", got)
	}
	w.clean(3)

	// the renewal of A signs its CRL again, and the certificate has not ended yet
	w.wants(keA, keB)
	later := time.Date(2028, 2, 2, 8, 0, 0, 0, time.UTC)
	if !later.Before(cross.NotAfter) {
		t.Fatalf("the certificate ended on %s", until)
	}
	renewed, next, err := w.renew(later, "", "", nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	if next.Plan.Root.Label != "A" {
		t.Fatalf("%s renews", next.Plan.Root.Label)
	}
	holds(renewed.TrustSet, at)
	w.clean(4)
}

// asks puts the request into the bundle, with the store software and the delegation mesh.
func (w *keW) asks(q *requesttest.Request) {
	w.t.Helper()
	w.b.Files["ritueel.yaml"] = []byte(strings.Replace(string(w.b.Files["ritueel.yaml"]), "stores: [piv]", "stores: [software, piv]", 1))
	for path, data := range q.Files() {
		w.b.Files[path] = data
	}
	w.b.Write()
}

// request is the plan that signs the one request of the bundle.
func (w *keW) request(now time.Time, with, reason string) (*ceremony.PlanOut, *ceremony.Found) {
	w.t.Helper()
	found, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(w.t, w.b.Dir), Now: cwEnv(now).Now, With: with, Reason: reason})
	if err != nil {
		w.t.Fatal(err)
	}
	if !found.SignsIntermediate() {
		w.t.Fatalf("no intermediate is due: %v", found.Notes)
	}
	plan, err := ceremony.MakeCompanyIntermediatePlan(context.Background(), found, ceremony.ChangeInputs{}, cwEnv(now))
	if err != nil {
		w.t.Fatal(err)
	}
	return plan, found
}

// A key that has an end day signs no request by itself while another key can: its new certificate would keep it. The card of
// the year is A here, and B signs. A person who asks for A reads what it does.
func TestKeAKeyWithAnEndDaySignsNoRequestByItself(t *testing.T) {
	w := keNew(t)
	q := requesttest.New(t, "mesh", "mesh.example.org")
	w.declares(q, "mesh.example.org")
	w.asks(q)
	now := ovAdded.AddDate(0, 1, 0)

	const reason = "root key A, the card of the year, has the end day 2027-06-30"
	named, _ := w.request(now, "root-1", "")
	if named.Plan.Root.Label != "A" || named.Plan.RootReason != "" {
		t.Errorf("%s signs, because %q", named.Plan.Root.Label, named.Plan.RootReason)
	}
	saSays(t, strings.Join(named.Words(), "\n"), "THIS KEEPS THE ROOT KEY A, whose end day is 2027-06-30: it does not end before "+named.Plan.Intermediate.ValidUntil+
		", when the new certificate ends, unless another root key signs over the same key before that")
	if own, _ := w.request(now, "added-c", "the card of B is away"); own.Plan.Root.Label != "C" || own.Plan.RootReason != "the card of B is away" {
		t.Errorf("%s signs, because %q", own.Plan.Root.Label, own.Plan.RootReason)
	}

	plan, found := w.request(now, "", "")
	if plan.Plan.Root.Label != "B" || plan.Plan.RootReason != reason {
		t.Fatalf("%s signs, because %q", plan.Plan.Root.Label, plan.Plan.RootReason)
	}
	if words := strings.Join(plan.Words(), "\n"); strings.Contains(words, "THIS KEEPS") {
		t.Errorf("B has no end day: %s", words)
	}
	writer := &fsx.Writer{FS: pfOpen(t, w.b.Dir)}
	t.Cleanup(func() { _ = writer.Close() })
	env := cwEnv(now)
	env.Out = ceremony.NewConsole(&w.console, &w.stdout)
	done, err := ceremony.Run(context.Background(), ceremony.RunIn{Writer: writer, Env: env, Plan: plan, Wanted: found.Wanted, BundleDir: w.b.Dir,
		Confirm: ceremony.Confirm{Flag: true, Digest: plan.SHA256}, CompanyRenewal: ceremony.CompanyRenewalRunIn{Prompts: w, Open: w.open}})
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	if rec, err := files.ReadRecord(w.read(done.RecordPath)); err != nil || rec.RootReason != reason {
		t.Errorf("the record: %+v %v", rec, err)
	}
	w.clean(3)

	// nothing holds A when its day is over, because B carries the service
	end, _ := w.due(keAt)
	if x := end.Plan.CompanyRetire.Carried; len(x) != 1 || x[0].By != "B" || x[0].CertificateSerial != plan.Plan.Intermediate.CertificateSerial {
		t.Errorf("carried: %+v", x)
	}
}

// The card of the year renews, also when it has an end day (record 0007, rule 16). The plan says what that means.
func TestKeTheRenewalByAKeyWithAnEndDaySaysSo(t *testing.T) {
	w := keNew(t)
	const note = "root key A has the end day 2027-06-30, and this renewal extends it all the same, because the card of the year renews. To let another root key renew, use --with CARD --reason TEXT"
	now := ovAdded.AddDate(0, 10, 0)
	if plan, found := w.plan(now, "", ""); plan.Plan.Root.Label != "A" || !slices.Contains(found.Notes, note) {
		t.Errorf("%s renews: %q", plan.Plan.Root.Label, found.Notes)
	}
	if plan, found := w.plan(now, "root-2", "the old card is to go"); plan.Plan.Root.Label != "B" || slices.Contains(found.Notes, note) {
		t.Errorf("%s renews: %q", plan.Plan.Root.Label, found.Notes)
	}
}

// Two certificates of the key for one service hold it once, and the words say how many there are and until when. For a
// delegation that no wanted file declares the file comes first.
func TestKeTwoCertificatesHoldTheKeyOnce(t *testing.T) {
	const day = 24 * time.Hour
	w := keNew(t)
	q := requesttest.New(t, "mesh", "mesh.example.org")
	w.declares(q, "mesh.example.org")
	w.asks(q)
	w.b.Renew("A", companytest.Renewal{After: 20 * day, Request: q, Names: []string{"mesh.example.org"}})
	second := *q
	second.Stem = "mesh-2"
	last := w.b.Renew("A", companytest.Renewal{After: 20 * day, Request: &second, Names: []string{"mesh.example.org"}, Delegation: "mesh", Reason: "the card of B is away"})
	plan, err := files.ReadPlan(w.b.Files[last.Path(files.PlanFile)])
	if err != nil {
		t.Fatal(err)
	}
	until := plan.Intermediate.ValidUntil[:len(time.DateOnly)]

	once := func(want ...string) {
		t.Helper()
		notes := w.notes(keAt)
		if n := strings.Count(notes, "still-needed: "); n != 1 {
			t.Errorf("%d lines: %s", n, notes)
		}
		saSays(t, notes, append([]string{"delegations/mesh (x509-intermediate) depends on A alone.",
			"A signed 2 certificates for it that are still valid, the last one until " + until + "."}, want...)...)
	}
	once("Bring a new request over the same key")
	w.gone("want/delegations/mesh.yaml")
	once("No wanted file asks for it any more. Write want/delegations/mesh.yaml again first, then bring a new request over the same key and let another active root key sign it. " +
		"Or wait until " + until + ", when the last certificate for it ends.")
}

// A stop over a set that holds CRLs and vouches: the folder of the stopped set stands with all of them, close lists it, and
// the end comes with the next number.
func TestKeAStopOverASetWithCRLsAndVouches(t *testing.T) {
	w := keNew(t)
	w.wants(keA, keB, strings.Replace(keC, "2027-06-30", "2028-12-31", 1))
	now := ovAdded.AddDate(0, 10, 0)
	for range 2 {
		if _, _, err := w.renew(now, "root-2", "the other card is abroad", nil); err != nil {
			t.Fatal(err)
		}
		now = now.AddDate(0, 10, 0)
	}
	extras := []string{"crl-B.pem", "vouches/openpgp-C-by-B.pgp", "vouches/x509-C-by-B.pem"}
	at := time.Date(2029, 1, 1, 9, 0, 0, 0, time.UTC)
	plan, found := w.due(at)
	fail := azFault("record.json")
	_, err := w.run(plan, found, at, func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: fail} })
	var stopped *ceremony.StoppedError
	if !errors.As(err, &stopped) || stopped.Step != ceremony.StepRecord {
		t.Fatalf("%v", err)
	}
	i := slices.IndexFunc(w.sets(), func(s string) bool { return strings.HasPrefix(s, "trust/5-") })
	if i < 0 {
		t.Fatalf("no set of the stopped run: %q", w.sets())
	}
	dead := w.sets()[i]
	if got := ovExtras(w.ovW, dead); !slices.Equal(got, extras) {
		t.Errorf("the stopped set holds %q", got)
	}
	if words := w.close(stopped.Ceremony, plan, at.Add(time.Hour)); !strings.Contains(words, "the closing record lists its files") {
		t.Errorf("close: %s", words)
	}
	w.clean(5)
	records := crunNames(t, w.b.Dir, "history")
	i = slices.IndexFunc(records, func(p string) bool {
		return strings.Contains(p, "-close-") && strings.HasSuffix(p, "/"+files.RecordFile)
	})
	if i < 0 {
		t.Fatalf("no closing record: %q", records)
	}
	rec, err := files.ReadRecord(w.read(records[i]))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range extras {
		if !slices.ContainsFunc(rec.Artifacts, func(f files.FileRef) bool { return f.Path == dead+"/"+name }) {
			t.Errorf("the closing record does not list %s", name)
		}
	}

	done, _ := w.retire(at.Add(2 * time.Hour))
	if got := ovExtras(w.ovW, done.TrustSet); done.TrustSequence != 6 || !slices.Equal(got, extras) {
		t.Errorf("the set %d holds %q", done.TrustSequence, got)
	}
	w.clean(6)
}
