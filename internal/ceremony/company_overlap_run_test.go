//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/rootcard"
)

// The tests of the yearly renewal of a company with three root keys, as apply runs it: during the overlap of a replacement
// the key that renews vouches again for the added key (record 0007, rule 7). The names start with ov.

const ovSettings = "  - {label: B, card: root-2}\n  - {label: C, card: added-c, replaces: A, overlap_until: \"2027-06-30\"}\n"

// ovCards are the root cards of the bundle: the card file and the serial of each key.
var ovCards = map[string][2]string{"A": {"root-1", "1234567"}, "B": {"root-2", "7654321"}, "C": {"added-c", "8800002"}}

type ovW struct {
	t               *testing.T
	b               *companytest.Bundle
	console, stdout bytes.Buffer
	// touch counts the touches of a run, and noTouch is the one that nobody gives, 0 for none.
	touch, noTouch int
	opens          []string
}

// ovNew is a company whose key C was added to replace A, and is vouched for by A, on 22 February 2027.
func ovNew(t *testing.T) *ovW {
	t.Helper()
	b := saBundle(t)
	b.Add("C", "A", companytest.Addition{Replaces: "A", Until: "2027-06-30"})
	b.Files["ritueel.yaml"] = []byte(strings.Replace(saSettings, "  - {label: B, card: root-2}\n", ovSettings, 1))
	b.Files["want/cards/added-c.yaml"] = bytes.Replace(b.Files["want/cards/root-1.yaml"], []byte("1234567"), []byte("8800002"), 1)
	b.Write()
	return &ovW{t: t, b: b}
}

// ovAdded is the day of the ceremony that added C.
var ovAdded = companytest.Born.AddDate(0, 0, 100)

// PIN is [ceremony.RootSignerPrompts].
func (w *ovW) PIN(context.Context, string, string) ([]byte, error) { return []byte("73519462"), nil }

// ovCard is a root card whose keys are the software keys of the bundle.
type ovCard struct {
	w      *ovW
	serial uint32
	label  string
}

func (w *ovW) spki(label, purpose string) []byte {
	der, err := x509.MarshalPKIXPublicKey(w.b.Signer(label, purpose).Public())
	if err != nil {
		w.t.Fatal(err)
	}
	return der
}

func (c ovCard) Look(context.Context) (rootcard.State, error) {
	st := rootcard.State{Serial: c.serial, Firmware: "5.7.4", PIN: rootcard.Secret{Factory: rootcard.No, TriesLeft: files.MainKeyPINTries}}
	for _, p := range []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary} {
		if c.w.b.CertificateOnly && p == port.PurposeOpenPGPPrimary {
			continue
		}
		st.Slots = append(st.Slots, rootcard.SlotState{Row: companytest.Row, Column: p, Key: rootcard.Yes, SPKI: c.w.spki(c.label, p)})
	}
	return st, nil
}

func (c ovCard) Unlock(context.Context, []byte) error { return nil }
func (c ovCard) Close() error                         { return nil }

type ovSigner struct {
	crypto.Signer
	w     *ovW
	touch func()
}

func (s ovSigner) Sign(rnd io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.touch()
	s.w.touch++
	if s.w.touch == s.w.noTouch {
		return nil, errors.New("test: nobody touched the card")
	}
	return s.Signer.Sign(rnd, digest, opts)
}

func (c ovCard) Signer(_ context.Context, spki []byte, touch func()) (crypto.Signer, error) {
	for _, p := range []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary} {
		if bytes.Equal(spki, c.w.spki(c.label, p)) {
			return ovSigner{Signer: c.w.b.Signer(c.label, p), w: c.w, touch: touch}, nil
		}
	}
	return nil, errors.New("test: the card holds no such key")
}

func (w *ovW) open(_ context.Context, serial uint32, _ int, purpose string) (ceremony.RootSignCard, error) {
	for label, c := range ovCards {
		if c[1] == strconv.FormatUint(uint64(serial), 10) {
			w.opens = append(w.opens, label+" "+purpose)
			return ovCard{w: w, serial: serial, label: label}, nil
		}
	}
	return nil, rootcard.ErrNoCard
}

func (w *ovW) plan(now time.Time, with, reason string) (*ceremony.PlanOut, *ceremony.Found) {
	w.t.Helper()
	found, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(w.t, w.b.Dir), Now: cwEnv(now).Now, With: with, Reason: reason})
	if err != nil {
		w.t.Fatal(err)
	}
	if !found.RenewsCompany() {
		w.t.Fatalf("no renewal is due: %v", found.Notes)
	}
	plan, err := ceremony.MakeCompanyRenewalPlan(context.Background(), found, cwEnv(now))
	if err != nil {
		w.t.Fatal(err)
	}
	return plan, found
}

// renew is a direct apply of the renewal at the time now; fsys is in the place of the bundle when it is not nil.
func (w *ovW) renew(now time.Time, with, reason string, fsys func(fsx.FS) fsx.FS) (*ceremony.Done, *ceremony.PlanOut, error) {
	w.t.Helper()
	plan, found := w.plan(now, with, reason)
	w.console.Reset()
	w.touch, w.opens = 0, nil
	bundle := pfOpen(w.t, w.b.Dir)
	if fsys != nil {
		bundle = fsys(bundle)
	}
	writer := &fsx.Writer{FS: bundle}
	w.t.Cleanup(func() { _ = writer.Close() })
	env := cwEnv(now)
	env.Out = ceremony.NewConsole(&w.console, &w.stdout)
	done, err := ceremony.Run(context.Background(), ceremony.RunIn{Writer: writer, Env: env, Plan: plan, Wanted: found.Wanted, BundleDir: w.b.Dir,
		Confirm:        ceremony.Confirm{Flag: true, Digest: plan.SHA256},
		CompanyRenewal: ceremony.CompanyRenewalRunIn{Prompts: w, Open: w.open}})
	return done, plan, err
}

func (w *ovW) clean(records int) {
	w.t.Helper()
	rep, err := history.Check(context.Background(), pfOpen(w.t, w.b.Dir))
	if err != nil {
		w.t.Fatal(err)
	}
	if !rep.Clean() || rep.Records != records {
		w.t.Errorf("the history: %d records, %v", rep.Records, rep.Findings)
	}
}

func (w *ovW) close(ceremonyName string, plan *ceremony.PlanOut, now time.Time) string {
	w.t.Helper()
	writer, err := fsx.Open(w.b.Dir)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	var console bytes.Buffer
	if _, err := ceremony.Close(context.Background(), ceremony.CloseIn{
		Writer: writer, Env: ceremony.Env{Now: cwEnv(now).Now, Out: ceremony.NewConsole(&console, io.Discard)},
		Ceremony: ceremonyName, Reason: "the run stopped", Confirm: ceremony.Confirm{Flag: true, Digest: plan.SHA256},
	}); err != nil {
		w.t.Fatal(err)
	}
	return console.String()
}

func ovKinds(p *ceremony.PlanOut) (out []string) {
	for _, s := range p.CompanyRenewal {
		out = append(out, s.Kind+" of "+s.Subject)
	}
	return out
}

func ovExtras(w *ovW, set string) (out []string) {
	for _, n := range crunNames(w.t, w.b.Dir, set) {
		if n = strings.TrimPrefix(n, set+"/"); files.IsCRLName(n) || files.IsVouchName(n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func TestOvTheRenewalVouchesAgainAndSignsTheCRL(t *testing.T) {
	w := ovNew(t)
	now := ovAdded.AddDate(0, 10, 0)
	done, plan, err := w.renew(now, "", "", nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	kinds := []string{"primary-self-signature of A", "openpgp-vouch of C", "root-certificate of A", "cross-certificate of C", "crl of A", "root-list of root-list"}
	if got := ovKinds(plan); !slices.Equal(got, kinds) || w.touch != len(kinds) || plan.Touches != int64(len(kinds)) {
		t.Errorf("%d touches, %q", w.touch, got)
	}
	if r := plan.Plan.Renewal; r.VouchesFor != "C" || r.CrossSerial == "" || plan.Plan.Version != files.ExtendedVersion {
		t.Errorf("version %d, %+v", plan.Plan.Version, r)
	}
	// The card is opened once for each key when it signs, after two rounds that prove it.
	pgp, x := "A "+port.PurposeOpenPGPPrimary, "A "+port.PurposeX509Root
	if want := []string{pgp, x, pgp, x, pgp, x}; !slices.Equal(w.opens, want) {
		t.Errorf("opened %q, want %q", w.opens, want)
	}
	words := w.console.String()
	c := w.b.Root("C")
	ask := strings.Index(words, "touch 1 of 6")
	for _, want := range []string{"vouches again for the added key C, until 2029-01-22T10:00:00Z", c.X509SPKISHA256, c.OpenPGPFingerprint} {
		if at := strings.Index(words, want); at < 0 || at > ask {
			t.Errorf("%q does not stand before the first touch in\n%s", want, words)
		}
	}
	for _, want := range []string{"no other root card is needed", "every other root is copied", "the next one is due before 2030-01-22T10:00:00Z",
		"publish with them the revocation lists and the vouches of the same set, crl-A.pem, vouches/openpgp-C-by-A.pgp, vouches/x509-C-by-A.pem"} {
		if !strings.Contains(words, want) {
			t.Errorf("no %q in\n%s", want, words)
		}
	}
	if done.TrustSequence != 3 {
		t.Errorf("set %d", done.TrustSequence)
	}
	w.clean(3)

	// The next year it is the turn of B, which vouches and gets its first CRL. The CRL of A stays, and so does the vouch
	// of A until it ends.
	now = now.AddDate(0, 10, 0)
	if done, plan, err = w.renew(now, "", "", nil); err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	if plan.Plan.Root.Label != "B" || w.touch != 6 {
		t.Errorf("the key %s, %d touches", plan.Plan.Root.Label, w.touch)
	}
	if got, want := ovExtras(w, done.TrustSet), []string{"crl-A.pem", "crl-B.pem", "vouches/openpgp-C-by-A.pgp", "vouches/openpgp-C-by-B.pgp",
		"vouches/x509-C-by-A.pem", "vouches/x509-C-by-B.pem"}; !slices.Equal(got, want) {
		t.Errorf("the set holds %q, want %q", got, want)
	}
	w.clean(4)

	// Then the turn of C itself. A key does not vouch for itself, and C has no CRL.
	now = now.AddDate(0, 10, 0)
	if done, plan, err = w.renew(now, "", "", nil); err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	if plan.Plan.Root.Label != "C" || w.touch != 3 || plan.Plan.Renewal.VouchesFor != "" {
		t.Errorf("the key %s, %d touches, %+v", plan.Plan.Root.Label, w.touch, plan.Plan.Renewal)
	}
	// the vouches of A ended 13 months after its renewal
	if got, want := ovExtras(w, done.TrustSet), []string{"crl-A.pem", "crl-B.pem", "vouches/openpgp-C-by-B.pgp", "vouches/x509-C-by-B.pem"}; !slices.Equal(got, want) {
		t.Errorf("the set holds %q, want %q", got, want)
	}
	w.clean(5)
}

func TestOvAStopAtEachTouchIsClosedAndRunAgain(t *testing.T) {
	for n := 1; n <= 6; n++ {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			w := ovNew(t)
			now := ovAdded.AddDate(0, 10, 0)
			w.noTouch = n
			_, plan, err := w.renew(now, "", "", nil)
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) || stop.Step != ceremony.StepCompanySign || !strings.Contains(stop.Msg, fmt.Sprintf("%d of 6 signatures", n-1)) {
				t.Fatalf("%v", err)
			}
			w.close(stop.Ceremony, plan, now.Add(time.Minute))
			w.clean(3)
			w.noTouch = 0
			done, _, err := w.renew(now.Add(time.Hour), "", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			if w.touch != 6 || done.TrustSequence != 3 {
				t.Errorf("%d touches, set %d", w.touch, done.TrustSequence)
			}
			w.clean(4)
		})
	}
}

// A stop after the set was written: close lists its seven files, those below vouches/ too, and its number is dead.
func TestOvAStopAtTheRecordIsClosedWithTheVouches(t *testing.T) {
	now := ovAdded.AddDate(0, 10, 0)
	dry := &qsFSState{kind: "write", err: errors.New("test: the disk is gone")}
	if _, _, err := ovNew(t).renew(now, "", "", func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }); err != nil {
		t.Fatal(err)
	}
	var writes []string
	for _, op := range dry.ops() {
		if strings.HasPrefix(op, "write ") {
			writes = append(writes, op)
		}
	}
	at := slices.IndexFunc(writes, func(op string) bool { return strings.Contains(op, "record.json") })
	w := ovNew(t)
	st := &qsFSState{kind: "write", at: at + 1, err: errors.New("test: the disk is gone")}
	_, plan, err := w.renew(now, "", "", func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} })
	var stop *ceremony.StoppedError
	if at < 0 || !errors.As(err, &stop) || stop.Step != ceremony.StepRecord {
		t.Fatalf("%v\n%q", err, writes)
	}
	words := w.close(stop.Ceremony, plan, now.Add(time.Minute))
	for _, want := range []string{"left the trust set trust/3-", "/crl-A.pem, digest", "/vouches/openpgp-C-by-A.pgp, digest", "/vouches/x509-C-by-A.pem, digest"} {
		if !strings.Contains(words, want) {
			t.Errorf("no %q in\n%s", want, words)
		}
	}
	w.clean(3)
	done, _, err := w.renew(now.Add(time.Hour), "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if done.TrustSequence != 4 {
		t.Errorf("set %d, want 4: the number 3 is dead", done.TrustSequence)
	}
	w.clean(4)
}

func TestOvAnotherCardOfThree(t *testing.T) {
	w := ovNew(t)
	now := ovAdded.AddDate(0, 10, 0)
	for _, c := range []struct{ with, reason, want string }{
		{"root-9", "", "one of the three root cards of this company: root-1, root-2 or added-c"},
		{"added-c", "", "added-c is not the card of the year, root-1: say why with --reason"},
	} {
		_, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(t, w.b.Dir), Now: cwEnv(now).Now, With: c.with, Reason: c.reason})
		if usage := (*ceremony.UsageError)(nil); !errors.As(err, &usage) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.with, err)
		}
	}
	plan, _ := w.plan(now, "root-2", "the other card is abroad")
	if plan.Plan.Root.Label != "B" || plan.Plan.Renewal.VouchesFor != "C" || plan.Plan.RootReason == "" {
		t.Errorf("%+v %+v", plan.Plan.Root, plan.Plan.Renewal)
	}
}

// A renewal that is due comes before a new root key, and says so (record 0007, rule 9).
func TestOvARenewalComesBeforeANewKey(t *testing.T) {
	b := saBundle(t)
	b.Files["ritueel.yaml"] = []byte(strings.Replace(saSettings, "  - {label: B, card: root-2}\n", ovSettings, 1))
	b.Files["want/cards/added-c.yaml"] = bytes.Replace(b.Files["want/cards/root-1.yaml"], []byte("1234567"), []byte("8800002"), 1)
	b.Write()
	w := &ovW{t: t, b: b}
	plan, found := w.plan(companytest.Born.AddDate(0, 10, 0), "", "")
	if plan.Plan.Renewal.VouchesFor != "" || len(plan.CompanyRenewal) != 3 || plan.Plan.Version != files.FormatVersion {
		t.Errorf("%+v", plan.Plan.Renewal)
	}
	if notes := strings.Join(found.Notes, "\n"); !strings.Contains(notes, "root key C of ritueel.yaml is not made by this apply: the renewal comes first") {
		t.Errorf("the notes: %s", notes)
	}
}
