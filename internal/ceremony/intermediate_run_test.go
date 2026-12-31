//go:build linux || darwin

package ceremony_test

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"os"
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
	"ritueel.id/ritueel/internal/handoff/answer"
	"ritueel.id/ritueel/internal/rootlist"
)

// The tests of the ceremony that signs an intermediate from a request with a proof: the whole way on the simulated cards, after a real birth. The names
// start with ci. The kit of the renewal (cw) opens the cards.

const (
	ciStem = "mesh"
	ciName = "mesh.example.org"
	ciCSR  = "requests/mesh/mesh.csr.pem"
	ciCert = "requests/mesh/mesh.cert.pem"
	ciSaid = "requests/mesh/mesh.result.json"
	ciWant = "want/delegations/mesh.yaml"
)

type ciW struct {
	*cwW
	request *requesttest.Request
	// now is three months after the birth: no renewal is due.
	now time.Time
	// atPIN is called when the card asks for its PIN, which is after the yes, and typed is called when the yes is read.
	atPIN, typed func()
	// atOpen is called with the number of each opening of a card.
	atOpen func(n int)
}

func (w *ciW) open(ctx context.Context, serial uint32, row int, purpose string) (ceremony.RootSignCard, error) {
	if w.atOpen != nil {
		w.atOpen(len(w.opens) + 1)
	}
	return w.cwW.open(ctx, serial, row, purpose)
}

// ciBorn is a company bundle that has a request for an intermediate.
func ciBorn(t *testing.T) *ciW {
	t.Helper()
	w := &ciW{cwW: cwBorn(t), request: requesttest.New(t, ciStem, ciName)}
	w.now = w.born.AddDate(0, 3, 0)
	w.edit("ritueel.yaml", "stores: [piv,", "stores: [software, piv,")
	w.request.Write(t, w.dir, "x509", ciName)
	return w
}

// copied is w on its own copy of the bundle. The cards are the same: no ceremony of these tests changes one.
func (w *ciW) copied(t *testing.T) *ciW {
	t.Helper()
	c, run, ck, cp := *w.cwW, *w.crunW, *w.ckW, *w.cpW
	cp.t, cp.dir = t, t.TempDir()
	ck.cpW, run.ckW, c.crunW = &cp, &ck, &run
	c.touch, c.noTouch = 0, 0
	if err := os.CopyFS(c.dir, os.DirFS(w.dir)); err != nil {
		t.Fatal(err)
	}
	return &ciW{cwW: &c, request: w.request, now: w.now}
}

func (w *ciW) edit(name, old, with string) {
	w.t.Helper()
	path := filepath.Join(w.dir, filepath.FromSlash(name))
	data, err := os.ReadFile(path)
	if err != nil {
		w.t.Fatal(err)
	}
	if !strings.Contains(string(data), old) {
		w.t.Fatalf("%s does not hold %q", name, old)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), old, with, 1)), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *ciW) read(name string) []byte {
	w.t.Helper()
	data, err := os.ReadFile(filepath.Join(w.dir, filepath.FromSlash(name)))
	if err != nil {
		w.t.Fatal(err)
	}
	return data
}

func (w *ciW) all() []string { return append(w.files(), crunNames(w.t, w.dir, "requests")...) }

// PIN is [ceremony.RootSignerPrompts].
func (w *ciW) PIN(ctx context.Context, card, serial string) ([]byte, error) {
	if w.atPIN != nil {
		w.atPIN()
	}
	return w.cwW.PIN(ctx, card, serial)
}

// Read is the terminal of a person who types the first digits of the plan.
type ciTyped struct {
	w    *ciW
	text io.Reader
}

func (r ciTyped) Read(p []byte) (int, error) {
	if r.w.typed != nil {
		r.w.typed()
		r.w.typed = nil
	}
	return r.text.Read(p)
}

func (w *ciW) try(now time.Time) (*ceremony.PlanOut, *ceremony.Found, error) {
	found, err := w.find(now, "", "")
	if err != nil {
		return nil, nil, err
	}
	if !found.SignsIntermediate() {
		return nil, found, errors.New("test: no intermediate is due: " + strings.Join(found.Notes, "; "))
	}
	plan, err := ceremony.MakeCompanyIntermediatePlan(context.Background(), found, ceremony.ChangeInputs{}, cwEnv(now))
	return plan, found, err
}

// run is the run of a plan. typed is the yes of a person at a terminal, and the flag otherwise.
func (w *ciW) runPlan(plan *ceremony.PlanOut, found *ceremony.Found, now time.Time, typed bool, fsys func(fsx.FS) fsx.FS) (*ceremony.Done, error) {
	w.t.Helper()
	w.console.Reset()
	w.stdout.Reset()
	w.touch, w.asked, w.opens = 0, nil, nil
	bundle := pfOpen(w.t, w.dir)
	if fsys != nil {
		bundle = fsys(bundle)
	}
	writer := &fsx.Writer{FS: bundle}
	defer func() { _ = writer.Close() }()
	env := cwEnv(now)
	env.Out = ceremony.NewConsole(&w.console, &w.stdout)
	in := ceremony.RunIn{Writer: writer, Env: env, Plan: plan, Wanted: found.Wanted, BundleDir: w.dir,
		Confirm:        ceremony.Confirm{Flag: true, Digest: plan.SHA256},
		CompanyRenewal: ceremony.CompanyRenewalRunIn{Prompts: w, Open: w.open}}
	if typed {
		in.Confirm = ceremony.Confirm{}
		in.Env.InIsTerminal, in.Env.In = true, ciTyped{w: w, text: strings.NewReader(plan.SHA256[:8] + "\n")}
	}
	return ceremony.Run(context.Background(), in)
}

// sign is a direct apply at the time now.
func (w *ciW) sign(now time.Time, fsys func(fsx.FS) fsx.FS) (*ceremony.Done, error) {
	w.t.Helper()
	plan, found, err := w.try(now)
	if err != nil {
		return nil, err
	}
	return w.runPlan(plan, found, now, false, fsys)
}

func (w *ciW) close(stop *ceremony.StoppedError, now time.Time) error {
	w.t.Helper()
	writer, err := fsx.Open(w.dir)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	w.console.Reset()
	_, err = ceremony.Close(context.Background(), ceremony.CloseIn{
		Writer: writer, Env: ceremony.Env{Now: cwEnv(now).Now, Out: ceremony.NewConsole(&w.console, io.Discard)},
		Ceremony: stop.Ceremony, Reason: "the run stopped", Confirm: ceremony.Confirm{Flag: true, Digest: w.attemptPlan(stop.Ceremony)},
	})
	return err
}

func (w *ciW) record(name string) *files.Record {
	w.t.Helper()
	rec, err := files.ReadRecord(w.read("history/" + name + "/" + files.RecordFile))
	if err != nil {
		w.t.Fatal(err)
	}
	return rec
}

func ciReasons(err error) []string {
	var refusal *ceremony.RefusedError
	if errors.As(err, &refusal) {
		return refusal.Reasons
	}
	return nil
}

func TestCiARootSignsAnIntermediate(t *testing.T) {
	w := ciBorn(t)
	before := w.all()
	plan, found, err := w.try(w.now)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(before, w.all()) {
		t.Error("a plan wrote a file")
	}
	in := plan.Plan.Intermediate
	words := strings.Join(plan.Words(), "\n")
	for _, want := range []string{
		"for the service mesh, from the request requests/mesh", "SHA-256 " + in.Key + ", in the store software", "DNS names that it may sign for: " + ciName,
		"hosts of URIs that it may sign for: every one, because no limit is set for them", "IP ranges that it may sign for: none", "it ends " + in.ValidUntil, "THE KEY OF THIS SERVICE IS IN A FILE", "on the root card root-a, serial 101",
		"signatures: 5, each with one touch", "the CRL of the key A", ciCSR, ciCert, ciSaid, in.Subject,
	} {
		if !strings.Contains(words, want) {
			t.Errorf("the words lack %q", want)
		}
	}
	if t.Failed() {
		t.Log(words)
	}
	done, err := w.runPlan(plan, found, w.now, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if w.touch != 5 || !slices.Equal(w.asked, []string{"101"}) || done.TrustSequence != 2 || done.Records != 2 {
		t.Errorf("%d touches, asked %v, set %d, %d records", w.touch, w.asked, done.TrustSequence, done.Records)
	}
	out := w.console.String()
	for _, want := range []string{"for the intermediate-certificate by the key A", "touch 4 of 5: ", "for the crl by the key A", done.TrustSet + "/crl-A.pem", "give the service mesh its answer, " + ciCert} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	w.clean(2)

	rec := w.record(done.Ceremony)
	if rec.Version != 2 || rec.Confirmation.By != ceremony.ConfirmedFlag || len(rec.Requests) != 1 || rec.Requests[0].Key != in.Key {
		t.Errorf("the record: version %d, %+v, %+v", rec.Version, rec.Confirmation, rec.Requests)
	}
	// the service judges the answer with the trust set as it was published, and OpenSSL takes a leaf inside the names alone
	bundle, crl := w.read(done.TrustSet+"/ca-bundle.pem"), w.read(done.TrustSet+"/crl-A.pem")
	held, err := rootlist.ParseHeld(w.read(done.TrustSet + "/root-list.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := answer.Config{Held: held, CABundle: bundle, Now: func() time.Time { return w.now.Add(time.Hour) }}
	cfg.Validity.MinMonths, cfg.Validity.MaxMonths = 13, 13
	checker, err := answer.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	asked, err := answer.AskedX509(w.request.CSR)
	if err != nil {
		t.Fatal(err)
	}
	ans, err := answer.LoadAnswer(pfOpen(t, w.dir), "requests/mesh", ciStem)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := checker.Check(asked, ans); err != nil || !v.Accepted() {
		t.Errorf("the judge of the service: %+v %v", v, err)
	}
	cert := w.read(ciCert)
	if err := w.request.OpenSSLTakesLeaf(t, "a."+ciName, cert, bundle, crl, w.now.Add(time.Hour)); err != nil {
		t.Errorf("a leaf inside the names: %v", err)
	}
	if err := w.request.OpenSSLTakesLeaf(t, "a.example.net", cert, bundle, crl, w.now.Add(time.Hour)); err == nil {
		t.Error("OpenSSL takes a leaf outside the names")
	}

	// the same request again: there is nothing to do, and the plan is used
	again, err := w.find(w.now.Add(time.Hour), "", "")
	if err != nil || again.SignsIntermediate() || !again.Nothing() {
		t.Errorf("the same request again: %v", err)
	}
	if _, err := w.runPlan(plan, found, w.now.Add(time.Hour), false, nil); err == nil || w.touch != 0 {
		t.Errorf("the plan ran a second time: %v, %d touches", err, w.touch)
	}
	w.clean(2)

	// the renewal of the year after is by the other card, keeps the CRL of the first, and signs none of its own
	// The intermediate is due by then and its service brought no new request (0007 rule 19).
	next := w.now.AddDate(0, 10, 0)
	w.allow = []string{"mesh"}
	renewed, err := w.renew(next, "", "")
	if err != nil {
		t.Fatal(err)
	}
	w.allow = nil
	if w.touch != 3 || string(w.read(renewed.TrustSet+"/crl-A.pem")) != string(crl) || w.record(renewed.Ceremony).Version != files.ExtendedVersion {
		t.Errorf("%d touches in the renewal by B", w.touch)
	}
	w.clean(3)
	// and the next one by the first card signs its CRL again
	renewed, err = w.renew(next.AddDate(0, 10, 0), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if w.touch != 4 || string(w.read(renewed.TrustSet+"/crl-A.pem")) == string(crl) {
		t.Errorf("%d touches in the renewal by A", w.touch)
	}
	w.clean(4)
}

func TestCiThePlanIsTheYes(t *testing.T) {
	base := ciBorn(t)
	other := requesttest.New(t, ciStem, ciName)
	putRequest := func(w *ciW, r *requesttest.Request) {
		for name, data := range r.Files() {
			if err := os.WriteFile(filepath.Join(w.dir, filepath.FromSlash(name)), data, 0o600); err != nil {
				w.t.Fatal(err)
			}
		}
	}
	changes := map[string]func(w *ciW){
		"another request": func(w *ciW) { putRequest(w, other) },
		"a damaged request": func(w *ciW) {
			if err := os.WriteFile(filepath.Join(w.dir, filepath.FromSlash(ciCSR)), []byte("x"), 0o600); err != nil {
				w.t.Fatal(err)
			}
		},
		"no request":       func(w *ciW) { _ = os.RemoveAll(filepath.Join(w.dir, "requests", ciStem)) },
		"wider limits":     func(w *ciW) { w.edit(ciWant, "  - "+ciName+"\n", "  - "+ciName+"\n  - other.example.org\n") },
		"other limits":     func(w *ciW) { w.edit(ciWant, ciName, "other.example.org") },
		"no delegation":    func(w *ciW) { _ = os.Remove(filepath.Join(w.dir, filepath.FromSlash(ciWant))) },
		"another policy":   func(w *ciW) { w.edit("ritueel.yaml", "pin_policy: [once, always]", "pin_policy: [always]") },
		"the store is out": func(w *ciW) { w.edit("ritueel.yaml", "stores: [software, piv,", "stores: [piv,") },
		"another ceremony": func(w *ciW) {
			o := w.copiedInPlace()
			if _, err := o.sign(w.now.Add(time.Minute), nil); err != nil {
				w.t.Fatal(err)
			}
		},
		"a byte of the trust set": func(w *ciW) {
			names, _ := filepath.Glob(filepath.Join(w.dir, "trust", "1-*", "ca-bundle.pem"))
			w.edit(strings.TrimPrefix(filepath.ToSlash(names[0]), filepath.ToSlash(w.dir)+"/"), "-----BEGIN", "\n-----BEGIN")
		},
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

// copiedInPlace is a second program on the same bundle.
func (w *ciW) copiedInPlace() *ciW {
	c := *w.cwW
	run := *w.crunW
	c.crunW = &run
	return &ciW{cwW: &c, request: w.request, now: w.now}
}

func TestCiATypedYesIsVersion2Too(t *testing.T) {
	w := ciBorn(t)
	plan, found, err := w.try(w.now)
	if err != nil {
		t.Fatal(err)
	}
	done, err := w.runPlan(plan, found, w.now, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec := w.record(done.Ceremony); rec.Version != 2 || rec.Confirmation.By != ceremony.ConfirmedTyped {
		t.Errorf("version %d, %+v", rec.Version, rec.Confirmation)
	}
	w.clean(2)

	// a request with a new name for the key that was signed, and one with a new key
	same := requesttest.Of(t, "again", w.request.Key, "again.example.org")
	same.Write(t, w.dir, "x509", "again.example.org")
	_, _, err = w.try(w.now.Add(time.Hour))
	if !slices.Contains(ciReasons(err), ceremony.ReasonRequestRefused) || !strings.Contains(err.Error(), "signed already") {
		t.Errorf("a key that was signed: %v", err)
	}
	requesttest.New(t, "again", "again.example.org").Write(t, w.dir, "x509", "again.example.org")
	second, err := w.sign(w.now.Add(time.Hour), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(w.asked, []string{"202"}) || second.TrustSequence != 3 {
		t.Errorf("asked %v, set %d: the turn is at the other card", w.asked, second.TrustSequence)
	}
	for _, name := range []string{"/crl-A.pem", "/crl-B.pem"} {
		if block, _ := pem.Decode(w.read(second.TrustSet + name)); block == nil {
			t.Errorf("no %s", name)
		}
	}
	w.clean(3)

	// an answered request that changes later is found by the check of the history
	w.edit(ciCSR, "-----BEGIN", "\n-----BEGIN")
	if _, err := w.find(w.now.Add(2*time.Hour), "", ""); err == nil {
		t.Error("a changed request of a completed ceremony is not found")
	}
}

func TestCiWhatIsNotSigned(t *testing.T) {
	base := ciBorn(t)
	for name, x := range map[string]struct {
		change func(w *ciW)
		at     time.Time
		reason string
		text   string
	}{
		"names outside the delegation": {func(w *ciW) { w.edit(ciWant, ciName, "other.example.org") }, base.now, ceremony.ReasonRequestRefused, "is refused"},
		"another validity":             {func(w *ciW) { w.edit("ritueel.yaml", "validity_months: 13", "validity_months: 12") }, base.now, "", "write 13"},
		"a store that the policy has not": {func(w *ciW) { w.edit("ritueel.yaml", "stores: [software, piv,", "stores: [piv,") }, base.now,
			ceremony.ReasonRequestRefused, "is refused"},
		"an answer that stands": {func(w *ciW) {
			if err := os.WriteFile(filepath.Join(w.dir, filepath.FromSlash(ciSaid)), []byte("{}"), 0o600); err != nil {
				w.t.Fatal(err)
			}
		}, base.now, ceremony.ReasonAnswerStands, "take it out of the bundle"},
	} {
		t.Run(name, func(t *testing.T) {
			w := base.copied(t)
			x.change(w)
			_, _, err := w.try(x.at)
			if err == nil || !strings.Contains(err.Error(), x.text) || x.reason != "" && !slices.Contains(ciReasons(err), x.reason) {
				t.Errorf("%v", err)
			}
		})
	}

	// a renewal that is due is said and done by this ceremony
	due := base.born.AddDate(0, 10, 0)
	plan, found, err := base.try(due)
	if err != nil || !strings.Contains(strings.Join(found.Notes, "\n"), "the renewal of the company's root is due too") || !plan.SignsIntermediate() {
		t.Errorf("a renewal is due too: %v", err)
	}
	// after the end of the root list the root signs nothing: the renewal goes first
	w := base.copied(t)
	late := w.born.AddDate(0, 14, 0)
	ended, err := w.find(late, "", "")
	if err != nil || ended.SignsIntermediate() || !ended.RenewsCompany() || !strings.Contains(strings.Join(ended.Notes, "\n"), "the request mesh waits") {
		t.Fatalf("after the end of the list: %v %v", err, ended)
	}
	if _, err := w.renew(late, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := w.sign(late.Add(time.Hour), nil); err != nil {
		t.Errorf("after the renewal: %v", err)
	}
	w.clean(3)
}

func TestCiAStopAtEachTouchIsClosedAndRunAgain(t *testing.T) {
	base := ciBorn(t)
	for n := 1; n <= 5; n++ {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			w := base.copied(t)
			w.noTouch = n
			_, err := w.sign(w.now, nil)
			w.cards["101"].Touch()
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) || stop.Step != ceremony.StepCompanySign || !stop.Attempt {
				t.Fatalf("%v", err)
			}
			for _, want := range []string{"the signature of an intermediate makes no key", strconv.Itoa(n-1) + " of 5 signatures", "no file of a trust set was written", "delete nothing by hand"} {
				if !strings.Contains(stop.Msg, want) {
					t.Errorf("no %q in %s", want, stop.Msg)
				}
			}
			// a second program finds the open attempt, and signs nothing
			if _, _, err := w.try(w.now.Add(time.Minute)); err == nil {
				t.Error("an apply over an open attempt")
			}
			if err := w.close(stop, w.now.Add(2*time.Minute)); err != nil {
				t.Fatal(err)
			}
			if words := w.console.String(); !strings.Contains(words, "the stopped run was a signature of an intermediate") || strings.Contains(words, "files of an answer") {
				t.Errorf("%s", words)
			}
			w.clean(2)
			w.noTouch = 0
			done, err := w.sign(w.now.Add(time.Hour), nil)
			if err != nil {
				t.Fatal(err)
			}
			if w.touch != 5 || done.Records != 3 || done.TrustSequence != 2 {
				t.Errorf("%d touches, %d records, set %d", w.touch, done.Records, done.TrustSequence)
			}
			w.clean(3)
		})
	}
}

// A request that changes while the card signs: the signatures are those of the plan, and no set and no record is written for a request that is not there.
func TestCiARequestThatChangesWhileTheCardSigns(t *testing.T) {
	w := ciBorn(t)
	w.atOpen = func(n int) {
		if n == 5 { // the card was proven with four openings
			w.edit(ciCSR, "-----BEGIN", "\n-----BEGIN")
		}
	}
	_, err := w.sign(w.now, nil)
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || stop.Step != ceremony.StepLookAgain || !strings.Contains(stop.Msg, "the request changed since the yes") ||
		!strings.Contains(stop.Msg, "no file of a trust set was written") {
		t.Fatalf("%v", err)
	}
	if err := w.close(stop, w.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	w.clean(2)
}

// Every write of a run fails once. Whatever stands then, close settles it, an answer that no record lists is named and refused until it is taken out, and
// the next apply signs.
func TestCiEveryWriteThatFailsIsLeftForTheNextRun(t *testing.T) {
	base := ciBorn(t)
	gone := errors.New("test: the disk is gone")
	dry := &qsFSState{kind: "write", err: gone}
	if _, err := base.copied(t).sign(base.now, func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }); err != nil {
		t.Fatal(err)
	}
	var writes []string
	for _, op := range dry.ops() {
		if strings.HasPrefix(op, "write ") {
			writes = append(writes, op)
		}
	}
	answers := 0
	for i, op := range writes {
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
				folder := filepath.Join(w.dir, "history", stop.Ceremony)
				if _, err := os.Stat(filepath.Join(folder, files.RecordFile)); err == nil {
					w.clean(2)
					return
				}
				if _, err := os.Stat(filepath.Join(folder, files.AttemptFile)); err == nil {
					var left []string
					for _, name := range []string{ciCert, ciSaid} {
						if _, err := os.Stat(filepath.Join(w.dir, filepath.FromSlash(name))); err == nil {
							left = append(left, name)
						}
					}
					if err := w.close(stop, w.now.Add(time.Minute)); err != nil {
						t.Fatalf("%s: close: %v", op, err)
					}
					records++
					w.clean(records)
					words := w.console.String()
					for _, name := range left {
						answers++
						if !strings.Contains(stop.Msg, name) || !strings.Contains(words, "  "+name+", digest ") || !strings.Contains(words, "take "+name+" out of the bundle") {
							t.Errorf("%s: %s is not named in\n%s\n%s", op, name, stop.Msg, words)
						}
					}
					if len(left) > 0 {
						if _, _, err := w.try(w.now.Add(time.Hour)); !slices.Contains(ciReasons(err), ceremony.ReasonAnswerStands) {
							t.Errorf("%s: an answer stands: %v", op, err)
						}
					}
					for _, name := range left {
						if err := os.Remove(filepath.Join(w.dir, filepath.FromSlash(name))); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			done, err := w.sign(w.now.Add(time.Hour), nil)
			if err != nil {
				t.Fatalf("%s, then %v, then %v", op, stop, err)
			}
			if done.Records != records+1 {
				t.Errorf("%s: %d records, want %d", op, done.Records, records+1)
			}
			w.clean(records + 1)
		})
	}
	if answers < 3 {
		t.Errorf("the sweep left %d files of an answer", answers)
	}
}
