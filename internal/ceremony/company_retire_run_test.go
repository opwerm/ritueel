//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keyend"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootlist"
)

// The tests of the end of a root key of a company, as apply finds, plans and runs it (record 0007, rules 3, 5, 8, 9 and 12).
// The names start with ke. The kit is that of the overlap (ov): the key C was added to replace A until 30 June 2027.

// keOver is the first moment after the last day of A, and keAt a morning after it. No renewal is due then.
var (
	keOver = time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)
	keAt   = keOver.Add(10 * time.Hour)
)

const (
	keA = "label: A, card: root-1"
	keB = "label: B, card: root-2"
	keC = `label: C, card: added-c, replaces: A, overlap_until: "2027-06-30"`
)

type keW struct {
	*ovW
	// away are the keys whose card is not there. swaps are the cards that were asked for, and swap answers.
	away  map[string]bool
	swaps []string
	swap  func(label string) error
	// typed is called when the person reads the plan, before the yes. Without it the yes is the flag.
	typed func()
}

func keNew(t *testing.T) *keW {
	t.Helper()
	return &keW{ovW: ovNew(t), away: map[string]bool{}}
}

func (w *keW) wants(entries ...string) {
	w.t.Helper()
	w.b.Files["ritueel.yaml"] = apKeys(entries...)
	cbWrite(w.t, w.b.Dir, "ritueel.yaml", string(apKeys(entries...)))
}

func (w *keW) find(now time.Time) (*ceremony.Found, error) {
	w.t.Helper()
	return ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(w.t, w.b.Dir), Now: cwEnv(now).Now})
}

// notes are the words of a bundle that has nothing to do at the time now.
func (w *keW) notes(now time.Time) string {
	w.t.Helper()
	found, err := w.find(now)
	if err != nil {
		w.t.Fatal(err)
	}
	if !found.Nothing() {
		w.t.Fatalf("something is planned: %+v", found.Applies)
	}
	return strings.Join(found.Notes, "\n")
}

func (w *keW) due(now time.Time) (*ceremony.PlanOut, *ceremony.Found) {
	w.t.Helper()
	found, err := w.find(now)
	if err != nil {
		w.t.Fatal(err)
	}
	if !found.RetiresCompanyKey() {
		w.t.Fatalf("no root key ends: %+v %v", found.Applies, found.Notes)
	}
	plan, err := ceremony.MakeCompanyRetirePlan(found, cwEnv(now))
	if err != nil {
		w.t.Fatal(err)
	}
	return plan, found
}

func (w *keW) openCard(ctx context.Context, serial uint32, row int, purpose string) (ceremony.RootSignCard, error) {
	for label, c := range ovCards {
		if c[1] == fmt.Sprint(serial) && w.away[label] {
			return nil, rootcard.ErrNoCard
		}
	}
	return w.open(ctx, serial, row, purpose)
}

// run is a direct apply of the plan; fsys is in the place of the bundle when it is not nil.
func (w *keW) run(plan *ceremony.PlanOut, found *ceremony.Found, now time.Time, fsys func(fsx.FS) fsx.FS) (*ceremony.Done, error) {
	w.t.Helper()
	w.console.Reset()
	w.touch, w.opens, w.swaps = 0, nil, nil
	bundle := pfOpen(w.t, w.b.Dir)
	if fsys != nil {
		bundle = fsys(bundle)
	}
	writer := &fsx.Writer{FS: bundle}
	w.t.Cleanup(func() { _ = writer.Close() })
	env := cwEnv(now)
	env.Out = ceremony.NewConsole(&w.console, &w.stdout)
	in := ceremony.RunIn{Writer: writer, Env: env, Plan: plan, Wanted: found.Wanted, BundleDir: w.b.Dir,
		Confirm:       ceremony.Confirm{Flag: true, Digest: plan.SHA256},
		CompanyRetire: ceremony.CompanyRetireRunIn{Prompts: w, Open: w.openCard}}
	if w.swap != nil {
		in.CompanyRetire.Swap = func(_ context.Context, ask ceremony.CompanySwap) error {
			w.swaps = append(w.swaps, ask.Card)
			for label, c := range ovCards {
				if c[0] == ask.Card {
					return w.swap(label)
				}
			}
			return errors.New("test: no such card")
		}
	}
	if w.typed != nil {
		in.Confirm = ceremony.Confirm{}
		in.Env.InIsTerminal, in.Env.In = true, &keTyped{does: w.typed, text: strings.NewReader(plan.SHA256[:8] + "\n")}
	}
	return ceremony.Run(context.Background(), in)
}

// keTyped is a person who does something and then types the yes.
type keTyped struct {
	does func()
	text io.Reader
}

func (r *keTyped) Read(p []byte) (int, error) {
	if r.does != nil {
		r.does()
		r.does = nil
	}
	return r.text.Read(p)
}

func (w *keW) retire(now time.Time) (*ceremony.Done, *ceremony.PlanOut) {
	w.t.Helper()
	plan, found := w.due(now)
	done, err := w.run(plan, found, now, nil)
	if err != nil {
		w.t.Fatalf("%v\n%s", err, w.console.String())
	}
	return done, plan
}

// host asks a host that holds the list of the set held about the list of the set given.
func (w *keW) host(held, given string, at time.Time) rootlist.Verdict {
	w.t.Helper()
	h, err := rootlist.ParseHeld(w.read(held + "/root-list.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	return rootlist.Verify(rootlist.Signed{JSON: w.read(given + "/root-list.json"), JWS: w.read(given + "/root-list.jws")}, rootlist.HeldTrust(h), at)
}

func (w *keW) read(name string) []byte {
	w.t.Helper()
	fsys := pfOpen(w.t, w.b.Dir)
	data, err := fsx.ReadFile(fsys, name)
	if err != nil {
		w.t.Fatal(err)
	}
	return data
}

func (w *keW) sets() []string {
	var out []string
	for _, p := range crunNames(w.t, w.b.Dir, "trust") {
		if set, ok := strings.CutSuffix(p, "/root-list.json"); ok {
			out = append(out, set)
		}
	}
	slices.Sort(out)
	return out
}

func keLabels(t *testing.T, data []byte) string {
	t.Helper()
	list, err := rootlist.ParseList(data)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range list.Roots {
		out = append(out, r.Label)
	}
	return strings.Join(out, " ")
}

// The whole of it: the clock before the day, the plan, the run, and what stands after it.
func TestKeTheEndOfAReplacedKey(t *testing.T) {
	w := keNew(t)
	for _, early := range []time.Time{keOver.AddDate(0, -1, 0), keOver.Add(-24 * time.Hour), keOver.Add(-time.Second)} {
		if notes := w.notes(early); strings.Contains(notes, "root key A") {
			t.Errorf("at %s: %s", early, notes)
		}
	}
	if found, err := w.find(keOver); err != nil || !found.RetiresCompanyKey() {
		t.Fatalf("A does not end when its day is over: %v", err)
	}

	before := crunNames(t, w.b.Dir, ".")
	held := w.sets()[1]
	plan, found := w.due(keAt)
	if !slices.Equal(before, crunNames(t, w.b.Dir, ".")) {
		t.Error("a plan wrote a file")
	}
	r := plan.Plan.CompanyRetire
	if plan.Plan.Version != files.ExtendedVersion || r.Label != "A" || r.ReplacedBy != "C" || r.OverlapUntil != "2027-06-30" || r.RetireOn != "" || len(r.Signers) != 3 ||
		len(r.Carried) != 0 || !slices.Equal(plan.Applies, []ceremony.Change{{Change: "retire-company-key", Object: "A"}}) {
		t.Errorf("the plan: %+v", r)
	}
	saSays(t, strings.Join(plan.Words(), "\n"), "needs 3 root cards, one after the other: root-1 (key A), root-2 (key B), added-c (key C)",
		"ENDS THE ROOT KEY A of the company's root, for ever", "the root keys that stay: B and C", "the key C was made to replace it, until 2027-06-30",
		"nothing that this bundle knows of depends on this key", "CHECK BEFORE YOU SAY YES", "which machines still trust only the certificate of root key A",
		"no removal authorisation is used", "nothing on a card changes")

	done, err := w.run(plan, found, keAt, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	if w.touch != int(plan.Touches) || done.TrustSequence != 3 || done.Records != 3 || strings.Count(w.console.String(), "\ntouch ") != w.touch {
		t.Errorf("%d touches of %d, %+v", w.touch, plan.Touches, done)
	}
	saSays(t, w.console.String(), "root key A ended", "publish from "+done.TrustSet, "ritueel verify root-list",
		"Keep this root list published. A host that is behind takes it first.")
	w.clean(3)
	if got := keLabels(t, w.read(done.TrustSet+"/root-list.json")); got != "B C" {
		t.Errorf("the list holds %s", got)
	}
	for _, name := range []string{"ca-bundle.pem", "keyring.gpg"} {
		if n := bytes.Count(w.read(done.TrustSet+"/"+name), []byte("-----BEGIN CERTIFICATE-----")); name == "ca-bundle.pem" && n != 2 {
			t.Errorf("%s holds %d certificates", name, n)
		}
	}
	if got := ovExtras(w.ovW, done.TrustSet); len(got) != 0 {
		t.Errorf("the vouches of a key that ended stay: %q", got)
	}
	if crunNames(t, w.b.Dir, "."); slices.ContainsFunc(crunNames(t, w.b.Dir, "."), func(p string) bool { return strings.HasSuffix(p, ".removal.jws") }) {
		t.Error("a removal authorisation stands in the bundle")
	}
	// a host that holds the list with the three keys takes the new one, and one that has the new list refuses the old one
	if v := w.host(held, done.TrustSet, keAt); !v.Accepted {
		t.Errorf("a host refuses the list: check %d, %s", v.Check, v.Reason)
	}
	if v := w.host(done.TrustSet, held, keAt); v.Accepted {
		t.Error("a host goes back to the list with the key that ended")
	}

	// nothing more is due, with the old entries and without them, and the label never returns
	after := keAt.Add(time.Hour)
	for _, entries := range [][]string{{keA, keB, keC}, {keB, "label: C, card: added-c"}} {
		w.wants(entries...)
		if notes := w.notes(after); strings.Contains(notes, "root key A") {
			t.Errorf("%q: %s", entries, notes)
		}
	}
	w.wants(keB, "label: C, card: added-c", "label: A, card: added-c2")
	cbWrite(t, w.b.Dir, "want/cards/added-c2.yaml", strings.Replace(string(w.b.Files["want/cards/root-1.yaml"]), "1234567", "8800003", 1))
	if _, err := w.find(after); !slices.Contains(ciReasons(err), ceremony.ReasonRootReturns) {
		t.Errorf("the label A again: %v", err)
	}

	// the root is renewed as before by a key that stays, with no vouch for C, whose overlap is over
	w.wants(keB, "label: C, card: added-c")
	renewed, renewal, err := w.renew(keAt.AddDate(0, 10, 0), "", "", nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	if renewal.Plan.Root.Label != "B" || renewal.Plan.Renewal.VouchesFor != "" || keLabels(t, w.read(renewed.TrustSet+"/root-list.json")) != "B C" {
		t.Errorf("the renewal: %+v", renewal.Plan.Renewal)
	}
	w.clean(4)
}

// A certificate root ends a key as any other: the plan and the record say what root it is, and nothing of a GPG key is asked
// for or written.
func TestKeTheEndInACertificateRoot(t *testing.T) {
	b := companytest.New(t)
	b.CertificateOnly = true
	card := func(serial string) []byte {
		return []byte("version: 1\nserial: \"" + serial + "\"\nkind: rehearsal\napplications: [piv]\nother_rows: [2]\n")
	}
	settings := strings.Replace(saSettings, "release_address: release@example.com\n", "certificate_only: true\n", 1)
	maps.Copy(b.Files, map[string][]byte{
		"ritueel.yaml":           []byte(settings),
		"want/roots/x509.yaml":   []byte("version: 1\nkind: x509\ntest: true\n"),
		"want/cards/root-1.yaml": card("1234567"),
		"want/cards/root-2.yaml": card("7654321"),
	})
	b.Birth("A", "B")
	b.Add("C", "A", companytest.Addition{Replaces: "A", Until: "2027-06-30"})
	b.Files["ritueel.yaml"] = []byte(strings.Replace(settings, "  - {label: B, card: root-2}\n", ovSettings, 1))
	b.Files["want/cards/added-c.yaml"] = card("8800002")
	b.Write()
	w := &keW{ovW: &ovW{t: t, b: b}, away: map[string]bool{}}

	done, plan := w.retire(keAt)
	r := plan.Plan.CompanyRetire
	if !r.CertificateOnly || r.ReleaseAddress != "" || slices.ContainsFunc(r.Signers, func(s files.CompanyRetireSigner) bool { return s.OpenPGP != "" }) {
		t.Errorf("the plan: %+v", r)
	}
	words := strings.Join(plan.Words(), "\n")
	saSays(t, words, "a certificate root only")
	if strings.Contains(words, "fingerprint") || strings.Contains(w.console.String(), "keyring") {
		t.Errorf("a GPG key is named: %s\n%s", words, w.console.String())
	}
	if rec, err := files.ReadRecord(w.read(done.RecordPath)); err != nil || !rec.CertificateOnly || rec.Version != files.ExtendedVersion {
		t.Errorf("the record: %+v %v", rec, err)
	}
	if names := crunNames(t, b.Dir, done.TrustSet); slices.ContainsFunc(names, func(p string) bool { return strings.HasSuffix(p, "keyring.gpg") }) ||
		keLabels(t, w.read(done.TrustSet+"/root-list.json")) != "B C" {
		t.Errorf("the trust set: %q", names)
	}
	w.clean(3)
	if v := w.host(w.sets()[1], done.TrustSet, keAt); !v.Accepted {
		t.Errorf("a host refuses the list: check %d, %s", v.Check, v.Reason)
	}
}

// The renewal of the overlap leaves CRLs and vouches between the keys that stay: the end signs the CRLs anew and keeps the
// vouches that still count.
func TestKeTheEndAfterARenewalOfTheOverlap(t *testing.T) {
	w := keNew(t)
	w.wants(keA, keB, strings.Replace(keC, "2027-06-30", "2028-12-31", 1))
	now := ovAdded.AddDate(0, 10, 0)
	if _, _, err := w.renew(now, "root-2", "the other card is abroad", nil); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2029, 1, 1, 9, 0, 0, 0, time.UTC)
	if found, err := w.find(at); err != nil || !found.RenewsCompany() || !strings.Contains(strings.Join(found.Notes, "\n"), "root key A, whose day 2028-12-31 is over, does not end by this apply: the renewal comes first") {
		t.Fatalf("a renewal that is due does not come first: %v", err)
	}
	if _, _, err := w.renew(now.AddDate(0, 10, 0), "root-2", "the other card is abroad", nil); err != nil {
		t.Fatal(err)
	}
	done, plan := w.retire(at)
	if got, want := ovExtras(w.ovW, done.TrustSet), []string{"crl-B.pem", "vouches/openpgp-C-by-B.pgp", "vouches/x509-C-by-B.pem"}; !slices.Equal(got, want) {
		t.Errorf("the set holds %q, want %q", got, want)
	}
	if plan.Plan.CompanyRetire.OverlapUntil != "2028-12-31" || !slices.Equal(plan.Plan.CompanyRetire.CRLLabels(), []string{"B"}) || w.touch != 4 {
		t.Errorf("%d touches, %+v", w.touch, plan.Plan.CompanyRetire)
	}
	w.clean(5)
}

// A stop at each touch and at each file leaves the key as it was: close settles it, and apply ends the key after that.
func TestKeAStopIsClosedAndRunAgain(t *testing.T) {
	type stop struct {
		touch int
		part  string
		step  string
		// set says that close lists the trust set, whose number is then dead
		set bool
	}
	stops := []stop{{part: "attempt.json", step: ceremony.StepAttempt}, {part: "signatures.jsonl", step: ceremony.StepAttempt}, {part: "trust/", step: ceremony.StepArtifacts},
		{part: "transcript.txt", step: ceremony.StepTranscript, set: true}, {part: "record.json", step: ceremony.StepRecord, set: true}}
	for n := range 3 {
		stops = append(stops, stop{touch: n + 1, step: ceremony.StepCompanySign})
	}
	for _, x := range stops {
		t.Run(fmt.Sprintf("%s%d", strings.Trim(x.part, "/"), x.touch), func(t *testing.T) {
			w := keNew(t)
			var fsys func(fsx.FS) fsx.FS
			var fail *qsFSState
			if w.noTouch = x.touch; x.part != "" {
				fail = azFault(x.part)
				fsys = func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: fail} }
			}
			plan, found := w.due(keAt)
			_, err := w.run(plan, found, keAt, fsys)
			var stopped *ceremony.StoppedError
			if !errors.As(err, &stopped) || stopped.Step != x.step {
				t.Fatalf("%v", err)
			}
			saSays(t, stopped.Msg, "the root key A did not end: it is as active as before", "nothing on a card changed", "nothing is published")
			later := keAt.Add(time.Hour)
			if stopped.Attempt {
				if _, err := w.find(later); !slices.Contains(ciReasons(err), ceremony.ReasonUnfinishedCeremony) {
					t.Errorf("apply goes on beside an open attempt: %v", err)
				}
				words := w.close(stopped.Ceremony, plan, later)
				saSays(t, words, "the stopped run was the end of the root key A: it made no key, and nothing on a card changed",
					"the root key A did not end: it is as active as before", "to try again, run ritueel apply again in this bundle: it makes a new plan")
				if strings.Contains(words, "the closing record lists its files") != x.set {
					t.Errorf("a set that stands: %s", words)
				}
				w.clean(3)
			}
			w.noTouch = 0
			done, _ := w.retire(later.Add(time.Hour))
			if want := map[bool]int64{false: 3, true: 4}[x.set]; done.TrustSequence != want || w.touch != 3 {
				t.Errorf("set %d, want %d, %d touches", done.TrustSequence, want, w.touch)
			}
			if stopped.Attempt {
				w.clean(4)
			} else {
				w.clean(3)
			}
		})
	}
}

// Every active key signs, the one that ends too. A card that is away is asked for, and one that does not come stops the run
// before anything is written.
func TestKeEveryCardIsNeeded(t *testing.T) {
	for _, label := range []string{"A", "B", "C"} {
		w := keNew(t)
		before := crunNames(t, w.b.Dir, ".")
		w.away[label] = true
		plan, found := w.due(keAt)
		_, err := w.run(plan, found, keAt, nil)
		if !slices.Equal(ciReasons(err), []string{ceremony.ReasonRootAbsent}) || !strings.Contains(err.Error(), "revoke its key with ritueel revoke") ||
			!strings.Contains(err.Error(), "nothing was written") {
			t.Errorf("%s is away: %v", label, err)
		}
		w.swap = func(string) error { return nil } // the person says that it is in, and it is not
		if _, err = w.run(plan, found, keAt, nil); !slices.Equal(ciReasons(err), []string{ceremony.ReasonRootAbsent}) || len(w.swaps) == 0 {
			t.Errorf("%s does not come: %v", label, err)
		}
		if w.touch != 0 || !slices.Equal(before, crunNames(t, w.b.Dir, ".")) {
			t.Errorf("%s is away: %d touches, or a file was written", label, w.touch)
		}
	}
	// one port: each card is put in when it is asked for
	w := keNew(t)
	only := func(label string) { w.away = map[string]bool{"A": label != "A", "B": label != "B", "C": label != "C"} }
	only("A")
	w.swap = func(label string) error { only(label); return nil }
	w.retire(keAt)
	if want := []string{"root-2", "added-c", "root-2", "root-1", "root-2", "added-c"}; !slices.Equal(w.swaps, want) {
		t.Errorf("the swaps %q, want %q", w.swaps, want)
	}
	w.clean(3)
}

// declares declares a delegation of the type, as a wanted file.
func (w *keW) declares(q *requesttest.Request, name string) {
	path, data := q.Delegation("x509", name)
	cbWrite(w.t, w.b.Dir, path, string(data))
	w.b.Files[path] = data
}

// What still depends on the key holds it: apply says what is missing, plans no end and still renews. The end comes when a
// certificate of another key over the same key is valid for 30 more days.
func TestKeWhatStillDependsHoldsTheKey(t *testing.T) {
	const day = 24 * time.Hour
	w := keNew(t)
	settings := strings.Replace(string(apKeys(keA, keB, keC)), "stores: [piv]", "stores: [software, piv]", 1)
	w.b.Files["ritueel.yaml"] = []byte(settings)
	w.b.Write()
	q := requesttest.New(t, "mesh", "mesh.example.org")
	w.declares(q, "mesh.example.org")
	held := func(at time.Time, want ...string) {
		t.Helper()
		notes := w.notes(at)
		saSays(t, notes, append([]string{"root key A stays for now: its day 2027-06-30 is over", "still-needed: delegations/mesh (x509-intermediate)"}, want...)...)
	}
	held(keAt, "depends on A alone", "Bring a new request over the same key")

	// A signs it: its own certificate does not carry the service after the end
	w.b.Renew("A", companytest.Renewal{After: 20 * day, Request: q, Names: []string{"mesh.example.org"}})
	held(keAt, "depends on A alone")

	// B signs for the same key, and the certificate ends 13 months after that
	second := *q
	second.Stem = "mesh-2"
	signed := w.b.Renew("B", companytest.Renewal{After: 20 * day, Request: &second, Names: []string{"mesh.example.org"}, Delegation: "mesh", Reason: "the card of A is away"})
	plan, _ := w.due(keAt)
	x := plan.Plan.CompanyRetire.Carried
	if len(x) != 1 || x[0].Object != "delegations/mesh" || x[0].Type != "x509-intermediate" || x[0].By != "B" {
		t.Fatalf("carried: %+v", x)
	}
	saSays(t, strings.Join(plan.Words(), "\n"), "delegations/mesh (x509-intermediate) goes on without it: the key B carries it until "+x[0].Until)
	until, err := time.Parse(time.RFC3339, x[0].Until)
	if err != nil || signed.Record == nil {
		t.Fatal(err)
	}

	// 29 days before that end it is too late. A renewal is due by then, and what holds a key does not hold it.
	found, err := w.find(until.Add(-29 * day))
	if err != nil || !found.RenewsCompany() {
		t.Fatalf("no renewal: %v", err)
	}
	saSays(t, strings.Join(found.Notes, "\n"), "root key A stays for now", "is not valid for 30 more days")

	// a type that this version cannot judge holds the key as well
	cbWrite(t, w.b.Dir, "want/roots/ssh.yaml", "version: 1\nkind: ssh-ca\ntest: true\n")
	if _, err := w.find(keAt); err == nil {
		t.Error("a company with a root of another kind is taken")
	}
}

// The person changes a wanted file while the plan is on the screen: the plan is judged again after the yes.
func TestKeThePlanIsJudgedAgainAfterTheYes(t *testing.T) {
	for name, change := range map[string]func(w *keW){
		"a new delegation": func(w *keW) { w.declares(requesttest.New(t, "mesh", "mesh.example.org"), "mesh.example.org") },
		"a later day":      func(w *keW) { w.wants(keA, keB, strings.Replace(keC, "2027-06-30", "2027-08-31", 1)) },
		"another reason":   func(w *keW) { w.wants(keA+`, retire_on: "2027-05-31", retire_reason: the card is worn`, keB, keC) },
	} {
		w := keNew(t)
		plan, found := w.due(keAt)
		var before []string
		w.typed = func() {
			change(w)
			before = crunNames(t, w.b.Dir, ".")
		}
		_, err := w.run(plan, found, keAt, nil)
		if !slices.Equal(ciReasons(err), []string{ceremony.ReasonPlanStale}) || w.touch != 0 || !slices.Equal(before, crunNames(t, w.b.Dir, ".")) {
			t.Errorf("%s: %v, %d touches", name, err, w.touch)
		}
	}
}

// The person may move the day, with a reason, and may make the set smaller. A key that is alone never ends.
func TestKeTheDayThatThePersonWrote(t *testing.T) {
	w := keNew(t)
	w.wants(keA+`, retire_on: "2027-04-30", retire_reason: the card is worn`, keB, keC)
	at := time.Date(2027, 5, 1, 8, 0, 0, 0, time.UTC)
	_ = w.notes(at.Add(-9 * time.Hour))
	plan, _ := w.due(at)
	if r := plan.Plan.CompanyRetire; r.RetireOn != "2027-04-30" || r.RetireReason != "the card is worn" || r.ReplacedBy != "C" || r.OverlapUntil != "2027-06-30" {
		t.Errorf("%+v", r)
	}
	saSays(t, strings.Join(plan.Words(), "\n"), "you wrote 2027-04-30 as the day of its end; the reason, which is recorded: the card is worn")

	// two keys whose day is the same end one after the other, and the last one stays
	const both = `, retire_on: "2027-04-30", retire_reason: fewer cards`
	w.wants(keA+both, keB+both, keC+both)
	first, found := w.due(at)
	if first.Plan.CompanyRetire.Label != "A" || !strings.Contains(strings.Join(found.Notes, "\n"), "root key B, whose day 2027-04-30 is over too, does not end by this apply: a root key ends alone") {
		t.Fatalf("%+v %q", first.Plan.CompanyRetire, found.Notes)
	}
	if _, err := w.run(first, found, at, nil); err != nil {
		t.Fatal(err)
	}
	done, second := w.retire(at.Add(time.Hour))
	if r := second.Plan.CompanyRetire; r.Label != "B" || r.ReplacedBy != "" || keLabels(t, w.read(done.TrustSet+"/root-list.json")) != "C" {
		t.Errorf("%+v", r)
	}
	saSays(t, strings.Join(second.Words(), "\n"), "no other key takes its place: the company has one root key less after this")
	w.clean(4)
	saSays(t, w.notes(at.Add(2*time.Hour)), "root key C stays for now", "last-root: No other active root key can sign when C ends. Add a new root key first. The last one never ends.")

	// a key that ended is not revoked any more
	writer, err := fsx.Open(w.b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	env := cwEnv(at.Add(2 * time.Hour))
	env.Out = ceremony.NewConsole(io.Discard, io.Discard)
	env.In, env.InIsTerminal = strings.NewReader("\n"), true
	_, err = ceremony.RevokeCompany(context.Background(), ceremony.CompanyRevokeIn{Writer: writer, Env: env, Label: "A", Reason: openpgp.Superseded,
		Prompts: w, Open: w.openCard, Revocation: []byte("x"), Removal: []byte("x")})
	if err == nil || !strings.Contains(err.Error(), "key A ended in good order in the ceremony history/"+first.Name) {
		t.Errorf("the revoke of a key that ended: %v", err)
	}
}

// replaces and overlap_until of a key that is made are those of its making, or a later day. Another thing there holds the end
// of the key and the adding of a key, and nothing else: a renewal that is due goes on.
func TestKeReplacesOfAMadeKeyIsThatOfItsMaking(t *testing.T) {
	early := keOver.Add(-time.Second)
	for name, c := range map[string]struct {
		entries []string
		want    string
		code    string
	}{
		"another key":    {[]string{keA, keB, strings.Replace(keC, "replaces: A", "replaces: B", 1)}, "Root key C was not made to replace B", keyend.TargetRequired},
		"no replaces":    {[]string{keA, keB, "label: C, card: added-c"}, "Root key C was made to replace A until 2027-06-30, and its entry in ritueel.yaml does not say so any more.", keyend.TargetRequired},
		"an earlier day": {[]string{keA, keB, strings.Replace(keC, "2027-06-30", "2027-06-29", 1)}, "overlap_until of root key C is 2027-06-29, and the ceremony that made it recorded 2027-06-30.", keyend.OverlapOpen},
		"a birth key":    {[]string{keA, keB + `, replaces: A, overlap_until: "2027-06-30"`, "label: C, card: added-c"}, "Root key B was not made to replace A", keyend.TargetRequired},
	} {
		t.Run(name, func(t *testing.T) {
			w := keNew(t)
			w.wants(c.entries...)
			saSays(t, w.notes(early), "root_keys of ritueel.yaml: ", c.want, "no root key is added; a renewal and a request go on.")
			saSays(t, w.notes(keAt), "root key A stays for now: its day 2027-06-30 is over", "  "+c.code+": ", c.want)

			// status and the calendar read the same
			found, err := w.find(early)
			if err != nil {
				t.Fatal(err)
			}
			ends, err := ceremony.CompanyKeyEnds(pfOpen(t, w.b.Dir), found.Settings, found.State, early)
			if err != nil {
				t.Fatal(err)
			}
			if len(ends) == 0 || ends[0].Label != "A" || ends[0].Day.Format(time.DateOnly) != "2027-06-30" || len(ends[0].Obstacles) == 0 ||
				!slices.ContainsFunc(ends, func(e ceremony.CompanyKeyEnd) bool {
					return slices.ContainsFunc(e.Obstacles, func(o keyend.Obstacle) bool { return o.Code == c.code && strings.Contains(o.Why, c.want) })
				}) {
				t.Errorf("the ends: %+v", ends)
			}

			// the renewal that is due goes on, with a note
			due := ovAdded.AddDate(0, 10, 0)
			if found, err = w.find(due); err != nil || !found.RenewsCompany() {
				t.Fatalf("no renewal: %v", err)
			}
			saSays(t, strings.Join(found.Notes, "\n"), c.want)
			if _, _, err := w.renew(due, "", "", nil); err != nil {
				t.Fatal(err)
			}
			w.clean(3)
		})
	}
	// a new root key waits until the entries say what the history holds
	b := apNew(t)
	b.Files["ritueel.yaml"] = apKeys(apA, apB+`, replaces: A, overlap_until: "2027-06-30"`, apC)
	if _, _, err := apFind(t, b, saAt, "", ""); err == nil || !strings.Contains(err.Error(), "the new root key C is not added yet. Root key B was not made to replace A") {
		t.Errorf("a new root key: %v", err)
	}
	// a label that this company never had holds nothing but the adding
	w := &keW{ovW: &ovW{t: t, b: saBundle(t)}, away: map[string]bool{}}
	w.wants(keA+`, retire_on: "2027-04-30", retire_reason: one card is enough`, keB+`, replaces: X, overlap_until: "2027-06-30"`)
	saSays(t, w.notes(time.Date(2027, 4, 30, 8, 0, 0, 0, time.UTC)), "Root key B names X in replaces, and this company never had a root key X.",
		"While this is so, no root key is added; a renewal and a request go on.")
	if plan, _ := w.due(time.Date(2027, 5, 1, 8, 0, 0, 0, time.UTC)); plan.Plan.CompanyRetire.Label != "A" {
		t.Errorf("%+v", plan.Plan.CompanyRetire)
	}
	// a later day is the person's word
	w = keNew(t)
	w.wants(keA, keB, strings.Replace(keC, "2027-06-30", "2027-07-31", 1))
	_ = w.notes(keAt)
	if plan, _ := w.due(keAt.AddDate(0, 1, 0)); plan.Plan.CompanyRetire.OverlapUntil != "2027-07-31" {
		t.Errorf("%+v", plan.Plan.CompanyRetire)
	}
}

// --with, --reason and --allow-missing belong to a renewal, and are refused for the end of a key.
func TestKeTheOptionsOfARenewalAreRefused(t *testing.T) {
	w := keNew(t)
	for name, in := range map[string]ceremony.FindInput{
		"with":    {With: "root-2", Reason: "the other card is away"},
		"reason":  {Reason: "x"},
		"without": {WithoutRequest: []string{"mesh"}},
	} {
		in.FS, in.Now = pfOpen(t, w.b.Dir), cwEnv(keAt).Now
		_, err := ceremony.Find(context.Background(), in)
		if usage := (*ceremony.UsageError)(nil); !errors.As(err, &usage) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestKeTheReaderRefusesAChangedPlan(t *testing.T) {
	w := keNew(t)
	p, _ := w.due(keAt)
	end := func(m map[string]any) map[string]any { return m["company_retire"].(map[string]any) }
	first := func(m map[string]any, list string) map[string]any { return m[list].([]any)[0].(map[string]any) }
	for name, change := range map[string]func(m map[string]any){
		"version":            func(m map[string]any) { m["version"] = 1 },
		"command":            func(m map[string]any) { m["command"] = "close" },
		"ceremony":           func(m map[string]any) { m["ceremony"] = "20270101T000000Z-apply" },
		"made_at":            func(m map[string]any) { m["made_at"] = "2027-01-01T00:00:00Z" },
		"no ritueel":         func(m map[string]any) { delete(m, "ritueel") },
		"a new member":       func(m map[string]any) { m["note"] = "x" },
		"a root":             func(m map[string]any) { m["root"] = map[string]any{"label": "A"} },
		"wanted":             func(m map[string]any) { m["wanted"] = m["wanted"].([]any)[1:] },
		"applies":            func(m map[string]any) { first(m, "applies")["object"] = "B" },
		"last_record_sha256": func(m map[string]any) { m["last_record_sha256"] = "x" },
		"trust_sequence":     func(m map[string]any) { m["trust_sequence"] = 4 },
		"signatures":         func(m map[string]any) { m["signatures"] = m["signatures"].([]any)[1:] },
		"touches":            func(m map[string]any) { m["touches"] = 1 },
		"label":              func(m map[string]any) { end(m)["label"] = "D" },
		"list_ends":          func(m map[string]any) { end(m)["list_ends"] = "2030-01-01T00:00:00Z" },
		"not_seen":           func(m map[string]any) { end(m)["not_seen"] = []any{"nothing"} },
		"writes":             func(m map[string]any) { end(m)["writes"] = end(m)["writes"].([]any)[1:] },
		"signers":            func(m map[string]any) { end(m)["signers"] = end(m)["signers"].([]any)[1:] },
		"a member of no use": func(m map[string]any) { end(m)["crls"] = []any{"B"} },
		"replaced_by":        func(m map[string]any) { delete(end(m), "replaced_by") },
		"another code":       func(m map[string]any) { end(m)["not_seen"] = []any{"machine-trust", "other-trust"} },
		"no code":            func(m map[string]any) { delete(end(m), "not_seen") },
		"a revoked certificate without a CRL": func(m map[string]any) {
			end(m)["revoked_certificates"] = []any{map[string]any{"by": "B", "certificate_serial": "1f", "until": "2027-12-31T00:00:00Z"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			var m map[string]any
			if err := json.Unmarshal(p.JSON, &m); err != nil {
				t.Fatal(err)
			}
			change(m)
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			data, err := canonjson.Canonicalize(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ceremony.ReadPlanOut(data); err == nil {
				t.Error("the changed plan was taken")
			}
		})
	}
	if _, err := ceremony.ReadPlanOut(p.JSON); err != nil {
		t.Error(err)
	}
}

// The state that status reads: the keys that sign, the one that ended, and the days that are named.
func TestKeTheStateSaysWhatEnded(t *testing.T) {
	w := keNew(t)
	fsys := pfOpen(t, w.b.Dir)
	ends := func(now time.Time) []ceremony.CompanyKeyEnd {
		found, err := w.find(now)
		if err != nil {
			t.Fatal(err)
		}
		out, err := ceremony.CompanyKeyEnds(fsys, found.Settings, found.State, now)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if e := ends(keOver.Add(-time.Second)); len(e) != 1 || e[0].Label != "A" || e[0].ReplacedBy != "C" || e[0].Over || len(e[0].Obstacles) != 0 {
		t.Errorf("before the day: %+v", e)
	}
	if e := ends(keOver); len(e) != 1 || !e[0].Over {
		t.Errorf("after the day: %+v", e)
	}
	done, _ := w.retire(keAt)
	if e := ends(keAt.Add(time.Hour)); len(e) != 0 {
		t.Errorf("after the end: %+v", e)
	}
	found, err := w.find(keAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	st, err := ceremony.ReadCompanyState(fsys, found.State, keAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Keys) != 2 || len(st.Revoked) != 0 || !slices.Equal(st.Retired, []ceremony.CompanyRetiredKey{{Label: "A", Card: "root-1", ReplacedBy: "C", Ceremony: done.Ceremony}}) {
		t.Errorf("the state: %+v", st)
	}
	if st.SetDir != filepath.ToSlash(done.TrustSet) || st.Year != "B" {
		t.Errorf("the set %s, the card of the year %s", st.SetDir, st.Year)
	}
}
