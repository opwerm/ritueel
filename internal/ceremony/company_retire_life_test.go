//go:build linux || darwin

package ceremony_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/status"
)

// The whole life of a root key on simulated cards: the birth of A and B, an intermediate that A signs, the key C that
// replaces A, a new certificate for the same key of the service from C, and then the end of A with a wrong PIN and a stop on
// the way. After it the root is renewed by the keys that stay.
func TestTheWholeLifeOfARootKeyThatIsReplaced(t *testing.T) {
	const day = 24 * time.Hour
	w := ciBorn(t)
	if _, err := w.sign(w.now, nil); err != nil {
		t.Fatal(err)
	}
	last := w.now.AddDate(0, 3, 0).Truncate(day)
	az := &azW{crunW: w.crunW, first: w.out}
	az.third()
	w.edit("ritueel.yaml", "  - {label: A, card: root-a}\n",
		"  - {label: A, card: root-a}\n  - {label: C, card: root-c, replaces: A, overlap_until: \""+last.Format(time.DateOnly)+"\"}\n")
	w.pin["303"] = azPIN
	az.fresh()
	if _, err := az.add(w.now.AddDate(0, 1, 0), nil); err != nil {
		t.Fatalf("%v\n%s", err, az.console.String())
	}
	plug := func() {
		for _, s := range []string{"101", "202", "303"} {
			w.plugged[s] = true
			w.cards[s].Touch()
		}
	}
	plug()
	overlap := func(at time.Time) (out []string) {
		_, _, found := csRun(t, w.dir, at)
		return slices.DeleteFunc(found, func(f string) bool { return !strings.Contains(f, " "+status.KindRootOverlap+" ") })
	}

	// the clock before the day, and a service that depends on A alone after it
	at := last.Add(day + 9*time.Hour)
	if found, err := w.find(at.Add(-day), "", ""); err != nil || found.RetiresCompanyKey() || strings.Contains(strings.Join(found.Notes, "\n"), "stays for now") {
		t.Fatalf("on the last day: %v", err)
	}
	if got := overlap(at.Add(-day)); !slices.Equal(got, []string{"notice root-overlap root-overlap", "notice root-overlap still-needed"}) {
		t.Errorf("status on the last day: %q", got)
	}
	found, err := w.find(at, "", "")
	if err != nil || !found.Nothing() {
		t.Fatalf("the end is planned while a service depends on the key: %v", err)
	}
	saSays(t, strings.Join(found.Notes, "\n"), "root key A stays for now", "still-needed: delegations/"+ciStem+" (x509-intermediate) depends on A alone")
	if got := overlap(at); !slices.Equal(got, []string{"alert root-overlap root-overlap", "alert root-overlap still-needed"}) {
		t.Errorf("status after the day: %q", got)
	}

	// C signs for the same key of the service
	w.again(ciNext, w.request)
	if found, err = w.find(at, "root-c", "the old card is to go"); err != nil || !found.SignsIntermediate() {
		t.Fatalf("C signs no intermediate: %v", err)
	}
	plan, err := ceremony.MakeCompanyIntermediatePlan(context.Background(), found, ceremony.ChangeInputs{}, cwEnv(at))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.runPlan(plan, found, at, false, nil); err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	cert := w.certAt("requests/" + ciNext + "/" + ciNext + ".cert.pem")

	// the end, first with a wrong PIN, then with a touch that nobody gives
	end := func(at time.Time) (*ceremony.PlanOut, *ceremony.Done, error) {
		t.Helper()
		plug()
		found, err := w.find(at, "", "")
		if err != nil || !found.RetiresCompanyKey() {
			t.Fatalf("no root key ends: %v", err)
		}
		plan, err := ceremony.MakeCompanyRetirePlan(found, cwEnv(at))
		if err != nil {
			t.Fatal(err)
		}
		in := joinRunIn(t, w, at, plan, found)
		in.CompanyRenewal, in.CompanyRetire = ceremony.CompanyRenewalRunIn{}, ceremony.CompanyRetireRunIn{Prompts: w, Open: w.open}
		done, err := ceremony.Run(context.Background(), in)
		return plan, done, err
	}
	at = at.Add(time.Hour)
	before := w.files()
	w.pin["202"] = "00000000"
	if _, _, err = end(at); err == nil || !slices.Equal(before, w.files()) {
		t.Fatalf("a wrong PIN: %v", err)
	}
	w.pin["202"] = w.pins["202"]
	// the right PIN at its check gives the card its tries again
	if err := w.cards["202"].Open(rootcard.JobCheckPIN).CheckPIN(context.Background(), []byte(w.pins["202"])); err != nil {
		t.Fatal(err)
	}
	w.noTouch = 2
	plan, _, err = end(at)
	var stopped *ceremony.StoppedError
	if !errors.As(err, &stopped) || !stopped.Attempt {
		t.Fatalf("no touch: %v", err)
	}
	w.noTouch = 0
	at = at.Add(time.Hour)
	if out := qwCLI(t, qwCall{now: at}, "--dir", w.dir, "close", stopped.Ceremony, "--reason", "a test stop", "--confirm", plan.SHA256); out.code != 0 {
		t.Fatalf("close: %d %q %q", out.code, out.stdout, out.stderr)
	}
	at = at.Add(time.Hour)
	held := newestSetFile(t, w.dir, "root-list.json")
	plan, done, err := end(at)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	if x := plan.Plan.CompanyRetire.Carried; len(x) != 1 || x[0].By != "C" || x[0].CertificateSerial != cert.SerialNumber.Text(16) || x[0].Until != cert.NotAfter.UTC().Format(time.RFC3339) {
		t.Errorf("carried: %+v", x)
	}

	// what stands after it: a host takes the list, no removal, no CRL of A, and the service has its path by C
	list := w.read(done.TrustSet + "/root-list.json")
	h, err := rootlist.ParseHeld(w.read(held))
	if err != nil {
		t.Fatal(err)
	}
	if v := rootlist.Verify(rootlist.Signed{JSON: list, JWS: w.read(done.TrustSet + "/root-list.jws")}, rootlist.HeldTrust(h), at); !v.Accepted {
		t.Errorf("a host refuses the list: check %d, %s", v.Check, v.Reason)
	}
	if l, err := rootlist.ParseList(list); err != nil || len(l.Removals) != 0 || keLabels(t, list) != "B C" {
		t.Errorf("the list after the end: %v %s", err, keLabels(t, list))
	}
	if w.has(done.TrustSet+"/"+files.CRLFile("A")) || !w.has(done.TrustSet+"/"+files.CRLFile("C")) {
		t.Error("the CRLs of the set are not those of the keys that stay")
	}
	r, _, _ := csRun(t, w.dir, at.Add(time.Hour))
	s := r.Company.State
	if len(s.Keys) != 2 || len(s.Retired) != 1 || s.Retired[0].Label != "A" || len(s.Revoked) != 0 || len(s.Intermediates) != 1 || s.Intermediates[0].RevokedOnly {
		t.Errorf("the state: %+v", s)
	}
	if got := overlap(at.Add(time.Hour)); got != nil {
		t.Errorf("status after the end: %q", got)
	}
	check := func() qwOut {
		return qwCLI(t, qwCall{now: at.Add(time.Hour)}, "--dir", w.dir, "check", "history")
	}
	if out := check(); out.code != 0 {
		t.Errorf("check history: %d %q", out.code, out.stderr)
	}
	// a set whose list is that of before is found
	path := filepath.Join(w.dir, filepath.FromSlash(done.TrustSet+"/root-list.json"))
	if err := os.WriteFile(path, w.read(held), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := check(); out.code == 0 {
		t.Error("check history takes the list with A in the place of the list without it")
	}
	if err := os.WriteFile(path, list, 0o600); err != nil {
		t.Fatal(err)
	}

	// the renewal of the next year is one of the keys that stay
	plug()
	w.again("mesh-2028", w.request)
	renewed, err := w.sign(at.AddDate(0, 10, 0), nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	if got := keLabels(t, w.read(renewed.TrustSet+"/root-list.json")); got != "B C" {
		t.Errorf("the list of the renewal holds %s", got)
	}
	w.clean(7)
}
