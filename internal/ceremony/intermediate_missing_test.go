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
	"ritueel.id/ritueel/internal/history"
)

// Record 0007, rule 19: the renewal plan stops when the request of an intermediate that is due is missing, unless the
// holder allows it by name, and that is recorded.

func (w *ciW) without(now time.Time, names ...string) (*ceremony.PlanOut, *ceremony.Found, error) {
	found, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(w.t, w.dir), Now: cwEnv(now).Now, WithoutRequest: names})
	if err != nil {
		return nil, nil, err
	}
	if !found.RenewsCompany() {
		return nil, found, errors.New("test: no renewal is due: " + strings.Join(found.Notes, "; "))
	}
	plan, err := ceremony.MakeCompanyRenewalPlan(context.Background(), found, cwEnv(now))
	return plan, found, err
}

// birthRecord is the record of the birth of the root: the first of the history.
func (w *ciW) birthRecord() string {
	w.t.Helper()
	folders, err := os.ReadDir(filepath.Join(w.dir, "history"))
	if err != nil {
		w.t.Fatal(err)
	}
	for _, f := range folders {
		data := string(w.read("history/" + f.Name() + "/" + files.RecordFile))
		if !strings.Contains(data, `"prev_record_sha256"`) {
			return data
		}
	}
	w.t.Fatal("no record of the birth")
	return ""
}

func TestCiARenewalStopsForAMissingRequest(t *testing.T) {
	w := ciBorn(t)
	first, err := w.sign(w.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	// ten months later the intermediate and the root list are due
	later := w.now.AddDate(0, 10, 0)

	_, _, err = w.without(later)
	if !slices.Equal(ciReasons(err), []string{ceremony.ReasonRequestMissing}) {
		t.Fatalf("no request: %v", err)
	}
	for _, want := range []string{"the service mesh", "a new request for the same key", "--allow-missing mesh"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	var usage *ceremony.UsageError
	if _, _, err := w.without(later, "mesh", "mail"); !errors.As(err, &usage) || !strings.Contains(err.Error(), "mail") {
		t.Errorf("a name that is not missing: %v", err)
	}
	if _, _, err := w.without(w.now.AddDate(0, 1, 0), "mesh"); !errors.As(err, &usage) {
		t.Errorf("a name when nothing is due: %v", err)
	}
	// one that has ended stops nothing
	if _, _, err := w.without(w.now.AddDate(0, 14, 0)); err != nil {
		t.Errorf("after the end of the intermediate: %v", err)
	}

	plan, found, err := w.without(later, "mesh", "mesh")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(plan.Plan.WithoutRequests, []string{"mesh"}) || plan.Plan.Version != files.ExtendedVersion {
		t.Fatalf("the plan: %d %v", plan.Plan.Version, plan.Plan.WithoutRequests)
	}
	done, err := w.runPlan(plan, found, later, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if said := w.console.String() + w.stdout.String(); !strings.Contains(said, "without a new request for the intermediate of mesh") {
		t.Errorf("the words of the plan do not name it: %s", said)
	}
	rec := w.record(done.Ceremony)
	if !slices.Equal(rec.WithoutRequests, []string{"mesh"}) || rec.Version != files.ExtendedVersion {
		t.Fatalf("the record: %d %v", rec.Version, rec.WithoutRequests)
	}
	w.clean(3)

	// the member is refused in a record of another kind, and empty
	path := "history/" + done.Ceremony + "/" + files.RecordFile
	whole := string(w.read(path))
	signed := string(w.read("history/" + first.Ceremony + "/" + files.RecordFile))
	for name, text := range map[string]string{
		"an empty list":                    strings.Replace(whole, `"without_requests":["mesh"]`, `"without_requests":[]`, 1),
		"a name twice":                     strings.Replace(whole, `"without_requests":["mesh"]`, `"without_requests":["mesh","mesh"]`, 1),
		"the delegation that it signed":    strings.TrimSuffix(strings.TrimSpace(signed), "}") + `,"without_requests":["mesh"]}`,
		"a record of the birth of the key": strings.TrimSuffix(strings.TrimSpace(w.birthRecord()), "}") + `,"without_requests":["mesh"]}`,
	} {
		if _, err := files.ReadRecord([]byte(text)); err == nil || !strings.Contains(err.Error(), "without_requests") {
			t.Errorf("%s: %v", name, err)
		}
	}

	// check history holds the member to the plan
	w.edit(path, `"without_requests":["mesh"]`, `"without_requests":["mail"]`)
	rep, err := history.Check(context.Background(), pfOpen(t, w.dir))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rep.Findings, func(f history.Finding) bool { return strings.Contains(f.Detail, "without_requests") }) {
		t.Errorf("check history: %v", rep.Findings)
	}
}
