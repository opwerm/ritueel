//go:build linux || darwin

package ceremony_test

import (
	"context"
	"encoding/json"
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
	"ritueel.id/ritueel/internal/personalstate"
)

func crPaths(name string) (subkey, proof string) {
	base := "requests/" + name + "/" + name
	return base + ".subkey.pgp", base + ".proof.json"
}

// held fails the test unless the request of the record is the one of the name, with the digests of the files that stand.
func (w *cgW) held(q files.RecordRequest, name, store string) {
	w.t.Helper()
	subkey, proof := crPaths(name)
	if q.Stem != name || q.Type != "openpgp-subkey" || q.Store != store || q.Outcome != "issued" || q.Artifacts == nil || len(q.Artifacts) != 0 ||
		q.RequestSHA256 != files.Digest(w.read(subkey)) || q.ProofSHA256 != files.Digest(w.read(proof)) || q.Key != w.requestKey(name).Fingerprint() {
		w.t.Errorf("the request %s of the record: %+v", name, q)
	}
	if q.Policy == nil || q.Policy.Delegation.Type != "openpgp-subkey" || q.Policy.Delegation.Card == "" || q.Policy.Delegation.Capability == "" ||
		len(q.Policy.Policy.Stores) == 0 || q.Policy.Policy.ValidityMonths < 1 {
		w.t.Errorf("the policy of the request %s: %+v", name, q.Policy)
	}
}

// findings are the findings of check history as "code path".
func (w *cgW) findings() []string {
	w.t.Helper()
	rep, err := history.Check(context.Background(), w.fs())
	if err != nil {
		w.t.Fatal(err)
	}
	var out []string
	for _, f := range rep.Findings {
		out = append(out, string(f.Code)+" "+f.Path)
	}
	slices.Sort(out)
	return out
}

func (w *cgW) wantFindings(what string, want ...string) {
	w.t.Helper()
	slices.Sort(want)
	if got := w.findings(); !slices.Equal(got, want) {
		w.t.Errorf("%s: the findings are %v, want %v", what, got, want)
	}
}

func TestTheRecordListsARequestMadeElsewhereAndCheckHistoryHoldsItsFiles(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.request("daily", "sign")
	p, _ := w.mustRun()
	rec := w.record(p.Name)
	if len(rec.Requests) != 1 || len(rec.Artifacts) != 2 {
		t.Fatalf("%d requests, %d artifacts", len(rec.Requests), len(rec.Artifacts))
	}
	q := rec.Requests[0]
	w.held(q, "daily", "software")
	if e, err := json.Marshal(q.Evidence); err != nil || string(e) != `{"unprotected":true}` {
		t.Errorf("the evidence of a key in a file: %s %v", e, err)
	}
	w.wantFindings("after the run")

	subkey, proof := crPaths("daily")
	for _, path := range []string{subkey, proof} {
		old := w.read(path)
		w.write(path, string(old)+"\n")
		w.wantFindings("a changed "+path, "file-digest "+path)
		w.write(path, string(old))
	}
	if err := os.RemoveAll(filepath.Join(w.dir(), "requests", "daily")); err != nil {
		t.Fatal(err)
	}
	w.wantFindings("no folder", "file-missing "+subkey, "file-missing "+proof)
}

func TestTheRecordListsTheRequestsOfACardKeyAndAStandingOne(t *testing.T) {
	t.Parallel()
	w, _ := cdOne(t)
	w.request("other", "authenticate")
	p, _ := w.mustRun()
	rec := w.record(p.Name)
	if len(rec.Requests) != 2 {
		t.Fatalf("%d requests", len(rec.Requests))
	}
	born, standing := rec.Requests[0], rec.Requests[1]
	w.held(born, "daily", "openpgp-card")
	w.held(standing, "other", "software")
	e := born.Evidence
	if e["slot"] != "signature" || e["serial"] != cbSerial || e["touch"] != "on" || e["policy_read"] != false || e["firmware"] == "" || e["fingerprint"] != born.Key {
		t.Errorf("the evidence of a key on a card: %v", e)
	}
	if born.Policy.Delegation.Touch != "on" {
		t.Errorf("the delegation of the card key: %+v", born.Policy.Delegation)
	}
	w.clean("two requests")

	// a record whose requests do not fit what it says was bound is found, and gives no state of the key
	path := "history/" + p.Name + "/record.json"
	original := w.read(path)
	for name, edit := range map[string]func(r *files.Record){
		"reordered": func(r *files.Record) { slices.Reverse(r.Requests) },
		"one left":  func(r *files.Record) { r.Requests = r.Requests[:1] },
		"one extra": func(r *files.Record) {
			q := r.Requests[0]
			q.Stem = "extra"
			w.write("requests/extra/extra.subkey.pgp", string(w.read("requests/daily/daily.subkey.pgp")))
			w.write("requests/extra/extra.proof.json", string(w.read("requests/daily/daily.proof.json")))
			r.Requests = append(r.Requests, q)
		},
		"re-pointed": func(r *files.Record) {
			r.Applied[len(r.Applied)-1] = map[string]any{"change": "bind-subkey", "object": "delegations/another"}
		},
	} {
		r := w.record(p.Name)
		edit(r)
		b, err := r.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		w.write(path, string(b))
		w.wantFindings(name, "record-invalid "+path)
		_, err = personalstate.Read(context.Background(), w.fs())
		if err == nil || !strings.Contains(err.Error(), "the history is not clean") {
			t.Errorf("%s: the state is read: %v", name, err)
		}
		w.write(path, string(original))
	}
	// a record with no requests, as one that was written before the member, is read
	r := w.record(p.Name)
	r.Requests = nil
	b, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	w.write(path, string(b))
	if st := w.state(); st.Changes != 1 {
		t.Errorf("a record with no requests: %d changes", st.Changes)
	}
}

func TestEachStemIsHeldToTheNewestRecordThatNamesIt(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.request("daily", "sign")
	first, _ := w.mustRun()
	w.now = w.now.Add(24 * time.Hour)
	w.request("laptop", "sign")
	second, _ := w.mustRun()
	w.held(w.record(second.Name).Requests[0], "laptop", "software")
	daily, _ := crPaths("daily")
	laptop, _ := crPaths("laptop")
	old, other := w.read(daily), w.read(laptop)
	w.write(daily, "x")
	w.write(laptop, "y")
	w.wantFindings("two ceremonies, two stems", "file-digest "+daily, "file-digest "+laptop)
	w.write(daily, string(old))
	w.write(laptop, string(other))

	// the newest record names the stem daily too, with the files of a replaced request
	w.write(daily, "a later request")
	r := w.record(second.Name)
	q := w.record(first.Name).Requests[0]
	q.RequestSHA256 = files.Digest([]byte("a later request"))
	r.Requests = append(r.Requests, q)
	r.Applied = append(r.Applied, map[string]any{"change": "bind-subkey", "object": "delegations/daily"})
	b, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	w.write("history/"+second.Name+"/record.json", string(b))
	w.wantFindings("the newer record holds the files")
	w.write(daily, string(old))
	w.wantFindings("the files of the older record", "file-digest "+daily)
}

// crStopsAtTheRecord runs the plan and fails the test unless the run stops at the record, names the path and the words, and writes no record.
func crStopsAtTheRecord(t *testing.T, w *cgW, p *ceremony.PlanOut, found *ceremony.Found, path, words string) {
	t.Helper()
	_, err := w.run(p, found)
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || stop.Step != ceremony.StepRecord || !stop.Attempt {
		t.Fatalf("%s: the run gave %v", path, err)
	}
	for _, want := range []string{words, path, "stands, and no record lists it"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: the stop lacks %q: %v", path, want, err)
		}
	}
	if w.exists("history/" + p.Name + "/record.json") {
		t.Errorf("%s: a record was written", path)
	}
}

func TestARequestThatChangesBeforeTheRecordStopsTheRun(t *testing.T) {
	t.Parallel()
	for _, which := range []int{0, 1} {
		w := cgNew(t)
		w.request("daily", "sign")
		p, found := w.mustPlan()
		subkey, proof := crPaths("daily")
		path := []string{subkey, proof}[which]
		changed := false
		w.clockHook = func() *time.Time {
			if !changed && w.newSet("2-") != "" {
				changed = true
				w.write(path, string(w.read(path))+"\n")
			}
			return nil
		}
		crStopsAtTheRecord(t, w, p, found, path, "is not the file that was checked and bound")
	}
}

func TestARequestFileThatIsMissingAtTheRecordStopsTheRunAndIsNamed(t *testing.T) {
	t.Parallel()
	for _, which := range []int{0, 1} {
		w := cgNew(t)
		w.request("daily", "sign")
		p, found := w.mustPlan()
		subkey, proof := crPaths("daily")
		path := []string{subkey, proof}[which]
		removed := false
		w.clockHook = func() *time.Time {
			if !removed && w.newSet("2-") != "" {
				removed = true
				if err := os.Remove(filepath.Join(w.dir(), filepath.FromSlash(path))); err != nil {
					t.Error(err)
				}
			}
			return nil
		}
		crStopsAtTheRecord(t, w, p, found, path, "the file "+path+" of a request cannot be read")
	}
}
