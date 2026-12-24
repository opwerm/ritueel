//go:build linux

package cli

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/status"
)

// What is printed: the exact words of a clean run and of every finding, the object, and the facts with hostile bytes in them.

func qvInt(n int) *int { return &n }

// Every finding, in the words that a person reads and the members that a script reads.
func TestQvEveryFindingInItsWords(t *testing.T) {
	end := "2029-11-20T00:00:00Z"
	for _, k := range []struct {
		f    status.Finding
		line string
		json string
	}{
		{status.Finding{Level: status.Critical, Kind: "history", Name: "file-digest"}, "critical: history file-digest: the history does not hold, and nothing of the key is shown; check history says what is wrong",
			`{"level":"critical","kind":"history","name":"file-digest"}`},
		{status.Finding{Level: status.Critical, Kind: "history", Name: "order-unsettled"}, "critical: history order-unsettled: the order of the records and of the trust sets cannot be settled; nothing of the key is shown",
			`{"level":"critical","kind":"history","name":"order-unsettled"}`},
		{status.Finding{Level: status.Critical, Kind: "attempt", Name: "20261121T000000Z-apply"}, "critical: attempt 20261121T000000Z-apply: an attempt was started and no record settles it; it may mean a signature that was made and never recorded",
			`{"level":"critical","kind":"attempt","name":"20261121T000000Z-apply"}`},
		{status.Finding{Level: status.Critical, Kind: "root", Name: "key-state-not-verified"}, "critical: root key-state-not-verified: the files of the adopted key could not be read, or do not agree with the record that lists them, so nothing of the key is shown",
			`{"level":"critical","kind":"root","name":"key-state-not-verified"}`},
		{status.Finding{Level: status.Alert, Kind: "root", Name: "key-not-judged"}, "alert: root key-not-judged: the bundle holds a completed ceremony whose key this status does not judge (a test root, or a kind that is not built)",
			`{"level":"alert","kind":"root","name":"key-not-judged"}`},
		{status.Finding{Level: status.Critical, Kind: "root", Name: "clock-before-adoption"}, "critical: root clock-before-adoption: the clock of this machine is before the adoption of the key, so no date can be judged; set the clock",
			`{"level":"critical","kind":"root","name":"clock-before-adoption"}`},
		{status.Finding{Level: status.Notice, Kind: "drill", Name: "drills-unreadable"}, "notice: drill drills-unreadable: the restore reports in drills/ cannot be read, so status cannot say when a copy was last checked",
			`{"level":"notice","kind":"drill","name":"drills-unreadable"}`},
		{status.Finding{Level: status.Critical, Kind: "root", Name: "key-ended", ExpiresAt: end, DaysLeft: qvInt(-3)}, "critical: root key-ended: the adopted key ended on " + end + ", 3 days ago",
			`{"level":"critical","kind":"root","name":"key-ended","expires_at":"` + end + `","days_left":-3}`},
		{status.Finding{Level: status.Critical, Kind: "root", Name: "key-ends", ExpiresAt: end, DaysLeft: qvInt(10)}, "critical: root key-ends: the adopted key ends on " + end + ", 10 days left",
			`{"level":"critical","kind":"root","name":"key-ends","expires_at":"` + end + `","days_left":10}`},
		{status.Finding{Level: status.Alert, Kind: "root", Name: "key-ends", ExpiresAt: end, DaysLeft: qvInt(0)}, "alert: root key-ends: the adopted key ends on " + end + ", 0 days left",
			`{"level":"alert","kind":"root","name":"key-ends","expires_at":"` + end + `","days_left":0}`},
		{status.Finding{Level: status.Critical, Kind: "root", Name: "key-has-no-end"}, "critical: root key-has-no-end: the certificate of the adopted key states no end, and an adopted key always has one",
			`{"level":"critical","kind":"root","name":"key-has-no-end"}`},
		{status.Finding{Level: status.Critical, Kind: "root", Name: "key-revoked"}, "critical: root key-revoked: the certificate of the adopted key is revoked",
			`{"level":"critical","kind":"root","name":"key-revoked"}`},
		{status.Finding{Level: status.Notice, Kind: "drill", Name: "restore-check-old", ExpiresAt: end, DaysLeft: qvInt(-9)}, "notice: drill restore-check-old: the newest restore report that counts is older than 13 months; it was due on " + end + ", 9 days ago",
			`{"level":"notice","kind":"drill","name":"restore-check-old","expires_at":"` + end + `","days_left":-9}`},
		{status.Finding{Level: status.Notice, Kind: "drill", Name: "restore-check-missing", ExpiresAt: end, DaysLeft: qvInt(-1)}, "notice: drill restore-check-missing: no restore report counts, and 13 months have passed since the adoption; it was due on " + end + ", 1 days ago",
			`{"level":"notice","kind":"drill","name":"restore-check-missing","expires_at":"` + end + `","days_left":-1}`},
		{status.Finding{Level: status.Notice, Kind: "drill", Name: "last-restore-check-not-passed"}, "notice: drill last-restore-check-not-passed: the last restore check in the bundle did not pass",
			`{"level":"notice","kind":"drill","name":"last-restore-check-not-passed"}`},
	} {
		r := statusResult(&status.Result{Findings: []status.Finding{k.f}})
		if !strings.Contains(r.Text, k.line+"\n") {
			t.Errorf("the text of %s:\n%s\nwant %s", k.f.Name, r.Text, k.line)
		}
		b, err := json.Marshal((*r.Findings)[0])
		if err != nil || string(b) != k.json {
			t.Errorf("the object of %s: %s, want %s", k.f.Name, b, k.json)
		}
	}
}

// The code and the word of each level, for every pair and triple of findings: the highest decides.
func TestQvTheHighestFindingIsTheExitCode(t *testing.T) {
	levels := []status.Level{status.Notice, status.Alert, status.Critical}
	rank := map[status.Level]int{status.Notice: 1, status.Alert: 2, status.Critical: 3}
	words := map[int]struct {
		code ExitCode
		word Outcome
	}{1: {ExitNotice, OutcomeNotice}, 2: {ExitAlert, OutcomeAlert}, 3: {ExitCritical, OutcomeCritical}}
	var sets [][]status.Level
	for _, a := range levels {
		sets = append(sets, []status.Level{a})
		for _, b := range levels {
			sets = append(sets, []status.Level{a, b})
			for _, c := range levels {
				sets = append(sets, []status.Level{a, b, c})
			}
		}
	}
	for _, set := range sets {
		res := &status.Result{}
		hi := 0
		for _, l := range set {
			res.Findings = append(res.Findings, status.Finding{Level: l, Kind: "x", Name: "y"})
			hi = max(hi, rank[l])
		}
		// the library gives them highest first
		for i := range res.Findings {
			for j := i + 1; j < len(res.Findings); j++ {
				if rank[res.Findings[j].Level] > rank[res.Findings[i].Level] {
					res.Findings[i], res.Findings[j] = res.Findings[j], res.Findings[i]
				}
			}
		}
		got := statusResult(res)
		if got.ExitCode != words[hi].code || outcomeOf(got.ExitCode) != words[hi].word {
			t.Errorf("%v: %d %s", set, int(got.ExitCode), outcomeOf(got.ExitCode))
		}
	}
	none := statusResult(&status.Result{})
	if none.ExitCode != ExitOK || outcomeOf(none.ExitCode) != OutcomeDone || none.Findings == nil || len(*none.Findings) != 0 {
		t.Errorf("%+v", none)
	}
}

// Facts with hostile bytes: the user IDs and the label of a key, however they came to be there, are printed escaped, never raw, and the
// object holds nothing of them.
func TestQvHostileFactsAreEscaped(t *testing.T) {
	ids := []string{
		"ESC \x1b[31mred\x1b[0m", "bell \a and NUL \x00 and tab \t and newline \n line two", "bidi \u202e reversed \u2066 isolate", "bad utf8 \xff\xfe\xc0\xaf",
		"zero width \u200b joiner \u200d and ls \u2028", "100%s %d %v {{.}}", strings.Repeat("long ", 4000), "quote \" backslash \\ apostrophe '",
		"Quokk\u00e1 \u0422\u0435\u0441\u0442 \u4e2d\u6587", "\u0085 next line \u009b csi", "\ufeff bom", "combining a\u0301\u0301\u0301", "fullwidth \uff1cscript\uff1e",
	}
	k := &status.Key{Label: "A", Fingerprint: strings.Repeat("a", 40), Created: time.Date(2023, 11, 14, 22, 13, 20, 0, time.UTC),
		End: time.Date(2029, 11, 20, 0, 0, 0, 0, time.UTC), HasEnd: true, UserIDs: ids}
	r := statusResult(&status.Result{Key: k, History: &status.History{Records: 1, EndEight: "abcdef12"}, Info: []status.Info{{Code: status.InfoNoRestoreCheck}}})
	for i := 0; i < len(r.Text); i++ {
		if b := r.Text[i]; (b < 0x20 || b > 0x7e) && b != '\n' {
			t.Fatalf("a byte %#x beyond printable ASCII in the text", b)
		}
	}
	// one line for each user ID, and the line breaks inside an ID are escapes
	if n := strings.Count(r.Text, "  user ID: "); n != len(ids) {
		t.Errorf("%d user ID lines for %d IDs", n, len(ids))
	}
	if strings.Count(r.Text, "\n") != 3+len(ids)+2+1 {
		t.Errorf("a user ID broke a line: %d lines", strings.Count(r.Text, "\n"))
	}
	if !strings.Contains(r.Text, `100%s %d %v {{.}}`) {
		t.Error("a user ID with verbs of a format was changed")
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if strings.Contains(string(b), id[:4]+" ") && strings.Contains(id, "\x1b") {
			t.Errorf("a user ID in the object")
		}
	}
	if strings.Contains(string(b), "user") {
		t.Errorf("a user ID member in the object: %s", b)
	}
}

// Names from the bundle that reach a finding are escaped by the judgement and printed as they are: an open attempt and the code of a failing
// history.
func TestQvHostileNamesInFindings(t *testing.T) {
	hostile := "20261121T000000Z-\x1b[31m\u202e\nSECRET\xff"
	res, err := status.Judge(status.Input{State: qvUnit(hostile)}, time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	r := statusResult(res)
	for _, out := range []string{r.Text, qvMarshal(t, r)} {
		for i := 0; i < len(out); i++ {
			if b := out[i]; (b < 0x20 || b > 0x7e) && b != '\n' {
				t.Fatalf("a byte %#x beyond printable ASCII: %q", b, out)
			}
		}
	}
	if strings.Count(r.Text, "critical: attempt ") != 1 || !strings.Contains(r.Text, `\u001b[31m\u202e\u000aSECRET\ufffd`) {
		t.Errorf("%s", r.Text)
	}
}

// A key with no end: the words say so, and not_after is the empty text.
func TestQvAKeyWithNoEnd(t *testing.T) {
	k := &status.Key{Label: "A", Fingerprint: strings.Repeat("a", 40), Created: time.Date(2023, 11, 14, 22, 13, 20, 0, time.UTC), HasEnd: false}
	r := statusResult(&status.Result{Key: k, Findings: []status.Finding{{Level: status.Critical, Kind: "root", Name: "key-has-no-end"}}})
	if !strings.Contains(r.Text, "  made 2023-11-14T22:13:20Z, the certificate states no end\n") || r.Roots[0].NotAfter != "" || r.ExitCode != ExitCritical {
		t.Errorf("%+v\n%s", r.Roots, r.Text)
	}
	// NOTE: the member stays, as an empty text, for a key with no end
	if b := qvMarshal(t, r); !strings.Contains(b, `"not_after":""`) {
		t.Error(b)
	}
}

func qvMarshal(t *testing.T, r *Result) string {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var _ = os.Getenv
