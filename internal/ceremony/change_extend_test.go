package ceremony_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
)

// A ceremony that uses an adopted key which has ended, or which ends before the new subkey, extends the key first. The key of the kit ends on 2029-11-26, the
// valid_until of its root file, so the clock of the world alone makes each case.

var (
	cxEnd    = time.Date(2029, 11, 26, 0, 0, 0, 0, time.UTC)
	cxBefore = time.Date(2029, 1, 10, 12, 0, 0, 0, time.UTC) // the key lives, and ends before a subkey of 13 months
	cxEnded  = time.Date(2029, 12, 1, 12, 0, 0, 0, time.UTC)
)

const cxLeftEnd = "the key ends after valid_until of the root file"

func (w *cgW) validUntil(day string) {
	w.t.Helper()
	old := string(w.read("want/roots/openpgp.yaml"))
	now := strings.Replace(old, `valid_until: "2029-11-26"`, `valid_until: "`+day+`"`, 1)
	if now == old {
		w.t.Fatalf("the root file has another valid_until: %s", old)
	}
	w.write("want/roots/openpgp.yaml", now)
}

func TestAKeyThatEndsBeforeTheSubkeyIsExtendedFirstInTheSameCeremony(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		now   time.Time
		until string // the valid_until that the person writes, "" for the one of the adoption
		end   time.Time
		words string
		left  bool // the root file still asks for an earlier end
	}{
		"it ends before the subkey":                   {cxBefore, "", time.Date(2030, 2, 11, 0, 0, 0, 0, time.UTC), "the key ends 2029-11-26T00:00:00Z, which is before its new subkeys end", true},
		"it has ended":                                {cxEnded, "", time.Date(2031, 1, 2, 0, 0, 0, 0, time.UTC), "the key ended 2029-11-26T00:00:00Z, which is before its new subkeys end", true},
		"it has ended and the root file says the end": {cxEnded, "2032-06-01", time.Date(2032, 6, 1, 0, 0, 0, 0, time.UTC), "it then ends 2032-06-01T00:00:00Z", false},
		"the root file says an end that is too early": {cxEnded, "2030-06-01", time.Date(2031, 1, 2, 0, 0, 0, 0, time.UTC), "it then ends 2031-01-02T00:00:00Z", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := cgNew(t)
			w.now = c.now
			if c.until != "" {
				w.validUntil(c.until)
			}
			old := w.state()
			if !old.End.Equal(cxEnd) {
				t.Fatalf("the key of the kit ends %v", old.End)
			}
			r := w.request("daily", "sign")
			p, done := w.mustRun()

			x := p.Bindings.Extension
			if x == nil || x.End != c.end.Format(time.RFC3339) || len(x.UserIDs) != len(old.UserIDs) || p.Bindings.End != cxEnd.Format(time.RFC3339) {
				t.Fatalf("the plan holds the end %s and the extension %+v", p.Bindings.End, x)
			}
			n := len(p.BindSignatures)
			for i, s := range p.BindSignatures {
				want := files.KindPrimarySelfSignature
				if i == n-1 {
					want = files.KindSubkeyBinding
				}
				if s.Kind != want || s.N != int64(i)+1 {
					t.Errorf("the signature %d is %+v, want the kind %s", i+1, s, want)
				}
			}
			if n < 2 || p.Applies[0].Change != files.ChangeBindSubkey || len(p.Applies) != 1 {
				t.Errorf("%d signatures, applies %+v", n, p.Applies)
			}
			text := strings.Join(p.Words(), "\n")
			for _, want := range []string{c.words, "this ceremony extends the key first", "signs its user ID 1 again", "signature 1 says: end " + x.End} {
				if !strings.Contains(text, want) {
					t.Errorf("the words lack %q:\n%s", want, text)
				}
			}
			if strings.Contains(text, "this ceremony does not change that") || strings.Contains(text, cxLeftEnd) != c.left || !pfPrintable(strings.ReplaceAll(text, "\n", "")) {
				t.Errorf("the words:\n%s", text)
			}

			if lines := bytes.Count(w.read("history/"+p.Name+"/signatures.jsonl"), []byte{'\n'}); lines != n {
				t.Errorf("the journal has %d lines for %d signatures", lines, n)
			}
			w.clean("after the extension")
			w.wantSubkeys("after the extension", r)
			st := w.state()
			if !st.End.Equal(c.end) || !slices.Equal(st.UserIDs, old.UserIDs) || st.PrimaryUserID != old.PrimaryUserID || st.Changes != 1 || done.Roots[0].NotAfter != x.End {
				t.Errorf("after the ceremony the key ends %v, its user IDs are %v, the result says %s", st.End, st.UserIDs, done.Roots[0].NotAfter)
			}
			if err := openpgp.CertExtends(old.Certificate, st.Certificate); err != nil {
				t.Errorf("the new certificate does not hold the old one: %v", err)
			}

			// nothing is left to do, and the next ceremony uses the extended key as it is
			found, err := w.find()
			if err != nil || !found.Nothing() {
				t.Fatalf("after the ceremony Find gives %+v, %v", found, err)
			}
			if got := slices.ContainsFunc(found.LeavesOut, func(l ceremony.LeftOut) bool { return strings.HasPrefix(l.Reason, cxLeftEnd) }); got != c.left {
				t.Errorf("Find leaves out %+v", found.LeavesOut)
			}
			w.now = w.now.Add(time.Hour) // on the same day, so the end that was reached covers the next subkey too
			s := w.request("ssh", "authenticate")
			if next, _ := w.mustRun(); next.Bindings.Extension != nil || next.Bindings.End != x.End {
				t.Errorf("the next ceremony extends the key again: %+v", next.Bindings)
			}
			w.wantSubkeys("after the next ceremony", r, s)
			w.clean("after the next ceremony")
		})
	}
}

// A key that lasts at least as long as the subkey is not extended, and a later valid_until stays left out.
func TestAKeyThatLastsLongEnoughKeepsItsEnd(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.validUntil("2029-11-27")
	r := w.request("daily", "sign")
	p, _ := w.mustRun()
	if p.Bindings.Extension != nil || len(p.BindSignatures) != 1 || !w.state().End.Equal(cxEnd) {
		t.Errorf("the plan holds %+v, and the key ends %v", p.Bindings.Extension, w.state().End)
	}
	if text := strings.Join(p.Words(), "\n"); !strings.Contains(text, "the key ends 2029-11-26T00:00:00Z, and this ceremony does not change that") {
		t.Errorf("the words:\n%s", text)
	}
	w.wantSubkeys("after the ceremony", r)
	if _, err := w.find(); !errors.Is(err, ceremony.ErrNotBuilt) {
		t.Errorf("a later end alone gives %v, want that it is not built", err)
	}
}

func TestAnExtensionPastThirtySixMonthsIsRefused(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.now = cxEnded
	w.validUntil("2033-01-01")
	w.request("daily", "sign")
	before := qsList(t, w.root)
	_, _, err := w.plan()
	cgRefused(t, "an end 37 months ahead", err, "expiry-bound")
	if d := cgListDiff(before, qsList(t, w.root)); d != "" {
		t.Errorf("the refused plan changed %s", d)
	}
}

// A stop at any write of a ceremony that extends the key is settled like any other: the old end stays until a ceremony completes.
func TestAnExtensionThatStopsAtAnyWriteIsSettled(t *testing.T) {
	t.Parallel()
	base := cgBaselineAt(t, cxEnded)
	if plain := cgBaseline(t); len(base.writes) <= len(plain.writes) {
		t.Fatalf("the run has %d changing calls, and one with no extension %d", len(base.writes), len(plain.writes))
	}
	for at, desc := range base.writes {
		t.Run(fmt.Sprintf("%02d", at+1), func(t *testing.T) {
			t.Parallel()
			w := cgNew(t)
			w.now = cxEnded
			r := w.request("daily", "sign")
			p, found := w.mustPlan()
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", at+1, errors.New("test: the write was cut")
			_, err := w.run(p, found)
			if w.fsst.fired == "" || err == nil {
				t.Fatalf("the cut at %s did not happen, or a failed write was taken for a good one: %v", desc, err)
			}
			w.stopped(p, r, err)
			if end := w.state().End; !end.After(cxEnded) {
				t.Errorf("at the end the key ends %v", end)
			}
			if t.Failed() {
				t.Logf("the cut was at %s", desc)
			}
		})
	}
}

// The extension of a saved plan is part of what the person confirmed: no edit of it is ever run.
func TestAnEditedExtensionIsNeverRun(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.now = cxEnded
	r := w.request("daily", "sign")
	p, _ := w.mustPlan()
	ext := func(m map[string]any) map[string]any {
		return m["bindings"].(map[string]any)["extension"].(map[string]any)
	}
	first := func(m map[string]any) map[string]any { return m["signatures"].([]any)[0].(map[string]any) }
	for name, change := range map[string]func(m map[string]any){
		"no extension":         func(m map[string]any) { delete(m["bindings"].(map[string]any), "extension") },
		"another end":          func(m map[string]any) { ext(m)["end"] = "2031-01-03T00:00:00Z" },
		"an end before":        func(m map[string]any) { ext(m)["end"] = "2030-12-31T00:00:00Z" },
		"an end within a day":  func(m map[string]any) { ext(m)["end"] = "2031-01-02T01:00:00Z" },
		"no user ID":           func(m map[string]any) { ext(m)["user_ids"] = []any{} },
		"another user ID":      func(m map[string]any) { ext(m)["user_ids"].([]any)[0].(map[string]any)["text"] = "Other" },
		"no self-signature":    func(m map[string]any) { m["signatures"] = m["signatures"].([]any)[1:] },
		"another digest":       func(m map[string]any) { first(m)["tbs_sha256"] = strings.Repeat("ab", 32) },
		"another subject":      func(m map[string]any) { first(m)["subject"] = "A/user-id-9" },
		"no content":           func(m map[string]any) { delete(first(m), "content") },
		"another content":      func(m map[string]any) { first(m)["content"].(map[string]any)["key_flags"] = 1 },
		"the key had not died": func(m map[string]any) { m["bindings"].(map[string]any)["end"] = "never" },
	} {
		var m map[string]any
		dec := json.NewDecoder(bytes.NewReader(p.JSON))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		change(m)
		raw, err := qmEncode(m)
		if err != nil {
			t.Fatal(err)
		}
		bad, err := ceremony.ReadPlanOut(raw)
		if err != nil {
			continue // the reader refuses the form, and no run sees the plan
		}
		before := qsList(t, w.root)
		_, found := w.mustPlan()
		if _, err := w.run(bad, found); err == nil {
			t.Errorf("%s: the plan ran", name)
		}
		if d := cgListDiff(before, qsList(t, w.root)); d != "" || w.asks != 0 {
			t.Errorf("%s: the run changed %s, and asked for %d passphrases", name, d, w.asks)
		}
	}
	w.mustRun()
	w.wantSubkeys("the plan itself", r)
}
