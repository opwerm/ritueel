package ceremony_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The second ceremony of a personal bundle: it writes its folder and the next trust set and nothing else, and its record follows the adoption's.
func TestASecondCeremonyBindsASubkeyAndWritesTheNextTrustSet(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	r := w.request("daily", "sign")
	old := w.state() // after the set-up of the card: the record of the ceremony follows that one
	before, keysBefore := qsList(t, w.dir()), qsList(t, w.keyDir())
	p, done := w.mustRun()

	var added []string
	after := qsList(t, w.dir())
	for name, line := range after {
		if was, ok := before[name]; !ok {
			if strings.HasPrefix(line, "file") {
				added = append(added, name)
			}
		} else if strings.HasPrefix(line, "file") && was != line {
			t.Errorf("the run changed %s", name)
		}
	}
	slices.Sort(added)
	set, h := done.TrustSet, "history/"+p.Name+"/"
	want := []string{
		h + "attempt.json", h + "births.jsonl", h + "plan.json", h + "record.json", h + "signatures.jsonl", h + "transcript.txt",
		h + "wanted/ritueel.yaml", h + "wanted/want/cards/day-daily.yaml", h + "wanted/want/delegations/daily.yaml", h + "wanted/want/openpgp.yaml", h + "wanted/want/roots/openpgp.yaml",
		set + "/" + old.Fingerprint + ".asc", set + "/" + old.Fingerprint + ".pgp",
	}
	if !slices.Equal(added, want) {
		t.Errorf("the run wrote\n%s\nwant\n%s", strings.Join(added, "\n"), strings.Join(want, "\n"))
	}
	if !maps.Equal(keysBefore, qsList(t, w.keyDir())) {
		t.Error("the run changed the key directory")
	}

	rec := w.record(p.Name)
	if rec.PrevRecordSHA256 != old.Last || rec.TrustSequence != 2 || len(rec.Artifacts) != 2 || !strings.HasPrefix(set, "trust/2-") {
		t.Errorf("the record follows %s, has the sequence %d and %d artifacts, and the set is %s", rec.PrevRecordSHA256, rec.TrustSequence, len(rec.Artifacts), set)
	}
	if rep := w.clean("after the second ceremony"); rep.Records != 3 || rep.Ends[0] != done.RecordSHA256 {
		t.Errorf("%d records, the ends %v", rep.Records, rep.Ends)
	}
	st := w.state()
	if st.Changes != 1 || st.SetDir != set || st.AdoptedAt != old.AdoptedAt || !st.End.Equal(old.End) || !slices.Equal(st.UserIDs, old.UserIDs) {
		t.Errorf("the state is %+v", st)
	}
	if err := openpgp.CertExtends(old.Certificate, st.Certificate); err != nil || !bytes.HasPrefix(st.Certificate, old.Certificate) {
		t.Errorf("the new certificate does not hold the old one: %v", err)
	}
	w.wantSubkeys("after the second ceremony", r)
	sub := cgSubkeysOf(t, st.Certificate)
	if s := sub[len(sub)-1]; s.Flags != 2 || !s.BoundAt.Equal(p.Time) || !s.Expires.Equal(time.Date(2027, 12, 27, 12, 0, 0, 0, time.UTC)) || s.Revoked {
		t.Errorf("the subkey reads as %+v", s)
	}
	if text := w.console.String(); !pfPrintable(strings.ReplaceAll(text, "\n", "")) || strings.Contains(text, mgNewPass) || !strings.Contains(text, "next steps:") {
		t.Errorf("the console:\n%s", text)
	}
	if w.asks != 1 {
		t.Errorf("the passphrase was asked for %d times", w.asks)
	}
}

// A third ceremony follows the second, several subkeys go in one ceremony, and nothing that was bound is bound again.
func TestThirdAndFourthCeremoniesFollowAndBindNothingTwice(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	a := w.request("daily", "sign")
	w.mustRun()
	if found, err := w.find(); err != nil || !found.Nothing() || !found.Adopted() || len(found.LeavesOut) == 0 {
		t.Fatalf("after the second ceremony: %+v, %v", found, err)
	}
	w.now = w.now.Add(24 * time.Hour)
	b, c := w.request("laptop", "sign"), w.request("ssh", "authenticate")
	p, done := w.mustRun()
	if len(p.Bindings.Subkeys) != 2 || done.TrustSequence != 3 || done.Records != 6 { // the adoption, three set-ups and two bindings
		t.Errorf("%d subkeys, sequence %d, %d records", len(p.Bindings.Subkeys), done.TrustSequence, done.Records)
	}
	w.wantSubkeys("after the third ceremony", a, b, c)
	w.now = w.now.Add(24 * time.Hour)
	d := w.request("desk", "authenticate")
	w.mustRun()
	w.wantSubkeys("after the fourth ceremony", a, b, c, d)
	if rep := w.clean("after the fourth ceremony"); rep.Records != 8 {
		t.Errorf("%d records", rep.Records)
	}
	if got := w.state(); got.Changes != 3 || len(got.Sets) != 4 {
		t.Errorf("%d changes, %d sets", got.Changes, len(got.Sets))
	}
}

// The saved plan runs the same way, and a plan that ran is never run again.
func TestASavedPlanOfASubkeyRunsOnceAndOnlyOnTheBundleItWasMadeFrom(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.request("daily", "sign")
	p, found := w.mustPlan()
	w.save(p, found)
	w.now = w.now.Add(2 * time.Hour)
	saved, err := ceremony.ReadSavedPlan(w.fs(), "history/"+p.Name+"/plan.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.run(saved, nil); err != nil {
		t.Fatalf("the saved plan: %v", err)
	}
	w.clean("after the saved plan")
	before := qsList(t, w.root)
	_, err = w.run(saved, nil)
	cgRefused(t, "the plan a second time", err, "plan-stale")
	if !maps.Equal(before, qsList(t, w.root)) {
		t.Error("the second run changed the bundle")
	}
}

// Everything that can fail before the attempt fails with nothing written, a reason, and the exit code of its kind.
func TestARunOfAChangeIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	t.Parallel()
	type tc struct {
		reason string
		change func(w *cgW)
	}
	for name, c := range map[string]tc{
		"the request changed": {"plan-stale", func(w *cgW) {
			w.putRequest("daily", exporttest.Request(w.t, w.state().Certificate, "sign", w.now.Add(-time.Minute)))
		}},
		"the delegation changed": {"wanted-changed", func(w *cgW) {
			w.card("other")
			w.write("want/delegations/daily.yaml", strings.Replace(string(w.read("want/delegations/daily.yaml")), "day-daily", "other", 1))
		}},
		"the card file changed": {"wanted-changed", func(w *cgW) {
			w.write("want/cards/day-daily.yaml", "version: 1\nserial: \"1000001\"\nkind: day-to-day\napplications: [openpgp]\n")
		}},
		"one more delegation is asked for": {"wanted-changed", func(w *cgW) { w.request("ssh", "authenticate") }},
		"the request is gone": {"wanted-changed", func(w *cgW) {
			if err := os.RemoveAll(filepath.Join(w.dir(), "requests", "daily")); err != nil {
				w.t.Fatal(err)
			}
		}},
		"the clock is behind the plan": {"clock-behind", func(w *cgW) { w.now = w.now.Add(-time.Second) }},
		"the plan is too old":          {"plan-too-old", func(w *cgW) { w.now = w.now.Add(ceremony.MaxChangePlanAge + time.Second) }},
		"the passphrase is wrong":      {"wrong-passphrase", func(w *cgW) { w.pass = []string{"not the passphrase of the key"} }},
		"the key directory is empty": {"key-file", func(w *cgW) {
			if err := os.Remove(filepath.Join(w.keyDir(), "A.openpgp.key.age")); err != nil {
				w.t.Fatal(err)
			}
		}},
		"the key file is damaged": {"key-file", func(w *cgW) {
			if err := os.WriteFile(filepath.Join(w.keyDir(), "A.openpgp.key.age"), []byte("nothing"), 0o600); err != nil {
				w.t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := cgNew(t)
			w.request("daily", "sign")
			// the cards that a change below names are set up before the plan, so that the change is the only thing that moves
			w.card("other")
			w.card("day-ssh")
			p, found := w.mustPlan()
			c.change(w)
			before := qsList(t, w.root)
			_, err := w.run(p, found)
			cgRefused(t, name, err, c.reason)
			if d := cgListDiff(before, qsList(t, w.root)); d != "" {
				t.Errorf("the refused run changed %s", d)
			}
		})
	}
	t.Run("another ceremony was first", func(t *testing.T) {
		t.Parallel()
		w := cgNew(t)
		w.request("daily", "sign")
		p, found := w.mustPlan()
		w.save(p, found)
		w.now = w.now.Add(time.Hour)
		w.mustRun()
		_, err := w.run(p, nil)
		cgRefused(t, "the older plan", err, "plan-stale")
	})
	t.Run("the person types another prefix", func(t *testing.T) {
		t.Parallel()
		w := cgNew(t)
		w.request("daily", "sign")
		p, found := w.mustPlan()
		w.typed = "00000000"
		if p.Prefix == w.typed {
			w.typed = "11111111"
		}
		before := qsList(t, w.root)
		if _, err := w.run(p, found); err == nil {
			t.Error("the run went on")
		}
		if d := cgListDiff(before, qsList(t, w.root)); d != "" || w.asks != 0 {
			t.Errorf("the run changed %s, and asked for %d passphrases", d, w.asks)
		}
	})
	t.Run("a person is asked for the passphrase again", func(t *testing.T) {
		t.Parallel()
		w := cgNew(t)
		w.request("daily", "sign")
		w.again, w.pass = true, []string{"a wrong passphrase", mgNewPass}
		w.mustRun()
		if w.asks != 2 {
			t.Errorf("%d asks", w.asks)
		}
	})
}

func cgListDiff(before, after map[string]string) string {
	for k, v := range after {
		if before[k] != v {
			return k
		}
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			return k
		}
	}
	return ""
}

// A saved plan whose file was edited is not what this program makes from the bundle, whatever was changed in it.
func TestAnEditedPlanOfASubkeyIsNeverRun(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	r := w.request("daily", "sign")
	p, _ := w.mustPlan()
	edit := func(change func(m map[string]any)) []byte {
		var m map[string]any
		dec := json.NewDecoder(bytes.NewReader(p.JSON))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		change(m)
		b, err := qmEncode(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sub := func(m map[string]any) map[string]any {
		return m["bindings"].(map[string]any)["subkeys"].([]any)[0].(map[string]any)
	}
	if again, err := ceremony.ReadPlanOut(edit(func(map[string]any) {})); err != nil || !bytes.Equal(again.JSON, p.JSON) {
		t.Fatalf("the control: %v", err)
	}
	for name, change := range map[string]func(m map[string]any){
		"another capability": func(m map[string]any) { sub(m)["capability"] = "authenticate" },
		"another card":       func(m map[string]any) { sub(m)["card"] = "other" },
		"another subkey":     func(m map[string]any) { sub(m)["fingerprint"] = strings.Repeat("ab", 20) },
		"another end":        func(m map[string]any) { sub(m)["ends"] = "2030-01-01T00:00:00Z" },
		"another digest to sign": func(m map[string]any) {
			m["signatures"].([]any)[0].(map[string]any)["tbs_sha256"] = strings.Repeat("ab", 32)
		},
		"another number": func(m map[string]any) { m["trust_sequence"] = 7 },
		"another certificate": func(m map[string]any) {
			m["bindings"].(map[string]any)["certificate_sha256"] = strings.Repeat("ab", 32)
		},
		"another record before it": func(m map[string]any) { m["last_record_sha256"] = strings.Repeat("ab", 32) },
		"another input":            func(m map[string]any) { m["inputs"].([]any)[0].(map[string]any)["sha256"] = strings.Repeat("ab", 32) },
		"nothing to bind":          func(m map[string]any) { m["applies"], m["signatures"] = []any{}, []any{} },
		"one more member":          func(m map[string]any) { m["bindings"].(map[string]any)["touches"] = 1 },
		"an adoption too":          func(m map[string]any) { m["adoption"] = map[string]any{"label": "A"} },
		"a birth":                  func(m map[string]any) { m["births"] = []any{map[string]any{"kind": "openpgp"}} },
	} {
		raw := edit(change)
		bad, err := ceremony.ReadPlanOut(raw)
		if err != nil {
			continue // the reader refuses the form, and no run sees the plan
		}
		before := qsList(t, w.root)
		if _, err := w.run(bad, &ceremony.Found{Wanted: nil}); err == nil {
			t.Errorf("%s: the plan ran", name)
		}
		_, found := w.mustPlan()
		if _, err := w.run(bad, found); err == nil {
			t.Errorf("%s: the plan ran", name)
		}
		if d := cgListDiff(before, qsList(t, w.root)); d != "" {
			t.Errorf("%s: the run changed %s", name, d)
		}
	}
	if w.asks != 0 {
		t.Errorf("the passphrase was asked for %d times", w.asks)
	}
	w.mustRun()
	w.wantSubkeys("the plan itself", r)
}

// A request that is not good binds nothing, and the text says which check refused it.
func TestARequestThatIsRefusedMakesNoPlan(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change func(w *cgW, r *exporttest.SubkeyRequest)
		reason []string
	}{
		"another capability than the delegation": {func(w *cgW, _ *exporttest.SubkeyRequest) { w.delegation("daily", "authenticate") }, []string{"request-refused", "policy"}},
		"the subkey file was changed": {func(w *cgW, r *exporttest.SubkeyRequest) {
			b := bytes.Clone(r.Subkey)
			b[len(b)-1] ^= 1
			w.write("requests/daily/daily.subkey.pgp", string(b))
		}, []string{"request-refused", "request-mismatch"}},
		"no proof": {func(w *cgW, _ *exporttest.SubkeyRequest) {
			if err := os.Remove(filepath.Join(w.dir(), "requests/daily/daily.proof.json")); err != nil {
				w.t.Fatal(err)
			}
		}, []string{"request-refused"}},
		"a store that the policy does not allow": {func(w *cgW, _ *exporttest.SubkeyRequest) { w.write("ritueel.yaml", aoSettings) }, []string{"request-refused"}},
		"one subkey for two delegations": {func(w *cgW, r *exporttest.SubkeyRequest) {
			w.delegation("other", "sign")
			w.putRequest("other", r)
		}, []string{"binding-refused"}},
		"made for another key": {func(w *cgW, _ *exporttest.SubkeyRequest) {
			k := exporttest.Make(w.t, exporttest.Spec{Variant: 3, Identities: []exporttest.Identity{{Name: "Other", Email: "other@example.org"}}, PublicOnly: true})
			w.putRequest("daily", exporttest.Request(w.t, k.File, "sign", w.now.Add(-time.Minute)))
		}, []string{"request-refused", "unknown-primary"}},
	} {
		w := cgNew(t)
		r := w.request("daily", "sign")
		c.change(w, r)
		_, _, err := w.plan()
		cgRefused(t, name, err, c.reason[0])
		if len(c.reason) > 1 && !strings.Contains(err.Error(), "("+c.reason[1]+")") {
			t.Errorf("%s: %v, want the code %s", name, err, c.reason[1])
		}
	}
}

// The plan in words names what a person must compare, and says what a key in a file is.
func TestThePlanOfASubkeyInWords(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	r := w.request("daily", "sign")
	p, _ := w.mustPlan()
	text := strings.Join(p.Words(), "\n")
	var grouped []string
	for i := 0; i < len(r.Fingerprint); i += 4 {
		grouped = append(grouped, r.Fingerprint[i:i+4])
	}
	for _, want := range []string{
		"adds 1 subkey to the adopted key A of the bundle: ECDSA P-384, fingerprint", "writes trust set number 2", "for the delegation daily and the card day-daily, capability sign",
		"compare this fingerprint", "nothing proves that it is on the card day-daily", "limit: " + ceremony.AcceptedChangeLimit, "plan digest " + p.SHA256, "touches: 0",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the words lack %q:\n%s", want, text)
		}
	}
	if flat := strings.ToLower(strings.NewReplacer(" ", "").Replace(text)); !strings.Contains(flat, strings.Join(grouped, "")) {
		t.Errorf("the words lack the fingerprint of the subkey:\n%s", text)
	}
	if len(p.Plan.Signatures) != 1 || p.BindSignatures[0].Kind != files.KindSubkeyBinding {
		t.Errorf("the plan reads as %+v", p.Plan)
	}
}
