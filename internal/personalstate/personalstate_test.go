package personalstate_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate"
)

// Read, on bundles that real adoptions made: the state of a clean bundle field by field, each stage of its error with what comes back
// together with the error, and the bundles that agree with the history and not with themselves. The adoptions are made once.
func TestQuRead(t *testing.T) {
	key := quKeyOf(t, 0)
	bundle := quAdopt(t, key)
	other := quKeyOf(t, 1)
	otherBundle := quAdopt(t, other)
	read := func(t *testing.T, dir string) (*personalstate.State, error) {
		t.Helper()
		return personalstate.Read(context.Background(), quFS(t, dir))
	}
	stageOf := func(t *testing.T, err error, want personalstate.Stage) *personalstate.Error {
		t.Helper()
		var pe *personalstate.Error
		if !errors.As(err, &pe) || pe.Stage != want {
			t.Fatalf("the error is %v (%T), want a stage %d", err, err, want)
		}
		return pe
	}

	t.Run("a clean adopted bundle, every field against the bundle", func(t *testing.T) {
		before := quListing(t, bundle)
		st, err := read(t, bundle)
		if err != nil {
			t.Fatal(err)
		}
		recPath, folder := quRecordPath(t, bundle)
		recBytes := quRead(t, recPath)
		root, err := files.ReadRootJSON(quRead(t, filepath.Join(bundle, "roots", "A", "root.json")))
		if err != nil {
			t.Fatal(err)
		}
		dir, pgp, _ := quTrust(t, bundle)
		end, _ := time.Parse(time.RFC3339, quEnd)
		if st.Records != 1 || st.Last != quSum(recBytes) || st.AttemptOpen || len(st.Unfinished) != 0 {
			t.Errorf("the history: %d %s %v %v", st.Records, st.Last, st.AttemptOpen, st.Unfinished)
		}
		if st.Adoption != filepath.Base(folder) || st.AdoptionSHA256 != quSum(recBytes) {
			t.Errorf("the adoption: %q %s", st.Adoption, st.AdoptionSHA256)
		}
		if st.Label != "A" || st.Fingerprint != key.Fingerprint || len(st.Fingerprint) != 40 || st.Fingerprint != strings.ToLower(st.Fingerprint) {
			t.Errorf("the key: %q %q", st.Label, st.Fingerprint)
		}
		if !st.Created.Equal(exporttest.Epoch) || st.Created.Location() != time.UTC {
			t.Errorf("created %v (%v)", st.Created, st.Created.Location())
		}
		if st.Revoked || !st.HasEnd || !st.End.Equal(end) || st.End.Location() != time.UTC {
			t.Errorf("the end: revoked %v, has %v, %v (%v)", st.Revoked, st.HasEnd, st.End, st.End.Location())
		}
		if !slices.Equal(st.UserIDs, key.UserIDs) || len(st.UserIDs) != 1 {
			t.Errorf("the user IDs: %q, want %q", st.UserIDs, key.UserIDs)
		}
		if len(st.Revocations) != 2 || st.Revocations["compromised"] != root.Revocations["compromised"] || st.Revocations["superseded"] != root.Revocations["superseded"] {
			t.Errorf("the revocations: %v, root.json holds %v", st.Revocations, root.Revocations)
		}
		if st.SetDir != "trust/"+filepath.Base(dir) || st.SetDir != "trust/"+personalset.SetName(1, quSum(st.Certificate)) {
			t.Errorf("the set: %q", st.SetDir)
		}
		rec, err := files.ReadRecord(recBytes)
		if err != nil {
			t.Fatal(err)
		}
		listed := ""
		for _, a := range rec.Artifacts {
			if a.Path == st.SetDir+"/"+key.Fingerprint+".pgp" {
				listed = a.SHA256
			}
		}
		if string(st.Certificate) != string(quRead(t, pgp)) || quSum(st.Certificate) != listed {
			t.Errorf("the certificate is not the file of the set that the record lists (%q)", listed)
		}
		// the state shares nothing with the bundle or with a later state
		st.Certificate[0] ^= 0xff
		again, err := read(t, bundle)
		if err != nil || again.Certificate[0] == st.Certificate[0] {
			t.Errorf("a changed state changes the next one: %v", err)
		}
		if after := quListing(t, bundle); !slices.Equal(before, after) {
			t.Errorf("Read changed the bundle:\n%v\n%v", before, after)
		}
	})

	// Each stage of the error, and what comes back with it.
	t.Run("the history fails: stage 1, the report, and an empty state", func(t *testing.T) {
		b := quCopy(t, bundle)
		_, pgp, _ := quTrust(t, b)
		quWrite(t, pgp, append(quRead(t, pgp)[:10:10], 0xff))
		st, err := read(t, b)
		pe := stageOf(t, err, personalstate.StageHistory)
		if pe.Report == nil || pe.Report.Clean() || len(pe.Report.Failing()) == 0 || !strings.HasPrefix(pe.Reason, "the history is not clean: ") || pe.Error() != pe.Reason {
			t.Errorf("the report and the words: %+v", pe)
		}
		if st != nil {
			t.Errorf("a state comes back with an error: %+v", st)
		}
		if !reflect.DeepEqual(pe.Unverified, personalstate.Unverified{}) {
			t.Errorf("a history that fails settled something: %+v", pe.Unverified)
		}
	})
	t.Run("not personal: stage 2, with the history facts and nothing of a key", func(t *testing.T) {
		st, err := read(t, quCompany(t))
		pe := stageOf(t, err, personalstate.StageApplicable)
		if !errors.Is(err, personalstate.ErrNotPersonal) || errors.Is(err, personalstate.ErrNoAdoption) || pe.Report != nil {
			t.Errorf("the cause: %v", err)
		}
		if pe.Reason != "this is not a personal bundle: it holds a root list, and only a personal bundle holds an adopted key" {
			t.Errorf("the words: %q", pe.Reason)
		}
		u := pe.Unverified
		if st != nil || u.Records == 0 || u.Last == "" || u.Label != "" || u.Fingerprint != "" {
			t.Errorf("the state %+v and what was settled %+v", st, u)
		}
	})
	t.Run("no adoption: an empty history", func(t *testing.T) {
		b := quCopy(t, bundle)
		for _, d := range []string{"history", "trust", "roots"} {
			if err := os.RemoveAll(filepath.Join(b, d)); err != nil {
				t.Fatal(err)
			}
		}
		st, err := read(t, b)
		_ = stageOf(t, err, personalstate.StageApplicable)
		if !errors.Is(err, personalstate.ErrNoAdoption) || errors.Is(err, personalstate.ErrNotPersonal) || err.Error() != "this personal bundle has no completed adoption of a key" {
			t.Errorf("the cause: %v", err)
		}
		if st != nil || !reflect.DeepEqual(pe0(err).Unverified, personalstate.Unverified{}) {
			t.Errorf("the state %+v and what was settled %+v", st, pe0(err).Unverified)
		}
	})
	noAdoption := []struct {
		name  string
		edit  func(rec *files.Record)
		stage personalstate.Stage
	}{
		{"a record whose key is not in software", func(rec *files.Record) { rec.Root.Store = "piv" }, personalstate.StageApplicable},
		{"a record with no revocations", func(rec *files.Record) { rec.Revocations = nil }, personalstate.StageApplicable},
		// the history refuses these two before this package looks at the record
		{"a record with no fingerprint", func(rec *files.Record) { rec.Root.OpenPGP = "" }, personalstate.StageHistory},
		{"a record with no root", func(rec *files.Record) { rec.Root = nil }, personalstate.StageHistory},
	}
	for _, c := range noAdoption {
		t.Run("no adoption: "+c.name, func(t *testing.T) {
			b := quCopy(t, bundle)
			quEditRecord(t, b, c.edit)
			st, err := read(t, b)
			_ = stageOf(t, err, c.stage)
			u := pe0(err).Unverified
			if st != nil {
				t.Errorf("a state comes back with an error: %+v", st)
			}
			if c.stage == personalstate.StageApplicable && (!errors.Is(err, personalstate.ErrNoAdoption) || u.Label != "" || u.Fingerprint != "" || u.Records != 1 || u.Last == "") {
				t.Errorf("%v %+v", err, u)
			}
		})
	}

	// The files of the bundle disagree with the record, with the history clean: stage 3, and the state holds what was settled.
	listedOnly := func(path string) func(t *testing.T, b string) {
		return func(t *testing.T, b string) { quSetListed(t, b, path, nil, true) }
	}
	filesCases := []struct {
		name  string
		edit  func(t *testing.T, b string)
		words string
	}{
		{"the record lists no root file", listedOnly("roots/A/root.json"), "the record lists no root file of the adopted key"},
		{"a record of a test key and a root file of none", func(t *testing.T, b string) {
			quEditRecord(t, b, func(rec *files.Record) { rec.Root.Test = true })
		}, "do not say the same about the test mark"},
		{"a root file of a test key and a record of none", func(t *testing.T, b string) { quRootMap(t, b, func(m map[string]any) { m["test"] = true }) },
			"do not say the same about the test mark"},
		{"root file of another fingerprint", func(t *testing.T, b string) {
			quRootMap(t, b, func(m map[string]any) { m["openpgp_fingerprint"] = strings.Repeat("a", 40) })
		}, "the root file is not the one of the adopted key that the record names"},
		{"root file not marked adopted", func(t *testing.T, b string) { quRootMap(t, b, func(m map[string]any) { delete(m, "adopted") }) },
			"the root file is not the one of the adopted key that the record names"},
		{"root file with other revocations", func(t *testing.T, b string) {
			quRootMap(t, b, func(m map[string]any) { m["revocations"].(map[string]any)["retired"] = strings.Repeat("b", 64) })
		}, "the root file lists other revocations than the record does"},
		{"root file with another creation time than the certificate", func(t *testing.T, b string) {
			quRootMap(t, b, func(m map[string]any) { m["openpgp_created"] = "2023-11-14T22:13:21Z" })
		}, "the certificate is not of the key that the root file names"},
	}
	for _, c := range filesCases {
		t.Run("stage 3: "+c.name, func(t *testing.T) {
			b := quCopy(t, bundle)
			c.edit(t, b)
			st, err := read(t, b)
			pe := stageOf(t, err, personalstate.StageFiles)
			if !strings.Contains(pe.Reason, c.words) {
				t.Errorf("the words: %q, want %q", pe.Reason, c.words)
			}
			if pe.Report != nil || errors.Is(err, personalstate.ErrNotPersonal) || errors.Is(err, personalstate.ErrNoAdoption) {
				t.Errorf("the error carries a report or a cause of another stage: %+v", pe)
			}
			// no state comes back; what was settled is the claim of the record, marked as not verified
			if st != nil {
				t.Errorf("a state comes back with an error: %+v", st)
			}
			if u := pe.Unverified; u.Records != 1 || u.Last == "" || u.Label != "A" || u.Fingerprint != key.Fingerprint || u.AttemptOpen {
				t.Errorf("what was settled: %+v", u)
			}
			quWordsClean(t, pe.Reason)
			for _, bad := range []string{"/", ".json", ".pgp", ".asc", "roots", key.Fingerprint, "A/"} {
				if strings.Contains(pe.Reason, bad) {
					t.Errorf("the words of stage 3 hold %q: %q", bad, pe.Reason)
				}
			}
		})
	}

	// The history already holds the trust set to the record: the files that follow are refused at the stage 1, so the checks of this
	// package for them are reached only when a file changes after the history read it (below).
	historyRefuses := map[string]func(t *testing.T, b string){
		"the record lists no certificate": func(t *testing.T, b string) {
			_, pgp, _ := quTrust(t, b)
			quSetListed(t, b, "trust/"+filepath.Base(filepath.Dir(pgp))+"/"+filepath.Base(pgp), nil, true)
		},
		"the armoured file is not the armoured certificate, with the record rewritten to match": func(t *testing.T, b string) {
			_, _, asc := quTrust(t, b)
			nb := quRead(t, asc)
			nb[len(nb)/2] ^= 1
			quWrite(t, asc, nb)
			quSetListed(t, b, "trust/"+filepath.Base(filepath.Dir(asc))+"/"+filepath.Base(asc), nb, false)
		},
		"a certificate of another key under the names of this one": func(t *testing.T, b string) {
			_, pgp, _ := quTrust(t, b)
			_, op, _ := quTrust(t, otherBundle)
			quPutCertificate(t, b, strings.TrimSuffix(filepath.Base(pgp), ".pgp"), quRead(t, op))
		},
		"the certificate of another key under its own names": func(t *testing.T, b string) {
			_, op, _ := quTrust(t, otherBundle)
			quPutCertificate(t, b, other.Fingerprint, quRead(t, op))
		},
	}
	for name, edit := range historyRefuses {
		t.Run("stage 1, the history refuses: "+name, func(t *testing.T) {
			b := quCopy(t, bundle)
			edit(t, b)
			st, err := read(t, b)
			pe := stageOf(t, err, personalstate.StageHistory)
			if pe.Report == nil || pe.Report.Clean() || st != nil || !reflect.DeepEqual(pe.Unverified, personalstate.Unverified{}) {
				t.Errorf("%+v %+v", pe, st)
			}
		})
	}

	// The history reads every root.json that a completed ceremony lists, so it refuses these first. The words of this package for a root
	// file that is not of the form that ritueel writes are therefore not reached: the bytes it reads are held to the digest that the record
	// lists, and the history has read those bytes.
	for name, c := range map[string]struct {
		edit  func(m map[string]any)
		words string
	}{
		"root file of another label": {func(m map[string]any) { m["label"] = "B" }, "it lists a root.json of another label than its folder"},
		"root file with a creation time that is not a time": {func(m map[string]any) { m["openpgp_created"] = "yesterday" },
			"it lists a root.json that cannot be read: root.json: member openpgp_created:"},
	} {
		t.Run("stage 1, the history refuses: "+name, func(t *testing.T) {
			b := quCopy(t, bundle)
			quRootMap(t, b, c.edit)
			st, err := read(t, b)
			pe := stageOf(t, err, personalstate.StageHistory)
			if pe.Report == nil || st != nil || !reflect.DeepEqual(pe.Unverified, personalstate.Unverified{}) {
				t.Fatalf("%+v %+v", pe, st)
			}
			if pe.Reason != "the history is not clean: 1 findings fail it" || len(pe.Report.Findings) != 1 ||
				pe.Report.Findings[0].Code != history.RecordInvalid || !strings.HasPrefix(pe.Report.Findings[0].Detail, c.words) {
				t.Errorf("%q %+v", pe.Reason, pe.Report.Findings)
			}
		})
	}

	t.Run("an open attempt", func(t *testing.T) {
		b := quCopy(t, bundle)
		_, folder := quRecordPath(t, b)
		for _, n := range []string{"20261121T000000Z-apply", "20261122T000000Z-apply"} {
			if err := os.MkdirAll(filepath.Join(b, "history", n), 0o755); err != nil {
				t.Fatal(err)
			}
			quWrite(t, filepath.Join(b, "history", n, "attempt.json"), quRead(t, filepath.Join(folder, "attempt.json")))
		}
		st, err := read(t, b)
		if err != nil {
			t.Fatal(err)
		}
		if !st.AttemptOpen || !slices.Equal(st.Unfinished, []string{"20261121T000000Z-apply", "20261122T000000Z-apply"}) || st.Records != 1 || st.Certificate == nil {
			t.Errorf("the state: %+v", st)
		}
	})
	t.Run("two records, a closing record and then the adoption: the newest completed adoption", func(t *testing.T) {
		b := quCopy(t, bundle)
		closing, folder, adoption := quCloseAndAdoptAgain(t, b, key)
		if closing == adoption {
			t.Fatal("the two records have the same digest")
		}
		st, err := read(t, b)
		if err != nil {
			t.Fatal(err)
		}
		if st.Records != 2 || st.Last != adoption || st.Last == closing || st.Adoption != folder || st.AdoptionSHA256 != adoption || st.Fingerprint != key.Fingerprint {
			t.Errorf("the state: records %d last %s adoption %s %s", st.Records, st.Last, st.Adoption, st.AdoptionSHA256)
		}
		if st.CompletedApplies != 1 || len(st.Closed) != 1 || !st.Closed[0].BeforeAdoption || !slices.Equal(st.Chain, []string{closing, adoption}) || st.Certificate == nil || st.AttemptOpen {
			t.Errorf("the chain %v, completed %d, closed %v", st.Chain, st.CompletedApplies, st.Closed)
		}
		if st.Facts == nil || st.Facts.Phase() != personalstate.PhaseAdoptedClosed {
			t.Errorf("the phase: %+v", st.Facts)
		}
	})
	t.Run("two records, made by hand, that list one set: the history refuses, and there is no state", func(t *testing.T) {
		b := quCopy(t, bundle)
		dir, _, _ := quTrust(t, b)
		first, second, _ := quSecondRecord(t, b)
		st, err := read(t, b)
		pe := stageOf(t, err, personalstate.StageHistory)
		if st != nil || errors.Is(err, personalstate.ErrNotJudged) || pe.Report == nil || pe.Report.Clean() || !reflect.DeepEqual(pe.Unverified, personalstate.Unverified{}) {
			t.Errorf("%+v %v (first %s second %s)", st, err, first, second)
		}
		// the one finding is the set that two records list, at the set
		var got []string
		for _, f := range pe.Report.Findings {
			got = append(got, string(f.Code)+" "+f.Path+": "+f.Detail)
		}
		want := "personal-set-invalid trust/" + filepath.Base(dir) + ": the set is listed by records at different places of the history; a personal set is written by one ceremony"
		if !slices.Equal(got, []string{want}) {
			t.Errorf("the findings %q, want %q", got, want)
		}
	})
	t.Run("two adoptions that list a set each: the history holds, the bundle is not judged, and there is no state", func(t *testing.T) {
		b := quCopy(t, bundle)
		first, second, folder, set := quSecondAdoption(t, b)
		st, err := read(t, b)
		pe := stageOf(t, err, personalstate.StageApplicable)
		if st != nil || !errors.Is(err, personalstate.ErrNotJudged) || errors.Is(err, personalstate.ErrNoAdoption) || pe.Report != nil || pe.Unverified.Records != 2 || pe.Unverified.Last != second ||
			pe.Unverified.Fingerprint != "" || pe.Unverified.Label != "" || pe.Reason != "a ceremony record stands that this version does not judge" {
			t.Errorf("%+v %v %+v (first %s second %s %s %s)", st, err, pe.Unverified, first, second, folder, set)
		}
	})
	t.Run("a closing record after the adoption: a newer record that is no adoption leaves the adoption the newest", func(t *testing.T) {
		b := quCopy(t, bundle)
		_, src := quRecordPath(t, b)
		adopted := quFolderDigest(t, filepath.Join(src, "record.json"))
		// a later run that stopped: its folder has the attempt and the plan, and no record; it is closed with the command
		name := "20261121T000000Z-apply"
		quCopyTo(t, src, filepath.Join(b, "history", name))
		dst := filepath.Join(b, "history", name)
		if err := os.Remove(filepath.Join(dst, "record.json")); err != nil {
			t.Fatal(err)
		}
		plan, err := files.ReadPlan(quRead(t, filepath.Join(dst, "plan.json")))
		if err != nil {
			t.Fatal(err)
		}
		// the run is a later one, which names no root, signs nothing and names the next trust set, so that nothing of it stands
		two := int64(2)
		plan.Ceremony, plan.Root, plan.Signatures, plan.TrustSequence = name, nil, nil, &two
		pb, err := plan.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		quWrite(t, filepath.Join(dst, "plan.json"), pb)
		att, err := files.ReadAttempt(quRead(t, filepath.Join(dst, "attempt.json")))
		if err != nil {
			t.Fatal(err)
		}
		att.Ceremony, att.PlanSHA256, att.Root = name, files.Digest(pb), ""
		ab, err := att.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		quWrite(t, filepath.Join(dst, "attempt.json"), ab)
		code, out, e := quRun(t, quClock.Add(48*time.Hour), "--dir", b, "--output", "json", "close", name, "--reason", "the run was stopped", "--confirm", quFolderDigest(t, filepath.Join(b, "history", name, "plan.json")))
		if code != cli.ExitOK {
			t.Fatalf("the close: (%d) %s %s", int(code), out, e)
		}
		_, closing := quNewest(t, b, "-close-")
		st, err := read(t, b)
		if err != nil {
			t.Fatal(err)
		}
		if st.Records != 2 || st.Last != closing || st.AdoptionSHA256 != adopted || st.Adoption != filepath.Base(src) || len(st.Closed) != 1 || st.CompletedApplies != 1 || st.Fingerprint != key.Fingerprint {
			t.Errorf("the state: records %d last %s adoption %s %s closed %v", st.Records, st.Last, st.Adoption, st.AdoptionSHA256, st.Closed)
		}
		if st.Facts == nil || st.Facts.Phase() != personalstate.PhaseAdoptedClosed {
			t.Errorf("the phase: %+v", st.Facts)
		}
	})
	t.Run("a certificate that is revoked, and one that ends when the adopted key ends", func(t *testing.T) {
		b := quCopy(t, bundle)
		end, _ := time.Parse(time.RFC3339, quEnd)
		quSwapCertificate(t, b, exporttest.Spec{Revoked: true, EndsAfter: end.Sub(exporttest.Epoch)})
		st, err := read(t, b)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Revoked || !st.HasEnd || !st.End.Equal(end) {
			t.Errorf("revoked %v, end %v %v", st.Revoked, st.HasEnd, st.End)
		}
		c := quCopy(t, bundle)
		quSwapCertificate(t, c, exporttest.Spec{EndsAfter: end.Sub(exporttest.Epoch) - 24*time.Hour})
		st, err = read(t, c)
		if err != nil || st.Revoked || !st.HasEnd || !st.End.Equal(end.Add(-24*time.Hour)) {
			t.Errorf("an earlier end: %v %+v", err, st)
		}
	})
	t.Run("a user ID that is revoked is not live", func(t *testing.T) {
		b := quCopy(t, bundle)
		quSwapCertificate(t, b, exporttest.Spec{
			EndsAfter: time.Date(2029, 11, 20, 0, 0, 0, 0, time.UTC).Sub(exporttest.Epoch),
			Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"},
				{Name: "Dropped Name", Email: "dropped@example.org", Revoke: true}, {Name: "Second Name", Email: "second@example.org"}},
		})
		st, err := read(t, b)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"Quokka Tester <quokka@example.org>", "Second Name <second@example.org>"}; !slices.Equal(st.UserIDs, want) {
			t.Errorf("the user IDs: %q, want %q", st.UserIDs, want)
		}
	})

	t.Run("a file that is changed after the history read it is not taken", func(t *testing.T) {
		setDir, _, _ := quTrust(t, bundle)
		cert := "trust/" + filepath.Base(setDir) + "/" + key.Fingerprint + ".pgp"
		wantSeen := map[string][]string{
			"roots/A/root.json": {"the root file of the adopted key is not the file that the record lists"},
			cert: {
				"the personal trust set is not whole: its certificate is not the certificate that the record holds",
				"the certificate is not the file that the record lists",
			},
		}
		// the change is a bit of the file, or, for the certificate, another certificate of the same key that is just as whole: only the
		// digest that the record holds can say that it is not the file
		revoked := quCertificateOf(t, exporttest.Spec{Revoked: true})
		for target, want := range wantSeen {
			var seen []string
			for from := 1; from <= 6; from++ {
				change := func(b []byte) []byte { c := append([]byte(nil), b...); c[len(c)/2] ^= 1; return c }
				if target == cert {
					change = func([]byte) []byte { return revoked }
				}
				ch := &quChange{target: target, from: from, change: change}
				st, err := personalstate.Read(context.Background(), &quChangingFS{FS: quFS(t, bundle), state: ch})
				if err == nil {
					if ch.served {
						t.Errorf("%s changed from its read %d on: no error, and a state of %+v", target, from, st)
					}
					continue
				}
				var pe *personalstate.Error
				if errors.As(err, &pe) && pe.Stage == personalstate.StageFiles {
					if !slices.Contains(seen, pe.Reason) {
						seen = append(seen, pe.Reason)
					}
					if st != nil {
						t.Errorf("%s from %d: a state with a file that was not held to the record: %+v", target, from, st)
					}
				}
			}
			for _, w := range want {
				if !slices.Contains(seen, w) {
					t.Errorf("%s: no read gave %q; they gave %q", target, w, seen)
				}
			}
		}
	})

	t.Run("a context that is ended is a fault of the run and not an Error", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		st, err := personalstate.Read(ctx, quFS(t, bundle))
		var pe *personalstate.Error
		if err == nil || errors.As(err, &pe) || st != nil {
			t.Errorf("(%v, %v)", st, err)
		}
	})
}

// pe0 is the *Error of an error that must be one.
func pe0(err error) *personalstate.Error {
	var pe *personalstate.Error
	if !errors.As(err, &pe) {
		panic("not an *Error")
	}
	return pe
}

// quWordsClean fails when the words of a refusal hold a path of the machine or the name of a package or a code.
func quWordsClean(t *testing.T, s string) {
	t.Helper()
	for _, bad := range []string{"/tmp", "/home", "software:", "openpgp:", "history:", "personalset:", "fsx:", "0x", "%!"} {
		if strings.Contains(s, bad) {
			t.Errorf("the words hold %q: %q", bad, s)
		}
	}
}
