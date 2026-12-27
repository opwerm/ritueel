//go:build linux

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalset"
)

// quRewriteMap changes the members of the root.json of the adopted key, as a JSON object, writes it back, and writes into the record
// the digest of the new bytes, so that the record agrees with the file. The bytes are what a program that sorts the keys writes,
// and no check of ritueel is made on them, so a member that ritueel never writes can be put in.
func quRewriteMap(t *testing.T, bundle string, edit func(m map[string]any)) {
	t.Helper()
	p := filepath.Join(bundle, "roots", "A", "root.json")
	var m map[string]any
	if err := json.Unmarshal(quRead(t, p), &m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, p, b)
	quListedDigest(t, bundle, "roots/A/root.json", b)
}

// quListedDigest writes into the record the digest of b for the artifact at the path.
func quListedDigest(t *testing.T, bundle, path string, b []byte) {
	t.Helper()
	rp := quRecordPath(t, bundle)
	rec, err := files.ReadRecord(quRead(t, rp))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i, a := range rec.Artifacts {
		if a.Path == path {
			rec.Artifacts[i].SHA256, found = files.Digest(b), true
		}
	}
	if !found {
		t.Fatalf("the record lists no %s", path)
	}
	rb, err := rec.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, rp, rb)
}

// quCloseAndAdoptAgain makes the bundle of the case hold a real chain of two records that this version judges: the adoption is made to look like a run
// that stopped (its record, root file and trust set are taken away), its attempt is closed with the command, and the key is adopted again in the same
// bundle under a fresh key directory. The chain is a closing record and then one completed adoption. The key directory of the case becomes a copy of
// the fresh one, and the instants of the runs of the case are put after the second adoption. It returns the digests of the closing record (the older)
// and of the adoption record (the newest).
func quCloseAndAdoptAgain(t *testing.T, c *quCase) (closing, adoption string) {
	t.Helper()
	name := agStop(t, c.bundle)
	planDigest := agDigestOf(t, filepath.Join(c.bundle, "history", name, "plan.json"))
	t1, t2 := apClock.Add(10*time.Second), apClock.Add(20*time.Second)
	if cl := agClose(t, c.bundle, name, planDigest, t1); cl.code != ExitOK {
		t.Fatalf("the close: (%d, %q, %q)", int(cl.code), cl.stdout, cl.stderr)
	}
	closing = agClosingRecord(t, c.bundle)
	export := aiExport(t, "key.gpg", c.fx.file)
	keys := apKeys(t)
	_, _, run := agAdopt(t, c.bundle, export, keys, t2)
	if run.code != ExitOK {
		t.Fatalf("the second adoption: (%d, %q, %q)", int(run.code), run.stdout, run.stderr)
	}
	adoption, _ = apObject(t, run.stdout)["record"].(map[string]any)["sha256"].(string)
	if len(adoption) != 64 || adoption == closing {
		t.Fatalf("the digest of the second adoption: %q", adoption)
	}
	if err := os.RemoveAll(c.keys); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(c.keys, 0o700); err != nil {
		t.Fatal(err)
	}
	rcCopyTree(t, keys, c.keys)
	c.copy = c.keys
	c.runs = 1
	return closing, adoption
}

// quSecondRecord adds a second record of an adoption to the bundle, chained to the first, that lists a set of its own: the files of the first set again at the
// next trust number, in a folder of their own, with the plan and the attempt of its own ceremony (a record that listed the set of the first would be refused by
// the history, as personal-set-invalid). The history is clean with two records, and the newest is the copy; the chain holds two adoptions, which this version
// does not judge (record-not-judged).
func quSecondRecord(t *testing.T, bundle string) (first, second string) {
	t.Helper()
	src := filepath.Dir(quRecordPath(t, bundle))
	name := "20261121T100000Z-apply"
	dst := filepath.Join(bundle, "history", name)
	rcCopyTree(t, src, dst)
	b1 := quRead(t, filepath.Join(src, "record.json"))
	rec, err := files.ReadRecord(b1)
	if err != nil {
		t.Fatal(err)
	}
	pgp, _ := quTrust(t, bundle)
	set := personalset.SetName(rec.TrustSequence+1, files.Digest(quRead(t, pgp)))
	if err := os.MkdirAll(filepath.Join(bundle, "trust", set), 0o755); err != nil {
		t.Fatal(err)
	}
	oldSet := "trust/" + filepath.Base(filepath.Dir(pgp)) + "/"
	for i, a := range rec.Artifacts {
		if rest, ok := strings.CutPrefix(a.Path, oldSet); ok {
			rec.Artifacts[i].Path = "trust/" + set + "/" + rest
			quWrite(t, filepath.Join(bundle, rec.Artifacts[i].Path), quRead(t, filepath.Join(bundle, a.Path)))
		}
	}
	slices.SortFunc(rec.Artifacts, func(a, b files.FileRef) int { return strings.Compare(a.Path, b.Path) })
	plan, err := files.ReadPlan(quRead(t, filepath.Join(dst, "plan.json")))
	if err != nil {
		t.Fatal(err)
	}
	seq := rec.TrustSequence + 1
	plan.Ceremony, plan.TrustSequence = name, &seq
	pb, err := plan.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, filepath.Join(dst, "plan.json"), pb)
	att, err := files.ReadAttempt(quRead(t, filepath.Join(dst, "attempt.json")))
	if err != nil {
		t.Fatal(err)
	}
	att.Ceremony, att.PlanSHA256 = name, files.Digest(pb)
	ab, err := att.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, filepath.Join(dst, "attempt.json"), ab)
	rec.Ceremony, rec.PrevRecordSHA256, rec.TrustSequence = name, files.Digest(b1), seq
	rec.PlanSHA256, rec.AttemptSHA256 = files.Digest(pb), files.Digest(ab)
	nb, err := rec.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, filepath.Join(dst, "record.json"), nb)
	return files.Digest(b1), files.Digest(nb)
}

// B, the bundle. A copy whole and right is held to a bundle that is not the one it was made for or that was changed: each member of
// root.json, the certificate and the armoured file of the trust set, a second record, an open attempt and the bundle of another
// adoption. None passes.
func quFalsePassBundle(t *testing.T, fx *quFixtures) {
	step7 := quRes(quPassed, quNotRun, quNotRun, quNotRun, quNotRun, quNotRun, quFailed)
	history := quRes(quFailed, quNotRun, quNotRun, quNotRun, quNotRun, quNotRun, quNotRun)
	rootEdit := func(edit func(m map[string]any)) func(*testing.T, *quCase) {
		return func(t *testing.T, c *quCase) { quRewriteMap(t, c.bundle, edit) }
	}
	named := "the root file is not the one of the adopted key that the record names"
	// a root.json that ritueel does not write, listed by a record, already fails the history: step 1 refuses
	unread := "the history is not clean"
	specs := []quSpec{
		{name: "root.json: the version", edit: rootEdit(func(m map[string]any) { m["version"] = 2 }), res: history, codes: "[history not-run]", step: 1, words: unread},
		{name: "root.json: the label", edit: rootEdit(func(m map[string]any) { m["label"] = "B" }), res: history, codes: "[history not-run]", step: 1, words: unread},
		{name: "root.json: the label in lower case", edit: rootEdit(func(m map[string]any) { m["label"] = "a" }), res: history, codes: "[history not-run]", step: 1, words: unread},
		{name: "root.json: the store", edit: rootEdit(func(m map[string]any) { m["store"] = "piv" }), res: history, codes: "[history not-run]", step: 1, words: unread},
		{name: "root.json: the test mark", edit: rootEdit(func(m map[string]any) { m["test"] = true }), res: step7, codes: "[not-run trust-set]", step: 7, words: "the root file and the record do not say the same about the test mark"},
		{name: "root.json: the adoption mark false", edit: rootEdit(func(m map[string]any) { m["adopted"] = false }), res: history, codes: "[history not-run]", step: 1, words: unread},
		{name: "root.json: the adoption mark left out", edit: rootEdit(func(m map[string]any) { delete(m, "adopted") }), res: step7, codes: "[not-run trust-set]", step: 7, words: named},
		{name: "root.json: the creation time of the key", edit: rootEdit(func(m map[string]any) { m["openpgp_created"] = "2023-11-14T22:13:21Z" }), res: step7, codes: "[not-run trust-set]", step: 7, words: "the certificate is not of the key that the root file names"},
		{name: "root.json: the creation time not a time", edit: rootEdit(func(m map[string]any) { m["openpgp_created"] = "yesterday" }), res: history, codes: "[history not-run]", step: 1, words: unread},
		{name: "root.json: the fingerprint", edit: rootEdit(func(m map[string]any) { m["openpgp_fingerprint"] = strings.Repeat("a", 40) }), res: step7, codes: "[not-run trust-set]", step: 7, words: named},
		{name: "root.json: a pin of an X.509 key", edit: rootEdit(func(m map[string]any) { m["x509_spki_sha256"] = strings.Repeat("c", 64) }), res: history, codes: "[history not-run]", step: 1, words: unread},
		{name: "root.json: a removal authorisation", edit: rootEdit(func(m map[string]any) { m["removal_sha256"] = strings.Repeat("c", 64) }), res: history, codes: "[history not-run]", step: 1, words: unread},
		{name: "root.json: a member that ritueel does not write", edit: rootEdit(func(m map[string]any) { m["note"] = "x" }), res: history, codes: "[history not-run]", step: 1, words: unread},
		{name: "root.json: the digest of a revocation", edit: rootEdit(func(m map[string]any) { m["revocations"].(map[string]any)["compromised"] = strings.Repeat("b", 64) }), res: step7, codes: "[not-run trust-set]", step: 7, words: "lists other revocations than the record does"},
		{name: "root.json: a revocation reason added", edit: rootEdit(func(m map[string]any) { m["revocations"].(map[string]any)["retired"] = strings.Repeat("b", 64) }), res: step7, codes: "[not-run trust-set]", step: 7, words: "lists other revocations than the record does"},
		{name: "root.json: a revocation reason left out", edit: rootEdit(func(m map[string]any) { delete(m["revocations"].(map[string]any), "superseded") }), res: history, codes: "[history not-run]", step: 1, words: unread},
		{name: "root.json: the revocations left out", edit: rootEdit(func(m map[string]any) { delete(m, "revocations") }), res: history, codes: "[history not-run]", step: 1, words: unread},
		{name: "root.json: a digest that is not one", edit: rootEdit(func(m map[string]any) { m["revocations"].(map[string]any)["compromised"] = "xyz" }), res: history, codes: "[history not-run]", step: 1, words: unread},
		{name: "root.json: changed and the record not changed to match", edit: func(t *testing.T, c *quCase) {
			p := filepath.Join(c.bundle, "roots", "A", "root.json")
			quWrite(t, p, quFlip(quRead(t, p), 20))
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "root.json: left out", edit: func(t *testing.T, c *quCase) {
			if err := os.Remove(filepath.Join(c.bundle, "roots", "A", "root.json")); err != nil {
				t.Fatal(err)
			}
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "the certificate changed in one bit", edit: func(t *testing.T, c *quCase) {
			p, _ := quTrust(t, c.bundle)
			quWrite(t, p, quFlip(quRead(t, p), 300))
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "the armoured file changed in one bit", edit: func(t *testing.T, c *quCase) {
			_, p := quTrust(t, c.bundle)
			quWrite(t, p, quFlip(quRead(t, p), 300))
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "a file added to the trust set", edit: func(t *testing.T, c *quCase) {
			p, _ := quTrust(t, c.bundle)
			quWrite(t, filepath.Join(filepath.Dir(p), "extra.txt"), []byte("x"))
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "a byte of the record changed", edit: func(t *testing.T, c *quCase) {
			p := quRecordPath(t, c.bundle)
			quWrite(t, p, quFlip(quRead(t, p), 100))
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "a byte of the transcript changed", edit: func(t *testing.T, c *quCase) {
			p := filepath.Join(filepath.Dir(quRecordPath(t, c.bundle)), "transcript.txt")
			quWrite(t, p, quFlip(quRead(t, p), 100))
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "the record names another fingerprint", edit: func(t *testing.T, c *quCase) {
			rp := quRecordPath(t, c.bundle)
			rec, err := files.ReadRecord(quRead(t, rp))
			if err != nil {
				t.Fatal(err)
			}
			rec.Root.OpenPGP = strings.Repeat("a", 40)
			rb, err := rec.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			quWrite(t, rp, rb)
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "the history left out", edit: func(t *testing.T, c *quCase) {
			if err := os.RemoveAll(filepath.Join(c.bundle, "history")); err != nil {
				t.Fatal(err)
			}
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "a second record that is a copy with a folder of its own, not chained", edit: func(t *testing.T, c *quCase) {
			src := filepath.Dir(quRecordPath(t, c.bundle))
			rcCopyTree(t, src, filepath.Join(c.bundle, "history", "20261121T100000Z-apply"))
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "two attempts that no record settles", edit: func(t *testing.T, c *quCase) {
			b := quRead(t, filepath.Join(filepath.Dir(quRecordPath(t, c.bundle)), "attempt.json"))
			for _, n := range []string{"20261121T000000Z-apply", "20261122T000000Z-apply"} {
				if err := os.MkdirAll(filepath.Join(c.bundle, "history", n), 0o755); err != nil {
					t.Fatal(err)
				}
				quWrite(t, filepath.Join(c.bundle, "history", n, "attempt.json"), b)
			}
		}, res: quRes(quPassed, quNotRun, quNotRun, quFailed, quPassed, quPassed, quPassed), codes: "[attempt-open]", step: 4, words: "2 ceremony attempts are open: no record settles them"},
		{name: "the bundle of another adoption", edit: func(t *testing.T, c *quCase) {
			if err := os.RemoveAll(c.bundle); err != nil {
				t.Fatal(err)
			}
			rcCopyTree(t, fx.other.bundle, c.bundle)
		}, res: quRes(quPassed, quNotRun, quNotRun, quPassed, quFailed, quFailed, quPassed), codes: "[key-file revocation-file]", step: 5, words: "the key file holds another key than the adopted one"},
		{name: "the bundle of another adoption of the same key", edit: func(t *testing.T, c *quCase) {
			if err := os.RemoveAll(c.bundle); err != nil {
				t.Fatal(err)
			}
			rcCopyTree(t, fx.same.bundle, c.bundle)
		}, res: quFail(6), codes: "[revocation-file]", step: 6, words: "is not the revocation whose digest the bundle holds"},
	}
	quHold(t, fx.main, specs)

	// What is not held, pinned so that a change of it is seen: the creation time of root.json, which no step reads, and the files that
	// the record does not list, which the history does not look at.
	t.Run("what the check does not look at passes", func(t *testing.T) {
		for name, edit := range map[string]func(t *testing.T, c *quCase){
			"the creation time of root.json, with the record changed to match": rootEdit(func(m map[string]any) { m["created_at"] = "2026-11-21T10:00:00Z" }),
			"a file at the top of the bundle":                                  func(t *testing.T, c *quCase) { quWrite(t, filepath.Join(c.bundle, "extra.txt"), []byte("x")) },
			"a file in the folder of the trust sets":                           func(t *testing.T, c *quCase) { quWrite(t, filepath.Join(c.bundle, "trust", "extra.txt"), []byte("x")) },
			"the wanted files left out": func(t *testing.T, c *quCase) {
				if err := os.RemoveAll(filepath.Join(c.bundle, "want")); err != nil {
					t.Fatal(err)
				}
			},
		} {
			c := fx.main.clone(t)
			edit(t, c)
			if r := c.json(adNewPass); r.res.code != ExitOK || r.results != quAllOK {
				t.Errorf("%s: (%d) %v %q", name, int(r.res.code), r.results, r.reasons)
			}
		}
	})
	_ = fmt.Sprint
}
