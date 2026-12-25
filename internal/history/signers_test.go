//go:build linux || darwin

package history

import (
	"bytes"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// labelled is what a birth of B and C writes about its signatures: the keys that the plan and the record name, and
// the fingerprints of the lines of the journal.
type labelled struct {
	plan, record, journal []string // journal: labels of severalWorld.fpOf
	noDigest              bool
}

func theSigners() *labelled {
	l := []string{"A", "B", "C"}
	return &labelled{plan: l, record: l, journal: l}
}

func (s *labelled) write(w *severalWorld) func(*rec) {
	return func(r *rec) {
		entries := func(keys []string) []any {
			var out []any
			for i, k := range keys {
				out = append(out, map[string]any{"n": int64(i + 1), "kind": files.KindOpenPGPVouch, "key": k})
			}
			return out
		}
		var journal bytes.Buffer
		for i, k := range s.journal {
			journal.Write(must((&files.SignatureLine{At: "2026-01-02T10:00:00Z", N: int64(i + 1), Kind: files.KindOpenPGPVouch, Key: w.fpOf(k), SignatureSHA256: files.Digest([]byte(k))}).Canonical()))
			journal.WriteByte('\n')
		}
		r.plan.Signatures, r.record.Signatures = entries(s.plan), entries(s.record)
		r.extra = map[string][]byte{files.SignaturesFile: journal.Bytes()}
		if !s.noDigest {
			r.record.SignaturesSHA256 = files.Digest(journal.Bytes())
		}
		r.refresh()
	}
}

func TestACeremonyThatNamesItsKeysByLabelIsClean(t *testing.T) {
	w, bn, b := born(t)
	b.apply(bn.write(t, w, 2, theSigners().write(w)))
	wantFindings(t, b.run(), nil)
}

func TestWhatACeremonyOfSeveralKeysMayNotName(t *testing.T) {
	cases := map[string]struct {
		change func(s *labelled)
		words  string
	}{
		"a key of the record that the plan does not name": {
			change: func(s *labelled) { s.record = []string{"A", "C", "C"} },
			words:  "signature 2 names the key C, and its plan does not name that key there",
		},
		"a record with fewer signatures than the plan": {
			change: func(s *labelled) { s.record = []string{"A", "B"} },
			words:  "it holds 2 signatures and its plan names 3",
		},
		"a key that the bundle did not make": {
			change: func(s *labelled) {
				s.plan, s.record = []string{"A", "D", "D"}, []string{"A", "D", "D"}
			},
			words: "signature 2 is by the key D, which the bundle did not make or adopt",
		},
		"a journal signature by a key that the plan does not name": {
			change: func(s *labelled) { s.journal = []string{"A", "B", "D"} },
			words:  "line 3 of its journal of signatures is by the key ",
		},
		"a journal signature by another key that the plan names": {
			change: func(s *labelled) { s.journal = []string{"B", "B", "C"} },
			words:  "line 1 of its journal of signatures is by the key ",
		},
		"a journal with a line too few": {
			change: func(s *labelled) { s.journal = []string{"A", "B"} },
			words:  "does not hold one line for each of the 3 signatures",
		},
		"no digest of the journal": {
			change: func(s *labelled) { s.noDigest = true },
			words:  "names no digest of its journal of signatures",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w, bn, b := born(t)
			s := theSigners()
			c.change(s)
			r := b.apply(bn.write(t, w, 2, s.write(w)))
			wantOne(t, b.run(), RecordInvalid, "history/"+r.folder+"/record.json", c.words)
		})
	}
}

// With the switch of the sets with several keys off, the record of such a ceremony is not judged by its keys.
func TestTheKeysOfARecordAreNotJudgedWithTheSwitchOff(t *testing.T) {
	w, bn, b := born(t)
	s := theSigners()
	s.journal = []string{"B", "B", "C"}
	b.apply(bn.write(t, w, 2, s.write(w)))
	judgeSeveralKeys = false // the cleanup of born restores it
	for _, f := range b.run().Findings {
		if strings.Contains(f.Detail, "journal of signatures is by the key") {
			t.Errorf("a finding of the keys: %+v", f)
		}
	}
}
