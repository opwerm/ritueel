//go:build linux || darwin

package history

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// labelled is what a ceremony of several keys writes about its signatures: the keys that the plan and the record
// name, and the fingerprints of the lines of the journal.
type labelled struct {
	plan, record, journal []string // journal: labels of severalWorld.fpOf
	noDigest              bool
	entries               func([]any) []any          // changes the signatures of the record
	line                  func(*files.SignatureLine) // changes each line of the journal
}

func theSigners() *labelled {
	l := []string{"A", "B", "C"}
	return &labelled{plan: l, record: l, journal: l}
}

// digestOf is the digest of the signature n.
func digestOf(n int) string { return files.Digest([]byte("signature " + strconv.Itoa(n))) }

func (s *labelled) write(w *severalWorld) func(*rec) {
	return func(r *rec) {
		entries := func(keys []string, made bool) []any {
			var out []any
			for i, k := range keys {
				m := map[string]any{"n": int64(i + 1), "kind": files.KindOpenPGPVouch, "subject": "B", "key": k}
				if made {
					m["signature_sha256"] = digestOf(i + 1)
				}
				out = append(out, m)
			}
			return out
		}
		var journal bytes.Buffer
		for i, k := range s.journal {
			l := &files.SignatureLine{At: "2026-01-02T10:00:00Z", N: int64(i + 1), Kind: files.KindOpenPGPVouch, Key: w.fpOf(k), SignatureSHA256: digestOf(i + 1)}
			if s.line != nil {
				s.line(l)
			}
			journal.Write(must(l.Canonical()))
			journal.WriteByte('\n')
		}
		r.plan.Signatures, r.record.Signatures = entries(s.plan, false), entries(s.record, true)
		if s.entries != nil {
			r.record.Signatures = s.entries(r.record.Signatures)
		}
		r.extra = map[string][]byte{files.SignaturesFile: journal.Bytes()}
		if !s.noDigest {
			r.record.SignaturesSHA256 = files.Digest(journal.Bytes())
		}
		r.refresh()
	}
}

// recordMember changes a member of signature i of the record.
func recordMember(i int, name string, v any) func([]any) []any {
	return func(sigs []any) []any {
		sigs[i].(map[string]any)[name] = v
		return sigs
	}
}

// later is a ceremony after the birth that writes no file of a set.
func later(r *rec) {
	r.artifacts = map[string][]byte{}
	r.record.TrustSequence = 0
	r.refresh()
}

func TestACeremonyThatNamesItsKeysByLabelIsClean(t *testing.T) {
	w, bn, b := born(t)
	b.apply(bn.write(t, w, 2, theSigners().write(w)))
	wantFindings(t, b.run(), nil)
	// a later ceremony in the chain uses the keys that the birth made
	b.apply(later, theSigners().write(w))
	wantFindings(t, b.run(), nil)
}

func TestWhatACeremonyOfSeveralKeysMayNotName(t *testing.T) {
	const notThePlans = " is not the signature "
	cases := map[string]struct {
		change func(s *labelled)
		tweak  func(r *rec)
		words  string
	}{
		"a key of the record that the plan does not name": {
			change: func(s *labelled) { s.record = []string{"A", "C", "C"} },
			words:  "signature 2" + notThePlans,
		},
		"another kind in the record": {
			change: func(s *labelled) { s.entries = recordMember(1, "kind", files.KindRootList) },
			words:  "signature 2" + notThePlans,
		},
		"another subject in the record": {
			change: func(s *labelled) { s.entries = recordMember(2, "subject", "C") },
			words:  "signature 3" + notThePlans,
		},
		"a member more in the record": {
			change: func(s *labelled) { s.entries = recordMember(0, "reason", "retired") },
			words:  "signature 1" + notThePlans,
		},
		"one signature listed twice": {
			change: func(s *labelled) {
				s.entries = func(sigs []any) []any { return []any{sigs[0], sigs[1], sigs[1]} }
			},
			words: "signature 3" + notThePlans,
		},
		"one digest listed twice": {
			change: func(s *labelled) { s.entries = recordMember(1, "signature_sha256", digestOf(1)) },
			words:  "signature 2 has no digest of its own",
		},
		"a signature with no digest": {
			change: func(s *labelled) {
				s.entries = func(sigs []any) []any {
					delete(sigs[0].(map[string]any), "signature_sha256")
					return sigs
				}
			},
			words: "signature 1 has no digest of its own",
		},
		"one signature missing": {
			change: func(s *labelled) { s.record = []string{"A", "B"} },
			words:  "it holds 2 signatures and its plan names 3",
		},
		"a record with no signatures": {
			tweak: func(r *rec) {
				r.record.Signatures, r.record.SignaturesSHA256, r.extra = nil, "", nil
			},
			words: "it holds 0 signatures and its plan names 3",
		},
		"a record with a root beside a plan of labels": {
			tweak: func(r *rec) {
				r.record.Root = &files.PlanRoot{Label: "A"}
				r.record.Signatures = []any{map[string]any{"n": int64(1), "kind": files.KindOpenPGPVouch, "key": strings.Repeat("a", 40)}}
			},
			words: "it names a root, and its plan names the keys by label",
		},
		"a record by label beside a plan with a root": {
			tweak: func(r *rec) {
				r.plan.Root = &files.PlanRoot{Label: "A"}
				r.plan.Signatures = []any{map[string]any{"n": int64(1)}}
			},
			words: "it holds 3 signatures and its plan names 1",
		},
		"a plan with a root beside its labels": {
			tweak: func(r *rec) { r.plan.Root = &files.PlanRoot{Label: "A"} },
			words: "its plan cannot be read",
		},
		"a key that the bundle did not make": {
			change: func(s *labelled) {
				s.plan, s.record = []string{"A", "D", "D"}, []string{"A", "D", "D"}
			},
			words: "signature 2 is by the key D, which was not made or adopted",
		},
		"a journal signature by a key that the plan does not name": {
			change: func(s *labelled) { s.journal = []string{"A", "B", "D"} },
			words:  "line 3 of its journal of signatures is by the key ",
		},
		"a journal signature by another key that the plan names": {
			change: func(s *labelled) { s.journal = []string{"B", "B", "C"} },
			words:  "line 1 of its journal of signatures is by the key ",
		},
		"a journal line of another number": {
			change: func(s *labelled) { s.line = func(l *files.SignatureLine) { l.N = 1 } },
			words:  "line 2 of its journal of signatures has another number",
		},
		"a journal line of another kind": {
			change: func(s *labelled) { s.line = func(l *files.SignatureLine) { l.Kind = files.KindRootList } },
			words:  "line 1 of its journal of signatures has another kind",
		},
		"a journal line of another digest": {
			change: func(s *labelled) { s.line = func(l *files.SignatureLine) { l.SignatureSHA256 = digestOf(1) } },
			words:  "line 2 of its journal of signatures has another digest",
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
			if c.change != nil {
				c.change(s)
			}
			write := s.write(w)
			if c.tweak != nil {
				write = func(r *rec) {
					s.write(w)(r)
					c.tweak(r)
					r.refresh()
				}
			}
			r := b.apply(bn.write(t, w, 2, write))
			wantOne(t, b.run(), RecordInvalid, "history/"+r.folder+"/record.json", c.words)
		})
	}
}

// The folder of the birth sorts first, and the ceremony that uses its keys does not follow it in the chain: both
// follow the adoption.
func TestAKeyOfACeremonyThatIsNotBeforeInTheChainWasNotMade(t *testing.T) {
	w, bn, b := born(t)
	adopted := b.end
	b.apply(bn.write(t, w, 2))
	r := b.apply(later, theSigners().write(w), func(r *rec) {
		r.record.PrevRecordSHA256, r.plan.LastRecordSHA256 = adopted, adopted
		r.refresh()
	})
	got := b.run()
	path := "history/" + r.folder + "/record.json"
	wantOne(t, got, RecordInvalid, path, "signature 2 is by the key B, which was not made or adopted")
	for _, f := range got.Findings {
		if f.Path == path && strings.Contains(f.Detail, "by the key A") {
			t.Errorf("the adopted key is before it in the chain: %+v", f)
		}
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
