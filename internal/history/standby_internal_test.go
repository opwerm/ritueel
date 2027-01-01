//go:build linux || darwin

package history

import (
	"maps"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalset"
)

// sbState is the state that the checks of a birth are given: B is published, and D is born, certified by B.
type sbState struct {
	ck  *checker
	key personalset.MainKey
	in  birthSets
}

func sbNew(t *testing.T) *sbState {
	t.Helper()
	w, bn := newBirth(t)
	a := personalset.MainKey{Label: "A", Fingerprint: w.a.fp, Adopted: true}
	b := personalset.MainKey{Label: "B", Fingerprint: w.b.fp, VouchedBy: "A"}
	c := personalset.MainKey{Label: "C", Fingerprint: w.c.fp, VouchedBy: "B"}
	d := personalset.MainKey{Label: "D", Fingerprint: w.d.fp, VouchedBy: "B"}
	s := &sbState{
		ck: &checker{col: newCollector(MaxFindingsPerCode), mainKeys: []personalset.MainKey{a, b, c, d},
			setPublished: map[string]string{"base": w.b.fp}, madeAfter: map[string]map[string]bool{w.b.fp: {"": true}}},
		key: d,
		in: birthSets{name: "s", base: "base", place: 1,
			before:        map[string][]byte{w.a.fp: bn.certs["A"], w.b.fp: bn.certs["B"]},
			beforeVouches: map[string]personalset.Vouch{"openpgp-B-by-A.pgp": {SHA256: "1"}},
		},
	}
	s.in.certs = maps.Clone(s.in.before)
	s.in.certs[w.d.fp] = w.d.own
	s.in.vouches = maps.Clone(s.in.beforeVouches)
	s.in.vouches["openpgp-D-by-B.pgp"], s.in.vouches["openpgp-D-by-A.pgp"] = personalset.Vouch{SHA256: "2"}, personalset.Vouch{SHA256: "3"}
	return s
}

func (s *sbState) differs() string { return s.ck.standbyDiffers(s.key, s.in) }

// older puts one more key into both sets.
func (s *sbState) older(k personalset.MainKey) {
	cert := s.in.before[s.ck.mainKeys[0].Fingerprint]
	s.ck.mainKeys = append(s.ck.mainKeys, k)
	s.in.before[k.Fingerprint], s.in.certs[k.Fingerprint] = cert, cert
}

// The set judge refuses most of these first, so the checks of the history are called here with built state.
func TestWhatABirthOfOneKeyMayNotDo(t *testing.T) {
	if why := sbNew(t).differs(); why != "" {
		t.Fatalf("the birth as it should be: %s", why)
	}
	const notPublished = "not certified by the key that was published"
	for name, c := range map[string]struct {
		change func(s *sbState)
		words  string
	}{
		// C was published before this set and stands in it, so B is a former key.
		"certified by a former key": {func(s *sbState) {
			fp := s.ck.mainKeys[2].Fingerprint
			s.in.before[fp] = s.in.before[s.ck.mainKeys[1].Fingerprint]
			s.in.certs[fp] = s.in.before[fp]
			s.ck.setPublished["base"], s.ck.madeAfter[fp] = fp, map[string]bool{"": true}
		}, notPublished},
		"certified by the standby":             {func(s *sbState) { s.key.VouchedBy = "C" }, notPublished},
		"the key was in the set before":        {func(s *sbState) { s.in.before[s.key.Fingerprint] = s.in.certs[s.key.Fingerprint] }, "does not add the key"},
		"no earlier record made the certifier": {func(s *sbState) { s.ck.madeAfter = nil }, "no earlier record made"},
		"another live standby": {func(s *sbState) {
			fp := s.ck.mainKeys[2].Fingerprint
			s.in.before[fp] = s.in.before[s.ck.mainKeys[1].Fingerprint]
			s.in.certs[fp] = s.in.before[fp]
		}, "a standby that is not revoked stood already"},
		"a changed certificate": {func(s *sbState) { s.in.certs[s.ck.mainKeys[0].Fingerprint] = []byte("other") }, "changes the certificate of another key"},
		"an extra vouch":        {func(s *sbState) { s.in.vouches["openpgp-B-by-D.pgp"] = personalset.Vouch{SHA256: "4"} }, "does not add the vouch files"},
	} {
		s := sbNew(t)
		c.change(s)
		if why := s.differs(); !strings.Contains(why, c.words) {
			t.Errorf("%s: %q", name, why)
		}
	}
}

// After the first birth, only a record of a birth of a standby or of a new pair brings a born key.
func TestANewBornKeyThatNoBirthMade(t *testing.T) {
	s := sbNew(t)
	s.ck.holdBirths(s.in)
	wantOne(t, &Report{Findings: s.ck.col.list}, PersonalSetInvalid, "trust/s", "which no birth of a standby or of a new pair made")
}

// pairState is [sbNew] with a second new key: here the key C of the world is the new published key and D its standby. There
// is no adopted key, as in the bundle of a person who had none.
func pairState(t *testing.T) (*sbState, *birthNote) {
	t.Helper()
	s := sbNew(t)
	a := s.ck.mainKeys[0]
	delete(s.in.before, a.Fingerprint)
	delete(s.in.certs, a.Fingerprint)
	s.ck.mainKeys = s.ck.mainKeys[1:]
	b, c, d := &s.ck.mainKeys[0], &s.ck.mainKeys[1], &s.ck.mainKeys[2]
	b.First, b.VouchedBy, d.VouchedBy = true, "", "C"
	s.in.certs[c.Fingerprint] = s.in.certs[d.Fingerprint]
	s.in.beforeVouches = map[string]personalset.Vouch{}
	s.in.vouches = map[string]personalset.Vouch{"openpgp-C-by-B.pgp": {SHA256: "1"}, "openpgp-D-by-B.pgp": {SHA256: "2"}, "openpgp-D-by-C.pgp": {SHA256: "3"}}
	n := &birthNote{folder: "c", set: "s", labels: []string{"C", "D"}, overlap: "2026-08-31", pair: true}
	s.ck.births = []*birthNote{n}
	return s, n
}

func TestWhatABirthOfANewPairMayNotDo(t *testing.T) {
	s, n := pairState(t)
	if s.ck.holdBirths(s.in); len(s.ck.col.list) != 0 || !n.held {
		t.Fatalf("the birth as it should be: %+v", s.ck.col.list)
	}
	for name, c := range map[string]struct {
		change func(s *sbState, n *birthNote)
		words  string
	}{
		"no day of the overlap":        {func(_ *sbState, n *birthNote) { n.overlap = "" }, "does not say the day"},
		"two keys by the same key":     {func(s *sbState, _ *birthNote) { s.ck.mainKeys[2].VouchedBy = "B" }, "not a published key and the standby"},
		"certified by another key":     {func(s *sbState, _ *birthNote) { s.ck.setPublished["base"] = "x" }, "not certified by the key that was published"},
		"no record made the certifier": {func(s *sbState, _ *birthNote) { s.ck.madeAfter = nil }, "no earlier record made"},
		"the adopted key still stands": {func(s *sbState, _ *birthNote) {
			s.older(personalset.MainKey{Label: "A", Fingerprint: "a", Adopted: true})
		}, "the adopted key was not ended"},
		"an older published key still stands": {func(s *sbState, _ *birthNote) {
			s.older(personalset.MainKey{Label: "X", Fingerprint: "x"})
			s.ck.mainKeys[0].VouchedBy = "X"
		}, "an earlier published key was not ended"},
		"the old key certified no standby": {func(s *sbState, _ *birthNote) { delete(s.in.vouches, "openpgp-D-by-B.pgp") }, "does not add the vouch files"},
		"a changed certificate":            {func(s *sbState, _ *birthNote) { s.in.certs[s.ck.mainKeys[0].Fingerprint] = []byte("other") }, "changes the certificate of another key"},
		"only one key is added":            {func(s *sbState, _ *birthNote) { delete(s.in.certs, s.ck.mainKeys[1].Fingerprint) }, "does not add the two keys"},
	} {
		t.Run(name, func(t *testing.T) {
			s, n := pairState(t)
			c.change(s, n)
			s.ck.holdBirths(s.in)
			wantOne(t, &Report{Findings: s.ck.col.list}, RecordInvalid, "history/c/record.json", c.words)
		})
	}
	// a standby that stands behind the old key is not in the way
	s, _ = pairState(t)
	s.older(personalset.MainKey{Label: "X", Fingerprint: "x", VouchedBy: "B"})
	if s.ck.holdBirths(s.in); len(s.ck.col.list) != 0 {
		t.Errorf("the old standby: %+v", s.ck.col.list)
	}
}

func TestABirthWithoutItsPlace(t *testing.T) {
	const path = "history/c/record.json"
	s := sbNew(t)
	s.ck.births = []*birthNote{{folder: "c", labels: []string{"D"}, set: "s"}}
	delete(s.in.before, s.ck.mainKeys[1].Fingerprint) // no born key stands before
	s.ck.holdBirths(s.in)
	wantOne(t, &Report{Findings: s.ck.col.list}, RecordInvalid, path, "no born key stands before it")

	for _, n := range []*birthNote{{labels: []string{"D"}}, {labels: []string{"C", "D"}, pair: true}} {
		s = sbNew(t)
		n.folder, n.set = "c", "never judged"
		s.ck.births = []*birthNote{n}
		s.ck.unheldBirths()
		wantOne(t, &Report{Findings: s.ck.col.list}, RecordInvalid, path, "not judged as a set of the key")
	}
	s = sbNew(t) // the first birth has the findings of its set
	s.ck.noteBirth("c", &files.Record{Artifacts: []files.FileRef{{Path: "trust/s/x"}}}, map[string]bool{"C": true, "D": true})
	if s.ck.unheldBirths(); len(s.ck.births) != 1 || len(s.ck.col.list) != 0 {
		t.Errorf("the first birth: %+v", s.ck.col.list)
	}
}
