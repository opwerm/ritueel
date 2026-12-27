//go:build linux || darwin

package history

import (
	"maps"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalset"
)

// sbState is the state that the checks of a birth of one key are given: B is published, and D is born, certified by B.
type sbState struct {
	ck                     *checker
	key                    personalset.MainKey
	before, certs          map[string][]byte
	beforeVouches, vouches map[string]personalset.Vouch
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
		key:           d,
		before:        map[string][]byte{w.a.fp: bn.certs["A"], w.b.fp: bn.certs["B"]},
		beforeVouches: map[string]personalset.Vouch{"openpgp-B-by-A.pgp": {SHA256: "1"}},
	}
	s.certs = maps.Clone(s.before)
	s.certs[w.d.fp] = w.d.own
	s.vouches = maps.Clone(s.beforeVouches)
	s.vouches["openpgp-D-by-B.pgp"], s.vouches["openpgp-D-by-A.pgp"] = personalset.Vouch{SHA256: "2"}, personalset.Vouch{SHA256: "3"}
	return s
}

func (s *sbState) differs() string {
	return s.ck.standbyDiffers(s.key, "base", 1, s.before, s.certs, s.beforeVouches, s.vouches)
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
			s.before[fp] = s.before[s.ck.mainKeys[1].Fingerprint]
			s.certs[fp] = s.before[fp]
			s.ck.setPublished["base"], s.ck.madeAfter[fp] = fp, map[string]bool{"": true}
		}, notPublished},
		"certified by the standby":             {func(s *sbState) { s.key.VouchedBy = "C" }, notPublished},
		"the key was in the set before":        {func(s *sbState) { s.before[s.key.Fingerprint] = s.certs[s.key.Fingerprint] }, "does not add the key"},
		"no earlier record made the certifier": {func(s *sbState) { s.ck.madeAfter = nil }, "no earlier record made"},
		"another live standby": {func(s *sbState) {
			fp := s.ck.mainKeys[2].Fingerprint
			s.before[fp] = s.before[s.ck.mainKeys[1].Fingerprint]
			s.certs[fp] = s.before[fp]
		}, "a standby that is not revoked stood already"},
		"a changed certificate": {func(s *sbState) { s.certs[s.ck.mainKeys[0].Fingerprint] = []byte("other") }, "changes the certificate of another key"},
		"an extra vouch":        {func(s *sbState) { s.vouches["openpgp-B-by-D.pgp"] = personalset.Vouch{SHA256: "4"} }, "does not add the vouch files"},
	} {
		s := sbNew(t)
		c.change(s)
		if why := s.differs(); !strings.Contains(why, c.words) {
			t.Errorf("%s: %q", name, why)
		}
	}
}

// After the first birth, only a record of a birth of one key brings a born key.
func TestANewBornKeyThatNoBirthOfOneKeyMade(t *testing.T) {
	const words = "which no birth of one standby made"
	s := sbNew(t)
	s.ck.holdBirths("s", "base", 1, s.before, s.certs, s.beforeVouches, s.vouches)
	wantOne(t, &Report{Findings: s.ck.col.list}, PersonalSetInvalid, "trust/s", words)

	// A second birth of two keys, C and D: its record is not kept as a birth of one key.
	s = sbNew(t)
	c := s.ck.mainKeys[2].Fingerprint
	s.certs[c] = s.certs[s.key.Fingerprint]
	s.ck.noteStandbyBirth("c", &files.Record{Artifacts: []files.FileRef{{Path: "trust/s/x"}}}, map[string]bool{"C": true, "D": true})
	s.ck.holdBirths("s", "base", 1, s.before, s.certs, s.beforeVouches, s.vouches)
	got := s.ck.col.list
	if len(got) != 2 {
		t.Fatalf("one finding for each key: %+v", got)
	}
	for i, fp := range []string{c, s.key.Fingerprint} {
		if got[i].Code != PersonalSetInvalid || !strings.Contains(got[i].Detail, fp+", "+words) {
			t.Errorf("%+v", got[i])
		}
	}
}

func TestABirthOfOneKeyWithoutItsPlace(t *testing.T) {
	const path = "history/c/record.json"
	s := sbNew(t)
	s.ck.standbys = []*standbyNote{{folder: "c", label: "D", set: "s"}}
	delete(s.before, s.ck.mainKeys[1].Fingerprint) // no born key stands before
	s.ck.holdBirths("s", "base", 1, s.before, s.certs, s.beforeVouches, s.vouches)
	wantOne(t, &Report{Findings: s.ck.col.list}, RecordInvalid, path, "no born key stands before it")

	s = sbNew(t)
	s.ck.standbys = []*standbyNote{{folder: "c", label: "D", set: "never judged"}}
	s.ck.unheldStandbys()
	wantOne(t, &Report{Findings: s.ck.col.list}, RecordInvalid, path, "not judged as a set of the key")
}
