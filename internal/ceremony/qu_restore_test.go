package ceremony

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"crypto"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/personalstate"
)

// The step 4 of the restore check on states that are made by hand, so that the clock, the end of the key, a revocation and an open
// attempt can be put at any value without a key store; and the check of one revocation packet on packets that the store would never
// hand over. The names start with qu.

var quNow = time.Date(2029, 10, 1, 12, 0, 0, 0, time.UTC)

// quStep runs the step on a state and returns it.
func quStep(st *personalstate.State, now time.Time) RestoreStep {
	s := RestoreStep{N: RestoreStepKey, Name: restoreNames[RestoreStepKey]}
	stepKey(&s, quFacts(st), now)
	return s
}

// quFacts is what the steps 2 and 4 take from a state that was read and verified; a nil state is a bundle whose files did not verify,
// and its facts of the history are those given by hand.
func quFacts(st *personalstate.State) restoreFacts {
	if st == nil {
		return restoreFacts{}
	}
	return restoreFacts{last: st.Last, open: st.AttemptOpen, unfinished: len(st.Unfinished), st: st}
}

func TestQuStepKeyEndsAtThirtyDaysAndNotBefore(t *testing.T) {
	const day = 24 * time.Hour
	end := quNow.Add(100 * day)
	cases := []struct {
		name   string
		before time.Duration // how long before its end the key is looked at
		failed bool
		words  string
	}{
		{"100 days", 100 * day, false, ""},
		{"31 days", 31 * day, false, ""},
		{"30 days and a nanosecond", 30*day + 1, false, ""},
		{"30 days", 30 * day, false, ""},
		{"30 days less a nanosecond", 30*day - 1, true, "the key ends on 2030-01-09, within 30 days"},
		{"29 days", 29 * day, true, "the key ends on 2030-01-09, within 30 days"},
		{"a nanosecond", 1, true, "the key ends on 2030-01-09, within 30 days"},
		{"the end", 0, true, "the key ended on 2030-01-09"},
		{"a nanosecond after the end", -1, true, "the key ended on 2030-01-09"},
		{"a year after the end", -365 * day, true, "the key ended on 2030-01-09"},
	}
	for _, c := range cases {
		st := &personalstate.State{Certificate: []byte{1}, HasEnd: true, End: end}
		s := quStep(st, end.Add(-c.before))
		if c.failed {
			if s.Result != RestoreFailed || s.Reason != c.words || !slices.Equal(s.Codes, []string{ReasonKeyEnding}) {
				t.Errorf("%s: %+v", c.name, s)
			}
		} else if s.Result != RestorePassed || s.Reason != "" || s.Codes != nil {
			t.Errorf("%s: %+v", c.name, s)
		}
	}
	// the end is read in UTC whatever zone the state holds, and the day is the day of the end
	zone := time.FixedZone("far", 14*3600)
	st := &personalstate.State{Certificate: []byte{1}, HasEnd: true, End: time.Date(2030, 1, 9, 23, 0, 0, 0, zone)}
	if s := quStep(st, st.End.Add(-time.Hour)); s.Reason != "the key ends on 2030-01-09, within 30 days" {
		t.Errorf("the day of an end given in another zone: %+v", s)
	}
}

// A key whose certificate states no end does not pass the step, with words that print no date, and one that does is not told that it
// has none.
func TestQuStepKeyACertificateThatStatesNoEndDoesNotPass(t *testing.T) {
	s := quStep(&personalstate.State{Certificate: []byte{1}}, quNow)
	if s.Result != RestoreFailed || s.Reason != "the certificate states no end: an adopted key always has one" || !slices.Equal(s.Codes, []string{ReasonKeyEnding}) {
		t.Errorf("%+v", s)
	}
	if strings.Contains(s.Reason, "0001") {
		t.Errorf("a zero date: %q", s.Reason)
	}
	ok := quStep(&personalstate.State{Certificate: []byte{1}, HasEnd: true, End: quNow.Add(100 * 24 * time.Hour)}, quNow)
	if ok.Result != RestorePassed {
		t.Errorf("%+v", ok)
	}
	// revoked with no end says both, each once
	both := quStep(&personalstate.State{Certificate: []byte{1}, Revoked: true}, quNow)
	if both.Reason != "the key is revoked; the certificate states no end: an adopted key always has one" || !slices.Equal(both.Codes, []string{ReasonKeyEnding}) {
		t.Errorf("%+v", both)
	}
}

func TestQuStepKeyRevokedAndOpenAttemptsSayEachFaultOnce(t *testing.T) {
	end := quNow.Add(10 * time.Hour)
	cases := []struct {
		name  string
		st    *personalstate.State
		now   time.Time
		res   string
		words string
		codes []string
	}{
		{"revoked", &personalstate.State{Certificate: []byte{1}, Revoked: true, HasEnd: true, End: quNow.Add(1000 * time.Hour * 24)}, quNow, RestoreFailed, "the key is revoked", []string{ReasonKeyEnding}},
		{"revoked and ending", &personalstate.State{Certificate: []byte{1}, Revoked: true, HasEnd: true, End: end}, quNow, RestoreFailed,
			"the key is revoked; the key ends on 2029-10-01, within 30 days", []string{ReasonKeyEnding}},
		{"revoked and ended", &personalstate.State{Certificate: []byte{1}, Revoked: true, HasEnd: true, End: end}, end.Add(time.Hour), RestoreFailed,
			"the key is revoked; the key ended on 2029-10-01", []string{ReasonKeyEnding}},
		{"one attempt open", &personalstate.State{Certificate: []byte{1}, HasEnd: true, End: quNow.Add(1000 * time.Hour * 24), AttemptOpen: true, Unfinished: []string{"a"}}, quNow, RestoreFailed,
			"1 ceremony attempt is open: no record settles it", []string{ReasonAttemptOpen}},
		{"three attempts open and revoked", &personalstate.State{Certificate: []byte{1}, Revoked: true, HasEnd: true, End: quNow.Add(1000 * time.Hour * 24), AttemptOpen: true, Unfinished: []string{"a", "b", "c"}}, quNow, RestoreFailed,
			"3 ceremony attempts are open: no record settles them; the key is revoked", []string{ReasonAttemptOpen, ReasonKeyEnding}},
		// without a certificate the end is not known: an open attempt still fails the step, and nothing else does
		{"no certificate", nil, quNow, RestoreNotRun, "the certificate could not be read (step 7), so the end of the key is not known", []string{ReasonRestoreNotRun}},
		{"no certificate but facts of one", nil, quNow, RestoreNotRun,
			"the certificate could not be read (step 7), so the end of the key is not known", []string{ReasonRestoreNotRun}},
	}
	for _, c := range cases {
		s := quStep(c.st, c.now)
		if s.Result != c.res || s.Reason != c.words || !slices.Equal(s.Codes, c.codes) {
			t.Errorf("%s: %+v", c.name, s)
		}
	}
}

// A key that the person ended with revoke does not fail the step, whatever its end: revoked before and after its end, and with no end. An open attempt
// still fails it, and then the words hold the attempt alone.
func TestQuStepKeyOfAnEndedKeyFailsForAnOpenAttemptOnly(t *testing.T) {
	for _, as := range []string{"compromised", "superseded"} {
		for name, st := range map[string]*personalstate.State{
			"far":    {Certificate: []byte{1}, Revoked: true, HasEnd: true, End: quNow.Add(1000 * time.Hour * 24)},
			"ending": {Certificate: []byte{1}, Revoked: true, HasEnd: true, End: quNow.Add(time.Hour)},
			"past":   {Certificate: []byte{1}, Revoked: true, HasEnd: true, End: quNow.Add(-1000 * time.Hour * 24)},
			"no end": {Certificate: []byte{1}, Revoked: true},
		} {
			s := RestoreStep{N: RestoreStepKey}
			stepKey(&s, restoreFacts{st: st, endedAs: as}, quNow)
			if s.Result != RestorePassed || s.Reason != "" || len(s.Codes) != 0 {
				t.Errorf("%s, %s: %+v", as, name, s)
			}
			s = RestoreStep{N: RestoreStepKey}
			stepKey(&s, restoreFacts{st: st, endedAs: as, open: true, unfinished: 1}, quNow)
			if s.Result != RestoreFailed || s.Reason != "1 ceremony attempt is open: no record settles it" || !slices.Equal(s.Codes, []string{ReasonAttemptOpen}) {
				t.Errorf("%s, %s, with an open attempt: %+v", as, name, s)
			}
		}
	}
}

// The facts of a history that was judged clean are there when the files of the bundle did not verify, and the end of the key is not:
// an open attempt still fails the step, with the words of the attempt only.
func TestQuStepKeyFactsOfAHistoryWithNoVerifiedState(t *testing.T) {
	for _, c := range []struct {
		n     int
		words string
	}{{1, "1 ceremony attempt is open: no record settles it"}, {2, "2 ceremony attempts are open: no record settles them"}, {3, "3 ceremony attempts are open: no record settles them"}} {
		s := RestoreStep{N: RestoreStepKey}
		stepKey(&s, restoreFacts{open: true, unfinished: c.n}, quNow)
		if s.Result != RestoreFailed || s.Reason != c.words || !slices.Equal(s.Codes, []string{ReasonAttemptOpen}) {
			t.Errorf("%d: %+v", c.n, s)
		}
	}
	s := RestoreStep{N: RestoreStepKey}
	stepKey(&s, restoreFacts{last: "x"}, quNow)
	if s.Result != RestoreNotRun {
		t.Errorf("%+v", s)
	}
}

func TestQuStepLastHoldsTheDigestAndSaysWhenThereIsNone(t *testing.T) {
	d := fmt.Sprintf("%064x", 7)
	cases := []struct {
		name   string
		last   string
		expect string
		res    string
		words  string
	}{
		{"not given", d, "", RestoreNotRun, "--expect-last was not given"},
		{"the same", d, d, RestorePassed, ""},
		{"another", d, fmt.Sprintf("%064x", 8), RestoreFailed, "the digest of the newest record is not the one that was given"},
		{"no record", "", d, RestoreFailed, "the history holds no record, so it has no last digest"},
		{"no record and none given", "", "", RestoreNotRun, "--expect-last was not given"},
	}
	for _, c := range cases {
		s := RestoreStep{N: RestoreStepLast}
		stepLast(&s, restoreFacts{last: c.last}, c.expect)
		if s.Result != c.res || s.Reason != c.words {
			t.Errorf("%s: %+v", c.name, s)
		}
	}
}

// A signature packet of another type than a key revocation, which the store would refuse before the check sees it, is still not one
// for the check; nor is one with the reason of its name but another text, and the words of each say so.
func TestQuARevocationPacketThatIsNotOneIsSaidInPlainWords(t *testing.T) {
	pk, sig := rrKey(t, packet.KeyCompromised, "compromised")
	// a certification of a user ID by the same key: a signature packet by the primary, of type 0x13
	e, epk := quEntity(t)
	var cert bytes.Buffer
	for _, id := range e.Identities {
		if err := id.SelfSignature.Serialize(&cert); err != nil {
			t.Fatal(err)
		}
	}
	_, textSig := rrKey(t, packet.KeyCompromised, "another text than the one of its name")
	for name, c := range map[string]struct {
		pk     *packet.PublicKey
		pkt    []byte
		reason string
		want   string
	}{
		"a certification of the key":                   {epk, cert.Bytes(), "compromised", "the file is not a revocation of the key"},
		"the reason code of the name and another text": {pk, textSig, "compromised", "the file does not carry the reason that its name says"},
		"a packet and bytes after it":                  {pk, append(bytes.Clone(sig), 0), "compromised", "the file is not one signature packet"},
		"nothing":                                      {pk, nil, "compromised", "the file is not one signature packet"},
	} {
		got := revocationFault("the file", c.pk, c.pkt, c.reason, rrDigest(c.pkt))
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	for _, word := range []string{"retired", "no-reason", "superseded"} {
		code := map[string]packet.ReasonForRevocation{"retired": packet.KeyRetired, "no-reason": packet.NoReason, "superseded": packet.KeySuperseded}[word]
		_, other := rrKey(t, code, word)
		pkOf, own := rrKey(t, code, word)
		_ = other
		if got := revocationFault("f", pkOf, own, "compromised", rrDigest(own)); got != "f does not carry the reason that its name says" {
			t.Errorf("a revocation for %s in the file of compromised: %q", word, got)
		}
	}
}

// quEntity makes a key, and returns it with its primary as the check reads it.
func quEntity(t *testing.T) (*pgp.Entity, *packet.PublicKey) {
	t.Helper()
	cfg := &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, DefaultHash: crypto.SHA384, Time: func() time.Time { return rrAt }}
	e, err := pgp.NewEntity("Quokka Tester", "", "quokka@example.org", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := e.PrimaryKey.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	pk, err := libraryKey(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return e, pk
}
