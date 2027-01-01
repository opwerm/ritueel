package ceremony_test

// The end of a published key whose place a new pair of main keys took, and of the standby behind it (record 0035): B is that key, C its standby, and D
// and E are the pair. The names start with rr2.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keyend"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// rr2Bundle is a bundle after the birth of D and E, with a live day-to-day key under D for each of the words.
func rr2Bundle(t *testing.T, until string, have ...string) *severaltest.Bundle {
	t.Helper()
	b := severaltest.New(t)
	b.FirstBirth(nil)
	b.NewPair(severaltest.Pair{First: "D", Second: "E", By: "B", Until: until})
	rr2Bind(b, "D", have...)
	return b
}

// rr2All are the three uses that the new published key needs before the old one ends as superseded.
var rr2All = []string{"sign", "authenticate", "encrypt"}

func rr2Bind(b *severaltest.Bundle, label string, have ...string) {
	for i, what := range have {
		b.Bind(label, what, map[string]string{"sign": "signing", "authenticate": "ssh"}[what], severaltest.Reborn.AddDate(0, 0, 1).Add(time.Duration(i)*time.Hour))
	}
}

// rr2Run is one run of revoke with a stored revocation file.
type rr2Run struct {
	b      *severaltest.Bundle
	dir    string // the bundle folder, "" for that of b
	label  string
	reason openpgp.Reason
	at     time.Time
	left   int // the steps that write
	said   bytes.Buffer
}

func rr2New(b *severaltest.Bundle, label string, reason openpgp.Reason, at time.Time) *rr2Run {
	return &rr2Run{b: b, dir: b.Dir, label: label, reason: reason, at: at, left: 1000}
}

func (r *rr2Run) run(t *testing.T) error {
	t.Helper()
	past, err := os.ReadDir(filepath.Join(r.dir, "history"))
	if err != nil {
		t.Fatal(err)
	}
	fsys, err := fsx.OpenFS(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	_, err = ceremony.Revoke(context.Background(), ceremony.RevokeIn{
		Writer: &fsx.Writer{FS: rvkCut{FS: fsys, left: &r.left}},
		Env: ceremony.Env{
			Now: func() time.Time { return r.at.Add(time.Duration(len(past)) * time.Second) },
			In:  strings.NewReader(r.b.Fingerprint(r.label)[:8] + "\n"), InIsTerminal: true,
			Out: ceremony.NewConsole(&r.said, &r.said),
		},
		Label: r.label, Reason: r.reason, File: r.b.RevocationArmour(r.label, r.reason),
	})
	return err
}

// ends is a run that must end the key, with the words.
func (r *rr2Run) ends(t *testing.T, words ...string) *personalstate.State {
	t.Helper()
	if err := r.run(t); err != nil {
		t.Fatalf("the end of %s: %v\n%s", r.label, err, r.said.String())
	}
	for _, w := range words {
		if !strings.Contains(r.said.String(), w) {
			t.Errorf("no %q in:\n%s", w, r.said.String())
		}
	}
	return raState(t, r.dir)
}

// refused is a run that must refuse with the codes and the words, and write nothing.
func (r *rr2Run) refused(t *testing.T, codes []string, words ...string) {
	t.Helper()
	before := rvkFiles(t, r.dir)
	err := r.run(t)
	var refusal *ceremony.RefusedError
	if !errors.As(err, &refusal) || !slices.Equal(refusal.Reasons, codes) {
		t.Fatalf("want %q: %v", codes, err)
	}
	for _, w := range words {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("no %q in: %v", w, err)
		}
	}
	if after := rvkFiles(t, r.dir); len(after) != len(before) || r.left != 1000 {
		t.Errorf("%d files, and %d before; %d steps that write", len(after), len(before), 1000-r.left)
	}
}

func TestRevokeOfAReplacedKeyAsSupersededAfterItsDay(t *testing.T) {
	b := rr2Bundle(t, "", rr2All...)
	rr2New(b, "B", openpgp.Superseded, raOver.Add(-time.Minute)).refused(t, []string{keyend.OverlapOpen},
		"its day is "+severaltest.Until, "that day is not over", "in UTC", "retire_on", "retire_reason", "put its entry back as it was", "--reason compromised")
	r := rr2New(b, "B", openpgp.Superseded, raOver)
	st := r.ends(t, "revoke key B", "as superseded", "this is the published key of before; key D took its place", "the day of key B: "+severaltest.Until,
		"the published key stays key D", "no standby takes over", "THIS CANNOT BE TAKEN BACK",
		"key C stood behind key B and is still valid", "ritueel revoke C --reason superseded --material FILE, on any day", "take it out")
	if got := fbKeys(st); !strings.Contains(got, "B") || st.Published().Label != "D" || st.Replaced() != nil || len(st.LeftStandbys()) != 1 {
		t.Errorf("the keys are %s", got)
	}
	if strings.Contains(r.said.String(), "WARNING: key D") || strings.Contains(r.said.String(), "3. make") {
		t.Errorf("words of work that is done:\n%s", r.said.String())
	}
	// then C, whose end changes nothing else
	c := rr2New(b, "C", openpgp.Superseded, raOver.AddDate(0, 0, 1))
	if st = c.ends(t, "the published key stays key D, and key E stays its standby"); len(st.LeftStandbys()) != 0 || st.Published().Label != "D" || st.LiveStandby().Label != "E" || st.StandbyDue() {
		t.Errorf("the keys are %s", fbKeys(st))
	}
}

// Everything that stands in the way is named at once, each use by its name.
func TestRevokeOfAReplacedKeyAsSupersededNamesAllThatIsMissing(t *testing.T) {
	b := rr2Bundle(t, "")
	rr2New(b, "B", openpgp.Superseded, raOver.AddDate(0, 0, -5)).refused(t, []string{keyend.OverlapOpen, keyend.StillNeeded},
		"its day is "+severaltest.Until, "key D", "no live key to sign, and none to authenticate, and none to encrypt")
	rr2Bind(b, "D", "sign", "authenticate")
	rr2New(b, "B", openpgp.Superseded, raOver).refused(t, []string{keyend.StillNeeded}, "no live key to encrypt")
}

// As compromised it ends on any day, with no day-to-day key under D, and the words say what is missing.
func TestRevokeOfAReplacedKeyAsCompromisedOnAnyDay(t *testing.T) {
	b := rr2Bundle(t, "")
	st := rr2New(b, "B", openpgp.Compromised, severaltest.Reborn.AddDate(0, 0, 2)).ends(t, "as compromised", "WARNING: key D does not do all the work of key B yet",
		"3. make what is due", "key C stood behind key B")
	if st.Published().Label != "D" || st.Replaced() != nil || st.LiveStandby().Label != "E" {
		t.Errorf("the keys are %s", fbKeys(st))
	}
}

// The standby of the replaced key ends on any day, also before the key itself: it was never published.
func TestRevokeOfTheStandbyOfAReplacedKeyOnAnyDay(t *testing.T) {
	b := rr2Bundle(t, "")
	st := rr2New(b, "C", openpgp.Superseded, severaltest.Reborn.AddDate(0, 0, 2)).ends(t, "the published key stays key D, and key E stays its standby", "never becomes the published key")
	if st.Published().Label != "D" || st.Replaced() == nil || st.LiveStandby().Label != "E" || len(st.LeftStandbys()) != 0 {
		t.Errorf("the keys are %s", fbKeys(st))
	}
}

// D is lost during the overlap: E takes over, B stays the replaced key, and its end waits for the keys under E.
func TestRevokeOfAReplacedKeyAfterTheNewPublishedKeyIsLost(t *testing.T) {
	b := rr2Bundle(t, "", rr2All...)
	st := rr2New(b, "D", openpgp.Compromised, severaltest.Reborn.AddDate(0, 0, 3)).ends(t)
	if st.Published().Label != "E" || st.Replaced() == nil || st.Replaced().Label != "B" {
		t.Fatalf("the keys are %s", fbKeys(st))
	}
	rr2New(b, "B", openpgp.Superseded, raOver).refused(t, []string{keyend.StillNeeded}, "key E", "no live key to sign, and none to authenticate, and none to encrypt")

	// and both of the pair: B is not taken back, and it ends as compromised only
	const noOther = "there is no other main key"
	e := rr2New(b, "E", openpgp.Compromised, severaltest.Reborn.AddDate(0, 0, 4))
	e.ends(t, "no standby can take over", "what is left: key B, which your new main keys replaced, fingerprint "+b.Fingerprint("B")+", ", "the old key is not taken back; start a new bundle",
		"ritueel revoke B --reason compromised --material FILE, on any day", "as superseded it does not end")
	rr2New(b, "B", openpgp.Superseded, raOver).refused(t, []string{keyend.TargetRequired}, "--reason compromised")
	last := rr2New(b, "B", openpgp.Compromised, raOver)
	last.ends(t, "WARNING: nothing is left to sign with. After this only key C is valid, a standby key that never takes over", "what is left: key C, a standby key that never takes over",
		"start a new bundle", "ritueel revoke C --reason superseded --material FILE, on any day")
	c := rr2New(b, "C", openpgp.Superseded, raOver.AddDate(0, 0, 1))
	c.ends(t, "every main key of this bundle is ended; start a new bundle")
	for name, r := range map[string]*rr2Run{"E": e, "B": last, "C": c} {
		if strings.Contains(r.said.String(), noOther) || name != "C" && strings.Contains(r.said.String(), "every main key of this bundle is ended") {
			t.Errorf("after the end of %s:\n%s", name, r.said.String())
		}
	}
}

// The next step after the end of a born key is the command that the guide names, and the files are for a person who publishes by hand.
func TestRevokeOfABornKeyNamesKeysPublish(t *testing.T) {
	b := rr2Bundle(t, "", rr2All...)
	rr2New(b, "B", openpgp.Superseded, raOver).ends(t, "1. run ritueel keys publish: it asks first, and then sends the ended public key of key B", "by hand these are the files, from ",
		b.Fingerprint("B")+".asc (key B, with its revocation)", b.Fingerprint("D")+".asc (key D, the published key)")
}

// A test key is never sent, so its end has no step that publishes it, neither of a born key nor of one that was brought along.
func TestRevokeOfATestKeySendsNothing(t *testing.T) {
	check := func(said string, words ...string) {
		t.Helper()
		for _, w := range append(words, "this is a TEST key (TEST ONLY): publish nothing", "1. run ritueel status") {
			if !strings.Contains(said, w) {
				t.Errorf("no %q in:\n%s", w, said)
			}
		}
		for _, w := range []string{"keys publish", "by hand", "3. "} {
			if strings.Contains(said, w) {
				t.Errorf("%q in:\n%s", w, said)
			}
		}
	}
	born := severaltest.New(t)
	born.Test = true
	born.FirstBirth(nil)
	r := rr2New(born, "B", openpgp.Compromised, raOver)
	r.ends(t)
	check(r.said.String(), "2. make the daily keys")

	brought := severaltest.New(t)
	brought.Test = true
	brought.Adopt()
	brought.Birth()
	a := raNew(t, brought, openpgp.Compromised)
	if _, err := a.run(t); err != nil {
		t.Fatalf("%v\n%s", err, a.said)
	}
	check(a.said.String(), "this command sends nothing: it writes the bundle only", "2. make what is due under key B")
}

// The entry of B that stays beside that of D may give another day, with a reason.
func TestRevokeOfAReplacedKeyOnTheDayOfTheRootFile(t *testing.T) {
	entry := func(more string) string {
		return npRoot("D", "E", "2029-12-31", "  - {label: B, role: published, card: root-a, replaces: none"+more+", user_ids: [quokka@example.org]}\n")
	}
	const retired = ", retire_on: \"2026-06-01\", retire_reason: the day was too far away"
	b := rr2Bundle(t, "2029-12-31", rr2All...)
	write := func(text string) {
		path := filepath.Join(b.Dir, "want", "roots", "personal.yaml")
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(text), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	write(entry(""))
	rr2New(b, "B", openpgp.Superseded, raOver).refused(t, []string{keyend.OverlapOpen}, "its day is 2029-12-31, as the birth")
	write(entry(retired))
	rr2New(b, "B", openpgp.Superseded, time.Date(2026, 6, 1, 23, 0, 0, 0, time.UTC)).refused(t, []string{keyend.OverlapOpen},
		"its day is 2026-06-01, as retire_on in the root file says in place of 2029-12-31")
	rr2New(b, "B", openpgp.Superseded, time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC)).ends(t, "retire_on: 2026-06-01", "the day was too far away")
}

// The end of B is stopped at each write. After every stop the same command ends the run, and nothing that stood is replaced.
func TestRevokeOfAReplacedKeyStoppedAtEachWrite(t *testing.T) {
	b := rr2Bundle(t, "", rr2All...)
	stops, recordStood := 0, 0
	for n := 0; ; n++ {
		if n > 300 {
			t.Fatal("the run does not end")
		}
		dir := filepath.Join(t.TempDir(), "bundle")
		if err := os.CopyFS(dir, os.DirFS(b.Dir)); err != nil {
			t.Fatal(err)
		}
		r := rr2New(b, "B", openpgp.Superseded, raOver)
		r.dir, r.left = dir, n
		err := r.run(t)
		if err == nil {
			break
		}
		if !errors.Is(err, errRvkCut) {
			t.Fatalf("stop %d: %v", n, err)
		}
		stops++
		stopped := rvkFiles(t, dir)
		records, _ := filepath.Glob(filepath.Join(dir, "history", "*-revoke", "record.json"))
		again := rr2New(b, "B", openpgp.Superseded, raOver)
		again.dir = dir
		err = again.run(t)
		var refusal *ceremony.RefusedError
		switch {
		case len(records) > 0:
			recordStood++
			if !errors.As(err, &refusal) || !slices.Equal(refusal.Reasons, []string{ceremony.ReasonKeyRevoked}) {
				t.Fatalf("stop %d: the record stands, and the rerun: %v", n, err)
			}
		case err != nil:
			t.Fatalf("stop %d: the rerun: %v", n, err)
		}
		after := rvkFiles(t, dir)
		for p, data := range stopped {
			if after[p] != data {
				t.Errorf("stop %d: the rerun replaced %s", n, p)
			}
		}
		if st := raState(t, dir); st.Published().Label != "D" || st.Replaced() != nil || st.LiveStandby().Label != "E" {
			t.Fatalf("stop %d: the keys are %s", n, fbKeys(st))
		}
	}
	if stops < 20 || recordStood == 0 {
		t.Errorf("%d stops, %d with the record", stops, recordStood)
	}
}
