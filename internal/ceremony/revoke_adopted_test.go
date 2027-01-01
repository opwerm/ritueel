package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keyend"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// raStore is a key store that holds packets by reason, and asks for the passphrase as the real one does.
type raStore struct {
	src     software.PassphraseSource
	packets map[string][]byte
	opened  *[][]byte // what the store gave out
}

func (s raStore) ReadRevocation(ctx context.Context, label, reason string) ([]byte, error) {
	pass, err := s.src.Passphrase(ctx, software.Purpose{Label: label, File: software.FileRevocation})
	if err != nil {
		return nil, err
	}
	if string(pass) != qmNewPass {
		return nil, software.ErrWrongPassphrase
	}
	out := bytes.Clone(s.packets[reason])
	*s.opened = append(*s.opened, out)
	return out, nil
}

func (raStore) Close() error { return nil }

// raRun is one run of revoke of the adopted key A.
type raRun struct {
	b      *severaltest.Bundle
	dir    string // the bundle folder, "" for that of b
	keyDir string
	src    *qmSource
	reason openpgp.Reason
	at     time.Time
	typed  io.Reader
	left   int // the steps that write
	again  bool
	// packets replace the revocations of b in the store; real is a run over the files of keyDir.
	packets map[string][]byte
	opened  [][]byte
	real    bool
	said    *bytes.Buffer
}

func raNew(t *testing.T, b *severaltest.Bundle, reason openpgp.Reason) *raRun {
	t.Helper()
	keyDir := t.TempDir()
	for _, reason := range []openpgp.Reason{openpgp.Compromised, openpgp.Superseded} {
		if err := os.WriteFile(filepath.Join(keyDir, "A.revocation."+reason.Text+".pgp.age"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &raRun{b: b, keyDir: keyDir, src: &qmSource{}, reason: reason, at: severaltest.Born.AddDate(0, 1, 0), left: 1000,
		typed: strings.NewReader(b.Fingerprint("A")[:8] + "\n"), said: &bytes.Buffer{},
		packets: map[string][]byte{
			openpgp.Compromised.Text: b.RevocationPacket("A", openpgp.Compromised),
			openpgp.Superseded.Text:  b.RevocationPacket("A", openpgp.Superseded),
		}}
}

func (r *raRun) run(t *testing.T) (*ceremony.RevokeDone, error) {
	t.Helper()
	dir := r.dir
	if dir == "" {
		dir = r.b.Dir
	}
	past, err := os.ReadDir(filepath.Join(dir, "history"))
	if err != nil {
		t.Fatal(err)
	}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	in := ceremony.RevokeIn{
		Writer: &fsx.Writer{FS: rvkCut{FS: fsys, left: &r.left}},
		Env: ceremony.Env{Now: func() time.Time { return r.at.Add(time.Duration(len(past)) * time.Second) }, In: r.typed, InIsTerminal: true,
			Out: ceremony.NewConsole(r.said, r.said)},
		Label: "A", Reason: r.reason, KeyDir: r.keyDir, BundleDir: dir, Passphrases: r.src, PassphrasesAgain: r.again,
	}
	if !r.real {
		in.OpenStore = func(_, _ string, src software.PassphraseSource) (ceremony.RevocationStore, error) {
			return raStore{src: src, packets: r.packets, opened: &r.opened}, nil
		}
	}
	return ceremony.Revoke(context.Background(), in)
}

// refused holds a run that must refuse with the codes and the words, and that asks for the passphrase asks times and writes nothing.
func (r *raRun) refused(t *testing.T, asks int, codes []string, words ...string) {
	t.Helper()
	before := rvkFiles(t, r.b.Dir)
	_, err := r.run(t)
	var refusal *ceremony.RefusedError
	var backend *ceremony.BackendError
	var got []string
	switch {
	case errors.As(err, &refusal):
		got = refusal.Reasons
	case errors.As(err, &backend):
		got = backend.Reasons
	default:
		t.Fatalf("no refusal: %v", err)
	}
	if !slices.Equal(got, codes) {
		t.Fatalf("%q, want %q: %v", got, codes, err)
	}
	for _, w := range append(words, "nothing was written") {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("no %q in: %v", w, err)
		}
	}
	if len(r.src.asks) != asks {
		t.Errorf("%d questions for the passphrase, want %d", len(r.src.asks), asks)
	}
	if after := rvkFiles(t, r.b.Dir); len(after) != len(before) || r.left != 1000 {
		t.Errorf("%d files, and %d before; %d steps that write", len(after), len(before), 1000-r.left)
	}
	if r.keyDir != "" && strings.Contains(err.Error()+r.said.String(), r.keyDir) {
		t.Error("the words hold the path of the key directory")
	}
}

func (r *raRun) says(t *testing.T, words ...string) {
	t.Helper()
	for _, w := range words {
		if !strings.Contains(r.said.String(), w) {
			t.Errorf("no %q in:\n%s", w, r.said)
		}
	}
}

func raState(t *testing.T, dir string) *personalstate.State {
	t.Helper()
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	rep, err := history.Check(context.Background(), fsys)
	if err != nil || !rep.Clean() {
		t.Fatalf("the history: %v %+v", err, rep.Failing())
	}
	st, err := personalstate.Read(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// raBorn is a bundle after a birth whose record holds the day.
func raBorn(t *testing.T, day string) *severaltest.Bundle {
	t.Helper()
	b := severaltest.New(t)
	b.Adopt()
	b.Overlap = day
	b.Birth()
	return b
}

// raReady is raBorn with a live key to sign, to sign in and to encrypt under B.
func raReady(t *testing.T, day string) *severaltest.Bundle {
	t.Helper()
	b := raBorn(t, day)
	at := severaltest.Born.AddDate(0, 0, 1)
	b.Bind("B", "sign", "signing", at)
	b.Bind("B", "authenticate", "ssh", at.Add(time.Hour))
	b.Bind("B", "encrypt", "", at.Add(2*time.Hour))
	return b
}

// raRoot writes a root file with the three keys, and more members at the entry of A.
func raRoot(t *testing.T, b *severaltest.Bundle, day, more string) {
	t.Helper()
	path := filepath.Join(b.Dir, "want", "roots", "personal.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	text := "version: 1\nkind: openpgp\nkeys:\n" +
		"  - {label: A, role: adopted, fingerprint: " + strings.ToUpper(b.Fingerprint("A")) + ", valid_until: \"2029-01-01\"" + more + "}\n" +
		"  - {label: B, role: published, card: root-1, replaces: A, overlap_until: \"" + day + "\", user_ids: [quokka@example.org]}\n" +
		"  - {label: C, role: standby, card: root-2, user_ids: [quokka@example.org]}\n"
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

const raDay = "2026-08-31"

// The day is over from 2026-09-01 on, in UTC.
var raOver = time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)

// A stolen main key ends at once, before its day and with no new day-to-day key.
func TestRevokeOfTheAdoptedKeyAsCompromisedOnAnyDay(t *testing.T) {
	b := raBorn(t, raDay)
	r := raNew(t, b, openpgp.Compromised)
	done, err := r.run(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, r.said)
	}
	st := raState(t, b.Dir)
	a := st.Adopted()
	if !a.Revoked || !a.Ended || a.Reason != openpgp.Compromised.Text || st.Published().Label != "B" || st.Published().Revoked || len(done.Artifacts) == 0 {
		t.Errorf("%+v", a)
	}
	if len(r.src.asks) != 1 {
		t.Errorf("%d questions for the passphrase", len(r.src.asks))
	}
	if len(r.opened) != 1 || len(r.opened[0]) == 0 || slices.ContainsFunc(r.opened[0], func(b byte) bool { return b != 0 }) {
		t.Error("the opened revocation is not cleared after use")
	}
	r.says(t, "revoke key A", "as compromised", "the main key that you brought along", "THIS CANNOT BE TAKEN BACK",
		"the published key stays key B", "no standby takes over", "key B and key C too", "refuses all of them",
		"old Git commits and releases stay as they are", "old mail is still opened by the keys that open it now", "the key directory opens no old mail",
		"The key directory holds no key for mail",
		"ritueel keys publish sends the ended public key afterwards",
		"1. run ritueel keys publish", "--find-older", "due under key B: a live subkey to sign, authenticate, encrypt",
		"leave the entry of key A in the root file")
	if strings.Contains(r.said.String(), "WARNING") || strings.Contains(r.said.String(), "the day of key A") {
		t.Errorf("words of another end:\n%s", r.said)
	}
	// a second run says the next steps again, and asks for no passphrase
	second := raNew(t, b, openpgp.Compromised)
	second.refused(t, 0, []string{ceremony.ReasonKeyRevoked}, "revoked already")
	second.says(t, "1. run ritueel keys publish")
}

// A bundle that holds the brought-along key alone: nothing is left to sign with, and the end is allowed with a warning.
func TestRevokeOfTheOnlyMainKey(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	raNew(t, b, openpgp.Superseded).refused(t, 0, []string{keyend.TargetRequired}, "no key of this bundle takes its place", "--reason compromised")
	r := raNew(t, b, openpgp.Compromised)
	_, err := r.run(t)
	st := raState(t, b.Dir) // it names what the history check refuses
	if err != nil {
		t.Fatalf("%v\n%s", err, r.said)
	}
	if !st.Revoked || len(st.MainKeys) != 1 || !st.MainKeys[0].Ended {
		t.Errorf("%v %+v", st.Revoked, st.MainKeys)
	}
	r.says(t, "WARNING: nothing is left to sign with", "no main key of this bundle is valid now", "replaces: none", "Keep this folder")
	if strings.Contains(r.said.String(), "3. make what is due") {
		t.Errorf("a step that cannot be done:\n%s", r.said)
	}
}

// The published key has ended and is not revoked: nothing signs now, and the words say so.
func TestRevokeOfTheAdoptedKeyBesideAPublishedKeyThatHasEnded(t *testing.T) {
	b := raReady(t, raDay)
	end := raState(t, b.Dir).Published().End
	r := raNew(t, b, openpgp.Compromised)
	r.at = end.Add(time.Hour)
	if _, err := r.run(t); err != nil {
		t.Fatalf("%v\n%s", err, r.said)
	}
	day := end.UTC().Format(time.DateOnly)
	r.says(t, "the published key stays key B", "WARNING: nothing is left to sign with now. Key B, the published key, ended on "+day, "it ended on "+day+": it needs a later end")

	// the day before, it still signs
	b = raReady(t, raDay)
	r = raNew(t, b, openpgp.Compromised)
	r.at = end.AddDate(0, 0, -1)
	if _, err := r.run(t); err != nil {
		t.Fatalf("%v\n%s", err, r.said)
	}
	if strings.Contains(r.said.String(), "WARNING") {
		t.Errorf("a warning for a key that is valid:\n%s", r.said)
	}
}

// Both born keys are revoked already: the adopted key was the last one.
func TestRevokeOfTheLastValidMainKey(t *testing.T) {
	b := raBorn(t, raDay)
	b.RevokeKey("C", openpgp.Compromised)
	b.RevokeKey("B", openpgp.Compromised)
	s := raNew(t, b, openpgp.Superseded)
	s.at = raOver
	s.refused(t, 0, []string{keyend.TargetRequired}, "key B, which took its place, is revoked", "--reason compromised")
	r := raNew(t, b, openpgp.Compromised)
	if _, err := r.run(t); err != nil {
		t.Fatalf("%v\n%s", err, r.said)
	}
	for _, k := range raState(t, b.Dir).MainKeys {
		if !k.Revoked {
			t.Errorf("key %s is not revoked", k.Label)
		}
	}
	r.says(t, "WARNING: nothing is left to sign with")
}

func TestRevokeOfTheAdoptedKeyAsSupersededAfterItsDay(t *testing.T) {
	b := raReady(t, raDay)
	early := raNew(t, b, openpgp.Superseded)
	early.at = raOver.Add(-time.Minute)
	early.refused(t, 0, []string{keyend.OverlapOpen}, "its day is "+raDay, "that day is not over", "in UTC", "retire_on", "retire_reason", "--reason compromised")

	r := raNew(t, b, openpgp.Superseded)
	r.at = raOver
	done, err := r.run(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, r.said)
	}
	st := raState(t, b.Dir)
	if a := st.Adopted(); !a.Revoked || !a.Ended || a.Reason != openpgp.Superseded.Text || len(done.Artifacts) == 0 {
		t.Errorf("%+v", a)
	}
	r.says(t, "as superseded", "the day of key A: "+raDay, "still accepts those that are older than the adoption", "WARNING: this revocation carries the date of the adoption", "1. run ritueel keys publish")
	if strings.Contains(r.said.String(), "3. make what is due") {
		t.Errorf("nothing is due:\n%s", r.said)
	}
}

// Everything that stands in the way is named at once, each capability by its name.
func TestRevokeOfTheAdoptedKeyAsSupersededNamesAllThatIsMissing(t *testing.T) {
	b := raBorn(t, raDay)
	r := raNew(t, b, openpgp.Superseded)
	r.refused(t, 0, []string{keyend.OverlapOpen, keyend.StillNeeded}, "its day is "+raDay, "key B", "no live key to sign, and none to authenticate, and none to encrypt")
	b.Bind("B", "sign", "signing", severaltest.Born.AddDate(0, 0, 1))
	r = raNew(t, b, openpgp.Superseded)
	r.at = raOver
	r.refused(t, 0, []string{keyend.StillNeeded}, "no live key to authenticate, and none to encrypt")
	b.Bind("B", "authenticate", "ssh", severaltest.Born.AddDate(0, 0, 2))
	r = raNew(t, b, openpgp.Superseded)
	r.at = raOver
	r.refused(t, 0, []string{keyend.StillNeeded}, "no live key to encrypt")
}

// A record of an old version holds no day: six months count.
func TestRevokeOfTheAdoptedKeyWithNoRecordedDay(t *testing.T) {
	b := raReady(t, "")
	r := raNew(t, b, openpgp.Superseded)
	r.at = severaltest.Born.AddDate(0, 5, 27)
	r.refused(t, 0, []string{keyend.OverlapOpen}, "2026-09-01T10:00:00Z, six months after the birth")
	r = raNew(t, b, openpgp.Superseded)
	r.at = severaltest.Born.AddDate(0, 6, 0)
	if _, err := r.run(t); err != nil {
		t.Fatal(err)
	}
}

// The root file may give another day than the recorded one, with a reason: earlier, for a day that was written too far
// away, or later.
func TestRevokeOfTheAdoptedKeyOnTheDayOfTheRootFile(t *testing.T) {
	const reason = ", retire_on: \"2026-05-01\", retire_reason: the day was too far away"
	for _, c := range []struct {
		name, recorded string
		at             time.Time
		ends           bool
	}{
		{"an earlier day that is over", "2029-12-31", time.Date(2026, 5, 2, 0, 0, 0, 0, time.UTC), true},
		{"an earlier day that is not over", "2029-12-31", time.Date(2026, 5, 1, 23, 0, 0, 0, time.UTC), false},
		{"a later day that is not over", "2026-04-01", time.Date(2026, 5, 1, 23, 0, 0, 0, time.UTC), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := raReady(t, c.recorded)
			raRoot(t, b, c.recorded, reason)
			r := raNew(t, b, openpgp.Superseded)
			r.at = c.at
			if !c.ends {
				r.refused(t, 0, []string{keyend.OverlapOpen}, "its day is 2026-05-01, as retire_on in the root file says in place of "+c.recorded)
				return
			}
			if _, err := r.run(t); err != nil {
				t.Fatalf("%v\n%s", err, r.said)
			}
			// both days and the reason stand in the transcript too
			transcripts, _ := filepath.Glob(filepath.Join(b.Dir, "history", "*-revoke", "transcript.txt"))
			if len(transcripts) != 1 {
				t.Fatalf("%q", transcripts)
			}
			text, err := os.ReadFile(transcripts[0])
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range []string{"the day of key A: " + c.recorded, "retire_on: 2026-05-01", "the day was too far away"} {
				if !bytes.Contains(text, []byte(w)) {
					t.Errorf("no %q in the transcript:\n%s", w, text)
				}
			}
			raState(t, b.Dir)
		})
	}
	// the overlap that the root file repeats is not the way: another day there changes nothing
	b := raReady(t, "2029-12-31")
	raRoot(t, b, "2026-04-01", "")
	r := raNew(t, b, openpgp.Superseded)
	r.at = raOver
	r.refused(t, 0, []string{keyend.OverlapOpen}, "its day is 2029-12-31")
	// and neither is an entry of another key under the same label
	raRoot(t, b, "2029-12-31", reason)
	path := filepath.Join(b.Dir, "want", "roots", "personal.yaml")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(string(text), strings.ToUpper(b.Fingerprint("A")), strings.Repeat("AB", 20), 1)
	if other == string(text) {
		t.Fatal("the root file does not name the key")
	}
	if err := os.WriteFile(path, []byte(other), 0o644); err != nil {
		t.Fatal(err)
	}
	r = raNew(t, b, openpgp.Superseded)
	r.at = raOver
	r.refused(t, 0, []string{keyend.OverlapOpen}, "its day is 2029-12-31, as the birth")
}

// A root file that cannot be read stops the end in good order, and not the end of a stolen key.
func TestRevokeOfTheAdoptedKeyWithARootFileThatCannotBeRead(t *testing.T) {
	b := raReady(t, raDay)
	raRoot(t, b, raDay, ", retire_on: \"2026-05-01\"")
	r := raNew(t, b, openpgp.Superseded)
	r.at = raOver
	if _, err := r.run(t); err == nil || !strings.Contains(err.Error(), "a wanted file is refused, and nothing was written") || len(r.src.asks) != 0 {
		t.Fatalf("%v", err)
	}
	r = raNew(t, b, openpgp.Compromised)
	if _, err := r.run(t); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeOfTheAdoptedKeyRefusesWhatTheKeyDirectoryHolds(t *testing.T) {
	b := raReady(t, raDay)
	other := raBorn(t, raDay)
	for _, c := range []struct {
		name  string
		edit  func(r *raRun)
		asks  int
		code  string
		words []string
	}{
		{"no key directory given", func(r *raRun) { r.keyDir = "" }, 0, ceremony.ReasonAdoptedKey, []string{"that you brought along", "--key-dir DIR", "in place of --material"}},
		{"a folder that is not there", func(r *raRun) { r.keyDir = filepath.Join(r.keyDir, "gone") }, 0, ceremony.ReasonKeyDir, []string{"With no copy left, ritueel cannot end this key"}},
		{"a folder without the revocation", func(r *raRun) { r.keyDir = t.TempDir() }, 0, ceremony.ReasonKeyFile,
			[]string{"A.revocation.compromised.pgp.age", "the key directory of the adoption, or a copy of it", "With no copy left, ritueel cannot end this key"}},
		{"the bundle folder", func(r *raRun) { r.keyDir = filepath.Join(b.Dir, "history") }, 0, ceremony.ReasonKeyDir, nil},
		{"another key", func(r *raRun) {
			r.packets[openpgp.Compromised.Text] = other.RevocationPacket("A", openpgp.Compromised)
		}, 1, ceremony.ReasonRevocationOtherKey, []string{"give the key directory of its adoption"}},
		{"another reason", func(r *raRun) { r.packets[openpgp.Compromised.Text] = r.packets[openpgp.Superseded.Text] }, 1, ceremony.ReasonRevocationReason, []string{"another reason than its name says"}},
		{"no revocation", func(r *raRun) { r.packets[openpgp.Compromised.Text] = []byte("x") }, 1, ceremony.ReasonRevocationFile, []string{"does not hold a revocation"}},
		{"another adoption of the key", func(r *raRun) {
			first := b.RevocationFile("A", openpgp.Compromised)
			b.RemakeRevocation("A", openpgp.Compromised)
			r.packets[openpgp.Compromised.Text] = b.RevocationPacket("A", openpgp.Compromised)
			if b.RevocationFile("A", openpgp.Compromised).SHA256() == first.SHA256() {
				t.Fatal("the two revocations are the same")
			}
		}, 1, ceremony.ReasonRevocationNotOfBirth, []string{"Give the key directory of this adoption"}},
		{"a wrong passphrase", func(r *raRun) {
			r.src.wrong = map[software.Role]string{software.KeyFile: qmExportPass + " wrong wrong wrong"}
		}, 1, ceremony.ReasonWrongPassphrase, []string{"did not open the revocation file"}},
		{"a wrong passphrase, three times", func(r *raRun) {
			r.again = true
			r.src.wrong = map[software.Role]string{software.KeyFile: qmExportPass + " wrong wrong wrong"}
		}, 3, ceremony.ReasonWrongPassphrase, []string{"did not open the revocation file"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := raNew(t, b, openpgp.Compromised)
			c.edit(r)
			r.refused(t, c.asks, []string{c.code}, c.words...)
		})
	}
}

// A key that was born on a card takes its file, and no key directory.
func TestRevokeOfABornKeyRefusesAKeyDirectory(t *testing.T) {
	b := raBorn(t, raDay)
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	_, err = ceremony.Revoke(context.Background(), ceremony.RevokeIn{Writer: &fsx.Writer{FS: fsys},
		Env:   ceremony.Env{Now: func() time.Time { return raOver }, Out: ceremony.NewConsole(io.Discard, io.Discard)},
		Label: "B", Reason: openpgp.Compromised, KeyDir: t.TempDir(), BundleDir: b.Dir, Passphrases: &qmSource{}})
	var r *ceremony.RefusedError
	if !errors.As(err, &r) || !strings.Contains(r.Msg, "give --material FILE in place of --key-dir") {
		t.Fatalf("%v", err)
	}
}

// Another word than the fingerprint of the key writes nothing.
func TestRevokeOfTheAdoptedKeyNeedsTheTypedFingerprint(t *testing.T) {
	b := raBorn(t, raDay)
	before := rvkFiles(t, b.Dir)
	r := raNew(t, b, openpgp.Compromised)
	r.typed = strings.NewReader(b.Fingerprint("B")[:8] + "\n")
	if _, err := r.run(t); !errors.Is(err, ceremony.ErrNotConfirmed) || r.left != 1000 || len(rvkFiles(t, b.Dir)) != len(before) {
		t.Fatalf("%v", err)
	}
}

// The day of the root file is judged again after the wait.
func TestRevokeOfTheAdoptedKeyWhoseDayChangedWhileItWaited(t *testing.T) {
	b := raReady(t, raDay)
	raRoot(t, b, raDay, ", retire_on: \"2026-05-01\", retire_reason: one")
	r := raNew(t, b, openpgp.Superseded)
	r.at = raOver
	r.typed = &rvkThen{line: strings.NewReader(b.Fingerprint("A")[:8] + "\n"), then: func() {
		raRoot(t, b, raDay, ", retire_on: \"2026-05-02\", retire_reason: two")
	}}
	r.refused(t, 1, []string{ceremony.ReasonBundleChanged}, "the bundle changed while revoke waited")
}

// The end of A is stopped at each write, for each kind of trust set. After every stop the same command ends the run.
func TestRevokeOfTheAdoptedKeyStoppedAtEachWrite(t *testing.T) {
	alone := severaltest.New(t)
	alone.Adopt()
	for _, c := range []struct {
		name   string
		b      *severaltest.Bundle
		reason openpgp.Reason
	}{
		{"with born keys", raReady(t, raDay), openpgp.Superseded},
		{"the only key", alone, openpgp.Compromised},
	} {
		t.Run(c.name, func(t *testing.T) {
			stops, setStood := 0, 0
			for n := 0; ; n++ {
				if n > 300 {
					t.Fatal("the run does not end")
				}
				dir := filepath.Join(t.TempDir(), "bundle")
				if err := os.CopyFS(dir, os.DirFS(c.b.Dir)); err != nil {
					t.Fatal(err)
				}
				before := rvkFiles(t, dir)
				r := raNew(t, c.b, c.reason)
				r.dir, r.at, r.left = dir, raOver, n
				_, err := r.run(t)
				if err == nil {
					break
				}
				if !errors.Is(err, errRvkCut) {
					t.Fatalf("stop %d: %v", n, err)
				}
				stops++
				stopped := rvkFiles(t, dir)
				recorded, added := false, false
				for p := range stopped {
					if _, ok := before[p]; ok {
						continue
					}
					recorded = recorded || strings.HasSuffix(p, "-revoke/record.json")
					added = added || strings.HasPrefix(p, "trust/")
				}
				if !recorded && !strings.Contains(err.Error(), "with the same key directory and the same reason") {
					t.Errorf("stop %d says no way: %v", n, err)
				}
				if added && !recorded {
					setStood++
					raOtherAfterAStop(t, c.b, dir, c.reason)
				}
				again := raNew(t, c.b, c.reason)
				again.dir, again.at = dir, raOver
				_, err = again.run(t)
				var refusal *ceremony.RefusedError
				switch {
				case recorded && (!errors.As(err, &refusal) || !slices.Equal(refusal.Reasons, []string{ceremony.ReasonKeyRevoked})):
					t.Fatalf("stop %d: the record stands, and the rerun: %v", n, err)
				case !recorded && err != nil:
					t.Fatalf("stop %d: the rerun: %v", n, err)
				}
				after := rvkFiles(t, dir)
				for p, data := range stopped {
					if after[p] != data {
						t.Errorf("stop %d: the rerun replaced %s", n, p)
					}
				}
				if a := raState(t, dir).Adopted(); a == nil || !a.Ended {
					t.Fatalf("stop %d: the adopted key: %+v", n, a)
				}
			}
			if stops < 10 || setStood == 0 {
				t.Errorf("%d stops, %d with the set", stops, setStood)
			}
		})
	}
}

// raOtherAfterAStop runs the end of A with the other reason, over a set that a stopped run left: the words name that run.
func raOtherAfterAStop(t *testing.T, b *severaltest.Bundle, dir string, stopped openpgp.Reason) {
	t.Helper()
	if stopped == openpgp.Compromised {
		return // the only key does not end as superseded
	}
	other := raNew(t, b, openpgp.Compromised)
	other.dir, other.at = dir, raOver
	_, err := other.run(t)
	var refusal *ceremony.RefusedError
	if !errors.As(err, &refusal) || !slices.Equal(refusal.Reasons, []string{ceremony.ReasonSetStands}) {
		t.Fatalf("%v", err)
	}
	rvkWords(t, refusal.Msg, "ritueel revoke A --reason "+stopped.Text+" --key-dir DIR", "the key directory of the adoption of key A", "then not needed")
}

// The real key store: the sealed revocation is read with the passphrase of the adoption, and the key directory stays as it was. The key file itself
// is not needed.
func TestRevokeOfTheAdoptedKeyFromARealKeyDirectory(t *testing.T) {
	b := raBorn(t, raDay)
	r := raNew(t, b, openpgp.Compromised)
	r.keyDir, r.real, r.again = t.TempDir(), true, true
	st, err := software.Open(software.Config{KeyDir: r.keyDir, BundleDir: b.Dir, Mode: software.ModePassphrase, Passphrases: &qmSource{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(st.SaveRevocation("A", openpgp.Compromised.Text, b.RevocationPacket("A", openpgp.Compromised)), st.Close()); err != nil {
		t.Fatal(err)
	}
	before := rvkFiles(t, r.keyDir)
	if len(before) != 1 {
		t.Fatalf("%d files", len(before))
	}
	wrong := raNew(t, b, openpgp.Compromised)
	wrong.keyDir, wrong.real = r.keyDir, true
	wrong.src.wrong = map[software.Role]string{software.KeyFile: qmExportPass + " wrong wrong wrong"}
	wrong.refused(t, 1, []string{ceremony.ReasonWrongPassphrase}, "the key directory is as it was")
	if _, err := r.run(t); err != nil {
		t.Fatalf("%v\n%s", err, r.said)
	}
	if !raState(t, b.Dir).Adopted().Ended {
		t.Error("the adopted key did not end")
	}
	after := rvkFiles(t, r.keyDir)
	for p, data := range before {
		if after[p] != data || len(after) != 1 {
			t.Errorf("the key directory changed: %d files", len(after))
		}
	}
	if strings.Contains(r.said.String(), qmNewPass) {
		t.Error("the words hold the passphrase")
	}
	if _, err := os.Lstat(filepath.Join(r.keyDir, "A.openpgp.key.age")); !errors.Is(err, fs.ErrNotExist) {
		t.Error("a key file is there")
	}
}
