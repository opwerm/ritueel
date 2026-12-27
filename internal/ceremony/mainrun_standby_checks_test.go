package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/status"
)

// The tests of the run of one new standby after the adopted key is revoked, of its checks alone, and of a stop at
// every write. The names have MainKeyStandbyRun.

// msrRevokeAdopted writes the ceremony that puts the revocation of the adopted key A, the file that its adoption
// made, into the certificate of A. No command of the program writes such a ceremony, so it is written here.
func msrRevokeAdopted(t *testing.T, m *mrW) {
	t.Helper()
	st := m.state()
	store, err := software.Open(software.Config{KeyDir: m.keyDir(), BundleDir: m.dir(), Mode: software.ModePassphrase, Passphrases: m.cgW})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	packet, err := store.ReadRevocation(context.Background(), "A", openpgp.Superseded.Text)
	if err != nil {
		t.Fatal(err)
	}
	var armoured bytes.Buffer
	w, err := armor.Encode(&armoured, openpgp.RevocationArmourType, nil)
	if err == nil {
		_, err = w.Write(packet)
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	revocation, err := openpgp.ReadKeyRevocation(append(armoured.Bytes(), '\n'))
	if err != nil {
		t.Fatal(err)
	}

	set := map[string][]byte{}
	for _, pattern := range []string{"*", "*/*"} {
		paths, err := filepath.Glob(filepath.Join(m.dir(), filepath.FromSlash(st.SetDir), pattern))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range paths {
			rel, _ := filepath.Rel(filepath.Join(m.dir(), filepath.FromSlash(st.SetDir)), p)
			if rel != personalset.VouchesDir {
				set[filepath.ToSlash(rel)] = m.read(st.SetDir + "/" + filepath.ToSlash(rel))
			}
		}
	}
	a := st.AdoptedState().Fingerprint
	revoked, err := openpgp.MergeKeyRevocation(set[a+".pgp"], revocation, openpgp.Superseded)
	if err != nil {
		t.Fatal(err)
	}
	set[a+".pgp"] = revoked
	if set[a+".asc"], err = openpgp.ArmourPublicKey(revoked); err != nil {
		t.Fatal(err)
	}

	rep, err := history.Check(context.Background(), m.fs())
	if err != nil || len(rep.Ends) != 1 {
		t.Fatalf("the history: %v", err)
	}
	m.now = m.now.Add(time.Hour)
	folder := m.now.UTC().Format("20060102T150405Z") + "-apply"
	seq := st.Sets[len(st.Sets)-1].Sequence + 1
	dir := "trust/" + personalset.SetName(seq, files.Digest(set[st.Published().Fingerprint+".pgp"]))
	var listed []files.FileRef
	for name, data := range set {
		m.write(dir+"/"+name, string(data))
		listed = append(listed, files.FileRef{Path: dir + "/" + name, SHA256: files.Digest(data)})
	}
	slices.SortFunc(listed, func(x, y files.FileRef) int { return strings.Compare(x.Path, y.Path) })
	settings := m.read("ritueel.yaml")
	copies := []files.FileRef{{Path: "ritueel.yaml", SHA256: files.Digest(settings)}}
	applies := []any{map[string]any{"change": "identity", "object": "openpgp/A"}}
	plan := files.Plan{Version: 1, Command: files.CommandApply, Ceremony: folder, LastRecordSHA256: rep.Ends[0],
		TrustSequence: &seq, Wanted: copies, Applies: applies}
	planBytes, err := plan.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	attempt := files.Attempt{Version: 1, Ceremony: folder, PlanSHA256: files.Digest(planBytes)}
	attemptBytes, err := attempt.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	transcript := "the revocation of A\n"
	record := files.Record{Version: 1, Command: files.CommandApply, Outcome: files.OutcomeCompleted, Ceremony: folder,
		PrevRecordSHA256: rep.Ends[0], Wanted: copies, TranscriptSHA256: files.Digest([]byte(transcript)),
		PlanSHA256: files.Digest(planBytes), Applied: applies, Artifacts: listed, TrustSequence: seq}
	recordBytes, err := record.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	base := "history/" + folder + "/"
	m.write(base+files.PlanFile, string(planBytes))
	m.write(base+files.AttemptFile, string(attemptBytes))
	m.write(base+files.WantedDir+"/ritueel.yaml", string(settings))
	m.write(base+files.TranscriptFile, transcript)
	m.write(base+files.RecordFile, string(recordBytes))
	m.clean("the revocation of A")
}

// msrNoPass fails the test when the passphrase of a key file is asked.
type msrNoPass struct{ t *testing.T }

func (p msrNoPass) Passphrase(context.Context, software.Purpose) ([]byte, error) {
	p.t.Error("the passphrase of a key file was asked")
	return nil, errors.New("not to be asked")
}

// With A revoked no key file is read: none is named, no passphrase is asked, and the published key alone certifies D.
func TestTheMainKeyStandbyRunWithARevokedAdoptedKey(t *testing.T) {
	s := msrNewAfter(t, "B", func(m *mrW) { msrRevokeAdopted(t, m) })
	s.ride = func(in *ceremony.RunIn) {
		in.MainKeys, in.Passphrases, in.KeyDir = s.input(), msrNoPass{t}, ""
	}
	before := writesTo(s.cards[s.published])
	p, done, err := s.bear()
	if err != nil {
		t.Fatalf("%v\n%s", err, s.console)
	}
	s.held(p, done, before)
	if p.MainKeyBirth.Adopted != nil {
		t.Errorf("the plan names A: %+v", p.MainKeyBirth.Adopted)
	}
	if by, _ := filepath.Glob(filepath.Join(s.dir(), filepath.FromSlash(done.TrustSet), "vouches", "openpgp-D-by-*")); len(by) != 1 ||
		filepath.Base(by[0]) != "openpgp-D-by-C.pgp" {
		t.Errorf("D is certified by %v", by)
	}
}

// runInOf is what the run of the plan gets.
func (s *msrW) runInOf(p *ceremony.PlanOut, found *ceremony.Found) ceremony.RunIn {
	s.t.Helper()
	in := ceremony.RunIn{Writer: &fsx.Writer{FS: s.fs()}, Env: s.env(p.Prefix), Plan: p, KeyDir: s.keyDir(), BundleDir: s.dir(),
		Passphrases: s.cgW, PassphrasesAgain: s.again, Wanted: found.Wanted}
	s.ride(&in)
	return in
}

// The checks that a whole run cannot show: each step alone, on the bundle of a real first birth.
func TestTheMainKeyStandbyRunHoldsEachStep(t *testing.T) {
	s := msrNew(t, "B")
	p, found := s.mkyPlan()
	begin := func() *ceremony.BirthRun {
		t.Helper()
		b, err := ceremony.NewBirthRun(context.Background(), s.runInOf(p, found))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	says := func(what string, err error, words string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), words) {
			t.Errorf("%s: %v", what, err)
		}
	}
	says("another adopted key", begin().Judge(func(a *files.MainKeyAdopted) { a.Fingerprint = strings.Repeat("0", 40) }),
		"made for another adopted key")
	says("another label", begin().Judge(func(a *files.MainKeyAdopted) { a.Label = "Z" }), "made for another adopted key")

	if err := begin().WholeSet(nil, ""); err != nil {
		t.Fatalf("the present set alone: %v", err)
	}
	certifier := p.MainKeyBirth.Certifier.Fingerprint
	says("a file that stands", begin().WholeSet(nil, certifier+".pgp"), "is one of the present trust set")
	says("a set that lost a file", begin().WholeSet(func(in *ceremony.MainSetIn) {
		for name := range in.Files {
			if strings.HasPrefix(name, "vouches/") {
				delete(in.Files, name)
				return
			}
		}
		t.Error("the set has no vouch file")
	}, ""), "does not pass the rules")

	var file string
	var old []byte
	says("a changed vouch file", begin().JudgePresent(func(dir string) {
		paths, err := filepath.Glob(filepath.Join(s.dir(), filepath.FromSlash(dir), "vouches", "*"))
		if err != nil || len(paths) == 0 {
			t.Fatal(err)
		}
		file = dir + "/vouches/" + filepath.Base(paths[0])
		old = s.read(file)
		s.write(file, "x")
	}), "the present trust set does not read")
	s.write(file, string(old))

	n, err := begin().OutsideFiles()
	if err != nil || n != 2 {
		t.Errorf("the folder was tried for %d files: %v\n%s", n, err, s.console)
	}
}

// A record of a birth that does not leave the new key as the standby is refused.
func TestTheMainKeyStandbyRunChecksTheStandby(t *testing.T) {
	s := msrNew(t, "B")
	p, found := s.mkyPlan()
	if _, err := s.run(p, found); err != nil {
		t.Fatalf("%v\n%s", err, s.console)
	}
	b, err := ceremony.NewBirthRun(context.Background(), s.runInOf(p, found))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.CheckBirth(p.MainKeyBirth.Certifier.Fingerprint); err == nil || !strings.Contains(err.Error(), "as the standby of the published key") {
		t.Errorf("err %v", err)
	}
}

// The new card does not open after the attempt: the words are those of a stop, and close settles it.
func TestTheMainKeyStandbyRunStopsAtTheCardOfTheBirth(t *testing.T) {
	s := msrNew(t, "B")
	var plan string
	s.ride = func(in *ceremony.RunIn) {
		in.MainKeys = s.input()
		open := in.MainKeys.Birth
		plan = in.Plan.Name
		in.MainKeys.Birth = func(ctx context.Context, serial uint32, row int) (ceremony.MainKeyBirthCard, error) {
			if s.exists("history/" + plan + "/attempt.json") {
				return nil, errors.New("test: no answer")
			}
			return open(ctx, serial, row)
		}
	}
	p, _, err := s.bear()
	if err == nil || !strings.Contains(err.Error(), "the root card root-c, serial 303, did not open for the birth") {
		t.Fatalf("err %v", err)
	}
	s.ride = func(in *ceremony.RunIn) { in.MainKeys = s.input() }
	s.closeAndBear(p, err, s.label)
}

// A stop before each write of the run of one key: close settles what stands, and history, status and Find work.
const msrParts = 4

func msrSweep(t *testing.T, part int) {
	s := msrNew(t, "B")
	p, states := s.mbStates()
	if len(states) < 4*msrParts {
		t.Fatalf("%d states", len(states))
	}
	born := s.now
	for i := part; i < len(states); i += msrParts {
		what := fmt.Sprintf("state %d of %d, before %s", i+1, len(states), states[i].at)
		mbRestore(t, s.dir(), states[i].files)
		s.now = born.Add(time.Minute)
		recorded := s.exists("history/" + p.Name + "/record.json")
		if s.exists("history/"+p.Name+"/attempt.json") && !recorded {
			if words, err := s.suCloseRun(p.Name); err != nil {
				t.Errorf("%s: close: %v\n%s", what, err, words)
				continue
			}
		}
		rep, err := history.Check(context.Background(), s.fs())
		if err != nil || !rep.Clean() {
			t.Errorf("%s: check history: %v %v", what, err, s.findings())
			continue
		}
		res, err := status.Run(context.Background(), s.fs(), s.now)
		if err != nil || res.Key == nil {
			t.Errorf("%s: status: %v %+v", what, err, res)
		}
		var r *ceremony.RefusedError
		if _, err := s.find(); err != nil && (!errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonBirthStopped})) {
			t.Errorf("%s: Find: %v", what, err)
		}
	}
}

func TestTheMainKeyStandbyRunSweep0(t *testing.T) { msrSweep(t, 0) }
func TestTheMainKeyStandbyRunSweep1(t *testing.T) { msrSweep(t, 1) }
func TestTheMainKeyStandbyRunSweep2(t *testing.T) { msrSweep(t, 2) }
func TestTheMainKeyStandbyRunSweep3(t *testing.T) { msrSweep(t, 3) }
