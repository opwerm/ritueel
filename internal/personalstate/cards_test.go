package personalstate_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate"
)

// suBundle is a bundle whose history is made of set-ups of cards, one record after another.
type suBundle struct {
	t    *testing.T
	dir  string
	end  string
	made int
}

func suNew(t *testing.T) *suBundle {
	t.Helper()
	b := &suBundle{t: t, dir: t.TempDir()}
	b.put("ritueel.yaml", []byte("name: test\n"))
	return b
}

func (b *suBundle) put(rel string, data []byte) {
	b.t.Helper()
	p := filepath.Join(b.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		b.t.Fatal(err)
	}
}

type suFile struct {
	card string
	n    int
}

func (f suFile) data() []byte { return []byte(fmt.Sprintf("sealed %s %d\n", f.card, f.n)) }

func (f suFile) ref() files.FileRef {
	d := files.Digest(f.data())
	return files.FileRef{Path: files.SealedCardPath(f.card, d), SHA256: d}
}

// suRun is one ceremony of the set-up of a card.
type suRun struct {
	file     suFile
	serial   string
	gen      int64
	finishes bool
}

func (b *suBundle) folder(word string) string {
	b.made++
	return fmt.Sprintf("2026%04dT100000Z-%s", b.made, word)
}

func (b *suBundle) begin(r suRun) (folder string, rec *files.Record, attempt []byte) {
	b.t.Helper()
	folder = b.folder("apply")
	change := []any{map[string]any{"change": files.ChangeSetCardSecret, "object": "cards/" + r.file.card}}
	setup := &files.CardSetup{Card: r.file.card, Serial: r.serial, Generation: r.gen, Secrets: []string{files.SecretOpenPGPAdminPIN}}
	if r.serial == "" {
		setup.Serial = "123"
	}
	if r.gen == 0 {
		setup.Generation = 1
	}
	if r.finishes {
		ref := r.file.ref()
		setup.Finishes = &ref
	}
	plan := &files.Plan{Version: 1, Ceremony: folder, Command: files.CommandApply, Applies: change, LastRecordSHA256: b.end, CardSetup: setup}
	planBytes, err := plan.Canonical()
	if err != nil {
		b.t.Fatal(err)
	}
	attempt, err = (&files.Attempt{Version: 1, Ceremony: folder, PlanSHA256: files.Digest(planBytes)}).Canonical()
	if err != nil {
		b.t.Fatal(err)
	}
	b.put("history/"+folder+"/plan.json", planBytes)
	b.put("history/"+folder+"/attempt.json", attempt)
	b.put(r.file.ref().Path, r.file.data())
	rec = &files.Record{
		Version: 1, Ceremony: folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted, PlanSHA256: files.Digest(planBytes),
		PrevRecordSHA256: b.end, Applied: change, Wanted: []files.FileRef{{Path: "ritueel.yaml", SHA256: files.Digest([]byte("name: test\n"))}},
		Artifacts: []files.FileRef{r.file.ref()},
	}
	return folder, rec, attempt
}

func (b *suBundle) record(folder string, rec *files.Record) {
	b.t.Helper()
	transcript := []byte("transcript of " + folder + "\n")
	b.put("history/"+folder+"/transcript.txt", transcript)
	rec.TranscriptSHA256 = files.Digest(transcript)
	data, err := rec.Canonical()
	if err != nil {
		b.t.Fatal(err)
	}
	b.put("history/"+folder+"/record.json", data)
	b.end = files.Digest(data)
}

func (b *suBundle) completed(r suRun) string {
	b.t.Helper()
	folder, rec, _ := b.begin(r)
	b.put("history/"+folder+"/wanted/ritueel.yaml", []byte("name: test\n"))
	b.record(folder, rec)
	return folder
}

// closed is a set-up that stopped after it sealed its file, and its closing record, which lists the file.
func (b *suBundle) closed(r suRun) string {
	b.t.Helper()
	folder, _, attempt := b.begin(r)
	b.record(b.folder("close"), &files.Record{
		Version: 1, Ceremony: fmt.Sprintf("2026%04dT100000Z-close", b.made), Command: files.CommandClose, Outcome: files.OutcomeClosed, PrevRecordSHA256: b.end,
		Artifacts: []files.FileRef{r.file.ref()},
		Closes:    &files.Closes{Ceremony: folder, AttemptSHA256: files.Digest(attempt), Reason: "the run stopped"},
	})
	return folder
}

func (b *suBundle) facts() (*personalstate.Facts, error) {
	b.t.Helper()
	fsys, err := fsx.OpenFS(b.dir)
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { _ = fsys.Close() })
	in, err := history.Inspect(context.Background(), fsys)
	if err != nil {
		b.t.Fatal(err)
	}
	if in.State == nil {
		b.t.Fatalf("the history is not clean: %v %v", in.Report.Findings, in.OrderErr)
	}
	return personalstate.ReadFacts(fsys, in.State)
}

func suWant(t *testing.T, what string, got *personalstate.SealedCard, file *suFile, gen int64) {
	t.Helper()
	switch {
	case file == nil:
		if got != nil {
			t.Errorf("%s: %+v, want none", what, got)
		}
	case got == nil:
		t.Errorf("%s: none, want %v", what, *file)
	case got.Path != file.ref().Path || got.SHA256 != file.ref().SHA256 || got.Generation != gen:
		t.Errorf("%s: %+v, want %v of generation %d", what, got, *file, gen)
	}
}

func TestTheSealedFilesOfEachCard(t *testing.T) {
	one, two := suFile{"daily", 1}, suFile{"daily", 2}
	spare := suFile{"spare", 1}
	cases := map[string]struct {
		build              func(b *suBundle)
		current, candidate *suFile
		gen, candidateGen  int64
		setups, closes     int
	}{
		"completed":                           {func(b *suBundle) { b.completed(suRun{file: one}) }, &one, nil, 1, 0, 1, 0},
		"closed with a file":                  {func(b *suBundle) { b.closed(suRun{file: one}) }, nil, &one, 0, 1, 0, 1},
		"finished by a later run":             {func(b *suBundle) { b.closed(suRun{file: one}); b.completed(suRun{file: one, finishes: true}) }, &one, nil, 1, 0, 1, 1},
		"a finishing run that stopped":        {func(b *suBundle) { b.closed(suRun{file: one}); b.closed(suRun{file: one, finishes: true}) }, nil, &one, 0, 1, 0, 2},
		"a later generation":                  {func(b *suBundle) { b.completed(suRun{file: one}); b.completed(suRun{file: two, gen: 2}) }, &two, nil, 2, 0, 2, 0},
		"a candidate newer than the current":  {func(b *suBundle) { b.completed(suRun{file: one}); b.closed(suRun{file: two, gen: 2}) }, &one, &two, 1, 2, 1, 1},
		"a candidate that a set-up passed":    {func(b *suBundle) { b.closed(suRun{file: one}); b.completed(suRun{file: two}) }, &two, nil, 1, 0, 1, 1},
		"another card under the name, from 1": {func(b *suBundle) { b.completed(suRun{file: one, gen: 3}); b.completed(suRun{file: two, serial: "456"}) }, &two, nil, 1, 0, 2, 0},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			b := suNew(t)
			c.build(b)
			f, err := b.facts()
			if err != nil {
				t.Fatal(err)
			}
			serial := "123"
			if strings.HasPrefix(name, "another card") {
				serial = "456"
			}
			card := f.SealedOf("daily", serial)
			suWant(t, "current", card.Current, c.current, c.gen)
			suCandidates(t, card, c.candidate, c.candidateGen)
			if f.Setups != c.setups || f.Closes != c.closes || f.CompletedApplies != 0 || f.Others != 0 || f.HasNewest || f.NotJudged() {
				t.Errorf("facts %+v", f)
			}
			if p := f.Phase(); p != personalstate.PhaseFirst && p != personalstate.PhaseClosedOnly {
				t.Errorf("phase %v: a set-up stands in the way", p)
			}
		})
	}
	t.Run("two cards", func(t *testing.T) {
		b := suNew(t)
		b.completed(suRun{file: one})
		b.closed(suRun{file: spare, serial: "456"})
		f, err := b.facts()
		if err != nil {
			t.Fatal(err)
		}
		suWant(t, "daily", f.SealedOf("daily", "123").Current, &one, 1)
		suCandidates(t, f.SealedOf("daily", "123"), nil, 0)
		suWant(t, "spare", f.SealedOf("spare", "456").Current, nil, 0)
		suCandidates(t, f.SealedOf("spare", "456"), &spare, 1)
		if got := f.SealedOf("spare", "123"); got.Current != nil || got.Candidates != nil {
			t.Errorf("another serial: %+v", got)
		}
	})
	for name, c := range map[string]struct {
		build func(b *suBundle)
		want  error
	}{
		"a set-up lists the file of a stopped one and finishes nothing": {
			func(b *suBundle) { b.closed(suRun{file: one}); b.completed(suRun{file: one}) }, personalstate.ErrSealedNotNew,
		},
		"a set-up lists the file of an earlier one again": {
			func(b *suBundle) {
				b.completed(suRun{file: one})
				b.completed(suRun{file: two})
				b.completed(suRun{file: one})
			}, personalstate.ErrSealedNotNew,
		},
		"a set-up finishes a file that no record lists": {
			func(b *suBundle) { b.completed(suRun{file: one, finishes: true}) }, personalstate.ErrFinishesNoCandidate,
		},
		"a set-up finishes a file that a later set-up passed": {func(b *suBundle) {
			b.closed(suRun{file: one})
			b.completed(suRun{file: two})
			b.completed(suRun{file: one, finishes: true})
		}, personalstate.ErrFinishesNoCandidate},
		"a set-up finishes the candidate of another serial": {
			func(b *suBundle) {
				b.closed(suRun{file: one})
				b.completed(suRun{file: one, serial: "456", finishes: true})
			}, personalstate.ErrFinishesNoCandidate,
		},
		"a set-up finishes a candidate of another generation": {
			func(b *suBundle) { b.closed(suRun{file: one}); b.completed(suRun{file: one, gen: 2, finishes: true}) }, personalstate.ErrFinishesNoCandidate,
		},
		"a generation that goes down":       {func(b *suBundle) { b.completed(suRun{file: one, gen: 2}); b.completed(suRun{file: two}) }, personalstate.ErrGenerationDown},
		"a candidate of a lower generation": {func(b *suBundle) { b.completed(suRun{file: one, gen: 2}); b.closed(suRun{file: two}) }, personalstate.ErrGenerationDown},
	} {
		t.Run(name, func(t *testing.T) {
			b := suNew(t)
			c.build(b)
			f, err := b.facts()
			var pe *personalstate.Error
			if f != nil || !errors.Is(err, c.want) || !errors.As(err, &pe) || pe.Stage != personalstate.StageFiles {
				t.Errorf("ReadFacts = %v, %v, want %v", f, err, c.want)
			}
		})
	}
}

// suCandidates holds the candidates of a card to the one file, or to none.
func suCandidates(t *testing.T, card personalstate.CardSealed, file *suFile, gen int64) {
	t.Helper()
	if file == nil {
		if card.Candidates != nil {
			t.Errorf("candidates: %d, want none", len(card.Candidates))
		}
		return
	}
	suList(t, card, suListed{*file, gen})
}

type suListed struct {
	file suFile
	gen  int64
}

func suList(t *testing.T, card personalstate.CardSealed, want ...suListed) {
	t.Helper()
	if len(card.Candidates) != len(want) {
		t.Fatalf("candidates: %d, want %v", len(card.Candidates), want)
	}
	for i, w := range want {
		suWant(t, "candidate", card.Candidates[i], &w.file, w.gen)
	}
}

func TestTheSealedFilesAreKeptByNameAndSerial(t *testing.T) {
	one, two, three := suFile{"daily", 1}, suFile{"daily", 2}, suFile{"daily", 3}
	read := func(t *testing.T, build func(b *suBundle)) *personalstate.Facts {
		t.Helper()
		b := suNew(t)
		build(b)
		f, err := b.facts()
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	t.Run("a replaced card with one stopped set-up per serial", func(t *testing.T) {
		f := read(t, func(b *suBundle) { b.closed(suRun{file: one}); b.closed(suRun{file: two, serial: "456"}) })
		suList(t, f.SealedOf("daily", "123"), suListed{one, 1})
		suList(t, f.SealedOf("daily", "456"), suListed{two, 1})
	})
	t.Run("a generation raised with a candidate of the old one", func(t *testing.T) {
		f := read(t, func(b *suBundle) { b.closed(suRun{file: one}); b.closed(suRun{file: two, gen: 2}) })
		suList(t, f.SealedOf("daily", "123"), suListed{one, 1}, suListed{two, 2})
		f = read(t, func(b *suBundle) { b.closed(suRun{file: one}); b.completed(suRun{file: two, gen: 2}) })
		suWant(t, "current", f.SealedOf("daily", "123").Current, &two, 2)
		suCandidates(t, f.SealedOf("daily", "123"), nil, 0)
	})
	t.Run("one card, another, and the first again", func(t *testing.T) {
		f := read(t, func(b *suBundle) {
			b.completed(suRun{file: one})
			b.closed(suRun{file: two})
			b.completed(suRun{file: three, serial: "456"})
		})
		suWant(t, "current", f.SealedOf("daily", "123").Current, &one, 1)
		suList(t, f.SealedOf("daily", "123"), suListed{two, 1})
		suWant(t, "the other", f.SealedOf("daily", "456").Current, &three, 1)
	})
	t.Run("two candidates of one generation, then a completed set-up", func(t *testing.T) {
		stops := func(b *suBundle) {
			b.closed(suRun{file: one})
			b.closed(suRun{file: two})
			b.closed(suRun{file: one, finishes: true})
		}
		suList(t, read(t, stops).SealedOf("daily", "123"), suListed{one, 1}, suListed{two, 1})
		f := read(t, func(b *suBundle) { stops(b); b.completed(suRun{file: one, finishes: true}) })
		suWant(t, "current", f.SealedOf("daily", "123").Current, &one, 1)
		suCandidates(t, f.SealedOf("daily", "123"), nil, 0)
	})
}

// other is a completed apply that is no set-up.
func (b *suBundle) other() {
	b.t.Helper()
	folder := b.folder("apply")
	change := []any{map[string]any{"change": "create", "object": "x509/A"}}
	sequence := int64(1)
	plan := &files.Plan{Version: 1, Ceremony: folder, Command: files.CommandApply, Applies: change, LastRecordSHA256: b.end, TrustSequence: &sequence}
	planBytes, err := plan.Canonical()
	if err != nil {
		b.t.Fatal(err)
	}
	b.put("history/"+folder+"/plan.json", planBytes)
	b.put("history/"+folder+"/wanted/ritueel.yaml", []byte("name: test\n"))
	b.record(folder, &files.Record{
		Version: 1, Ceremony: folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted, PlanSHA256: files.Digest(planBytes),
		PrevRecordSHA256: b.end, Applied: change, Wanted: []files.FileRef{{Path: "ritueel.yaml", SHA256: files.Digest([]byte("name: test\n"))}},
	})
}

func TestSetUpsAndOtherAppliesHaveLimitsOfTheirOwn(t *testing.T) {
	setups := func(b *suBundle, n int) {
		for i := range n {
			b.completed(suRun{file: suFile{"daily", i}})
		}
	}
	t.Run("64 set-ups and one apply are read", func(t *testing.T) {
		b := suNew(t)
		setups(b, personalstate.MaxCardSetups)
		b.other()
		f, err := b.facts()
		if err != nil || f.Setups != personalstate.MaxCardSetups || f.CompletedApplies != 1 {
			t.Fatalf("ReadFacts = %+v, %v", f, err)
		}
	})
	for name, c := range map[string]struct {
		build         func(b *suBundle)
		setUpsTooMany bool
	}{
		"one set-up too many": {func(b *suBundle) { setups(b, personalstate.MaxCardSetups+1) }, true},
		"one apply too many": {func(b *suBundle) {
			for range personalstate.MaxCompletedApplies + 1 {
				b.other()
			}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			b := suNew(t)
			c.build(b)
			f, err := b.facts()
			var pe *personalstate.Error
			if f != nil || !errors.Is(err, personalstate.ErrTooManyApplies) || errors.Is(err, personalstate.ErrTooManyCardSetups) != c.setUpsTooMany || errors.As(err, &pe) {
				t.Errorf("ReadFacts = %v, %v", f, err)
			}
		})
	}
}

// A set-up before or after the adoption of a key changes nothing of what the bundle says of the key.
func TestASetUpNeverStandsInTheWayOfTheKey(t *testing.T) {
	adopted := &suBundle{t: t, dir: quAdopt(t, quKeyOf(t, 0))}
	read := func() *personalstate.State {
		st, err := personalstate.Read(context.Background(), quFS(t, adopted.dir))
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	before := read()
	adopted.end = before.Last
	adopted.completed(suRun{file: suFile{"daily", 1}})
	after := read()
	if after.Facts.Phase() != personalstate.PhaseAdopted || after.Adoption != before.Adoption || after.SetDir != before.SetDir ||
		after.CompletedApplies != before.CompletedApplies || after.Facts.Newest != before.Facts.Newest || after.Facts.SealedOf("daily", "123").Current == nil {
		t.Errorf("after a set-up: %+v, before: %+v", after.Facts, before.Facts)
	}

	b := suNew(t)
	b.completed(suRun{file: suFile{"daily", 1}})
	fsys, err := fsx.OpenFS(b.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	_, err = personalstate.Read(context.Background(), fsys)
	var pe *personalstate.Error
	if !errors.Is(err, personalstate.ErrNoAdoption) || !errors.As(err, &pe) || pe.Unverified.CompletedApplies != 0 {
		t.Errorf("Read = %v, want a bundle with no ceremony of its key", err)
	}
}
