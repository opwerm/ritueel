//go:build linux || darwin

package ceremony

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

func cpFS(t *testing.T, held map[string]string) fsx.FS {
	t.Helper()
	return cpFSIn(t, t.TempDir(), held)
}

func cpFSIn(t *testing.T, dir string, held map[string]string) fsx.FS {
	t.Helper()
	for p, text := range held {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	return fsys
}

// The trust sets and the folders under roots/ that a first birth may stand beside are those of closed births, and the number goes on after them.
func TestCompanyFoldersAndNumberAfterClosedBirths(t *testing.T) {
	past := companyPast{labels: []string{"A", "B"}, sets: []string{"3-0123abcd"}}
	for name, c := range map[string]struct {
		held   []string
		labels []string
		want   string
		number int64
	}{
		"nothing":                  {nil, []string{"A", "B"}, "", 4},
		"closed files, new labels": {[]string{"roots/A/root.json", "trust/3-0123abcd/root-list.json"}, []string{"C", "D"}, "", 4},
		"the same labels":          {[]string{"roots/B/root.json"}, []string{"A", "B"}, "new labels", 4},
		"an unknown label":         {[]string{"roots/C/root.json"}, []string{"C", "D"}, "a birth replaces nothing", 4},
		"a stray root":             {[]string{"roots/Z/root.json"}, []string{"C", "D"}, "no stopped birth explains, Z", 4},
		"a stray trust set":        {[]string{"trust/7-0123abcd/root-list.json"}, []string{"C", "D"}, "a trust set that no stopped birth explains", 8},
	} {
		held := map[string]string{}
		for _, p := range c.held {
			held[p] = "x"
		}
		fsys := cpFS(t, held)
		err := checkCompanyFolders(fsys, past, c.labels)
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if n, err := nextCompanySequence(fsys, past); err != nil || n != c.number {
			t.Errorf("%s: the number is %d, %v", name, n, err)
		}
	}
}

// The history of a first birth holds closing records of company births and nothing else, and no list that they do not name.
func TestCompanyPastIsOnlyClosedCompanyBirths(t *testing.T) {
	chain := func(command string) *history.State {
		return &history.State{Records: 1, Chain: []history.CeremonyInfo{{Folder: "x", Command: command, Outcome: files.OutcomeCompleted}}}
	}
	if _, err := readCompanyPast(cpFS(t, nil), chain(files.CommandApply)); !errors.Is(err, ErrNotFirst) {
		t.Errorf("a completed apply: %v", err)
	}
	if _, err := readCompanyPast(cpFS(t, nil), &history.State{Lists: []history.RootList{{Name: "1-0123abcd"}}}); !errors.Is(err, ErrNotFirst) {
		t.Errorf("a trusted list: %v", err)
	}
	past, err := readCompanyPast(cpFS(t, nil), &history.State{})
	if err != nil || past.labels != nil || past.halfBorn != nil {
		t.Errorf("%+v %v", past, err)
	}
}

// A closed attempt that names a root, or whose plan is of another kind, was not a company's birth.
func TestCompanyPastRefusesAClosedAttemptOfAnotherKind(t *testing.T) {
	const folder = "20260101T000000Z-apply"
	plan := `{"ceremony":"` + folder + `","command":"apply","trust_sequence":1,"version":1}`
	for name, root := range map[string]string{"a root": "A", "a plan of another kind": ""} {
		attempt, err := (&files.Attempt{Version: files.FormatVersion, Ceremony: folder, PlanSHA256: files.Digest([]byte(plan)), Root: root}).Canonical()
		if err != nil {
			t.Fatal(err)
		}
		record, err := (&files.Record{Version: files.FormatVersion, Ceremony: "20260102T000000Z-close", Command: files.CommandClose,
			Outcome: files.OutcomeClosed, TranscriptSHA256: files.Digest(nil),
			Closes: &files.Closes{Ceremony: folder, AttemptSHA256: files.Digest(attempt), Reason: "a test"}}).Canonical()
		if err != nil {
			t.Fatal(err)
		}
		held := map[string]string{
			"history/" + folder + "/attempt.json":        string(attempt),
			"history/20260102T000000Z-close/record.json": string(record),
		}
		// with a root the attempt alone says it, and the plan is not looked at: there is none
		if root == "" {
			held["history/"+folder+"/plan.json"] = plan
		}
		fsys := cpFS(t, held)
		st := &history.State{Records: 1, Chain: []history.CeremonyInfo{{Folder: "20260102T000000Z-close", Command: files.CommandClose,
			SHA256: files.Digest(record)}}}
		if _, err := readCompanyPast(fsys, st); !errors.Is(err, ErrNotFirst) || !strings.Contains(err.Error(), "a closed attempt that was not a company's birth") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A journal of births that the closing record names and that is gone is not read as empty.
func TestCompanyJournalThatIsGoneIsRefused(t *testing.T) {
	rec := &files.Record{Closes: &files.Closes{Ceremony: "x", BirthsSHA256: files.Digest(nil)}}
	if _, err := companyLeftBy(cpFS(t, nil), rec, nil, nil); err == nil {
		t.Error("a journal that is gone")
	}
	rec.Closes.BirthsSHA256 = files.JournalAbsent
	if list, err := companyLeftBy(cpFS(t, nil), rec, nil, nil); err != nil || len(list) != 0 {
		t.Errorf("a journal that never was: %v %v", list, err)
	}
}

// A sealed file of every card in the closing record is a sign that a key may be there, and a later closed ceremony with
// no sign does not take it away. A birth has two cards, and the adding of a root key has one.
func TestCompanyClosedBirthSignOfAKey(t *testing.T) {
	slots := files.CompanySlots{X509Root: "86", OpenPGPPrimary: "87"}
	birth := []files.CompanyKeyPlan{{Label: "A", Card: "root-a", Serial: "101", Row: 3, Slots: slots}, {Label: "B", Card: "root-b", Serial: "202", Row: 3, Slots: slots}}
	record := func(sealed int) *files.Record {
		rec := &files.Record{Closes: &files.Closes{Ceremony: "20260101T000000Z-apply", BirthsSHA256: files.JournalAbsent}}
		for range sealed {
			rec.Artifacts = append(rec.Artifacts, files.FileRef{Path: files.SealedCardsDir + "/x.age"})
		}
		return rec
	}
	for name, c := range map[string]struct {
		keys   []files.CompanyKeyPlan
		sealed []int
		none   bool
	}{
		"one":                      {birth, []int{1}, true},
		"two":                      {birth, []int{2}, false},
		"two, then none":           {birth, []int{2, 0}, false},
		"none, then two":           {birth, []int{0, 2}, false},
		"an adding, none":          {birth[:1], []int{0}, true},
		"an adding, one":           {birth[:1], []int{1}, false},
		"an adding, one then none": {birth[:1], []int{1, 0}, false},
	} {
		var list []personalstate.HalfBornSlot
		for _, n := range c.sealed {
			var err error
			if list, err = companyLeftBy(cpFS(t, nil), record(n), c.keys, list); err != nil {
				t.Fatal(err)
			}
		}
		if len(list) != 2*len(c.keys) || slices.ContainsFunc(list, func(h personalstate.HalfBornSlot) bool { return h.NoEvidence != c.none }) {
			t.Errorf("%s: %+v", name, list)
		}
	}
}

// A root key is added beside others, so a closed adding before any root was made fits no history of a company.
func TestAClosedAddingBeforeTheRootIsRefused(t *testing.T) {
	add := &files.Plan{CompanyAdd: &files.CompanyAddPlan{Key: files.CompanyKeyPlan{Label: "C", Card: "root-c", Serial: "303", Row: 3, Slots: files.CompanySlots{X509Root: "86"}}}}
	rec := &files.Record{Closes: &files.Closes{Ceremony: "x", BirthsSHA256: files.JournalAbsent}}
	closed := companyCeremonyOfPlan(add).closed
	past := companyPast{}
	if err := closed(cpFS(t, nil), &past, rec, add); !errors.Is(err, ErrNotFirst) || past.labels != nil {
		t.Errorf("%v %+v", err, past)
	}
	past.made = &files.CompanyBirthPlan{}
	if err := closed(cpFS(t, nil), &past, rec, add); err != nil || !slices.Equal(past.labels, []string{"C"}) || len(past.halfBorn) != 1 || past.halfBorn[0].Card != "root-c" {
		t.Errorf("%v %+v", err, past)
	}
	rec.Closes.BirthsSHA256 = files.Digest(nil)
	if err := closed(cpFS(t, nil), &past, rec, add); err == nil {
		t.Error("a journal that is gone")
	}
}

// An empty folder with a number under trust/ and no record in the history: the number would have no record before it. The check of the history
// reports such a folder first, so the refusal is asked directly.
func TestCompanyBirthWithANumberAndNoRecordIsRefused(t *testing.T) {
	card := func(serial string) string {
		return "version: 1\nserial: \"" + serial + "\"\nkind: rehearsal\napplications: [piv]\nother_rows: [2]\n"
	}
	held := map[string]string{
		"ritueel.yaml": "version: 1\nname: Example\nrelease_address: release@example.org\npolicy:\n  stores: [piv]\n  min_firmware: 5.7.4\n" +
			"  pin_policy: [once, always]\n  require_name_constraints: true\n  validity_months: 13\n" +
			"root_keys:\n  - {label: A, card: root-a}\n  - {label: B, card: root-b}\n",
		"want/roots/x509.yaml":    "version: 1\nkind: x509\ntest: true\n",
		"want/roots/openpgp.yaml": "version: 1\nkind: openpgp\ntest: true\nrevocation_reasons: [retired]\n",
		"want/cards/root-a.yaml":  card("101"),
		"want/cards/root-b.yaml":  card("202"),
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "trust", "1-0123abcd"), 0o755); err != nil {
		t.Fatal(err)
	}
	fsys := cpFSIn(t, dir, held)
	s, rf, pf, err := readWanted(context.Background(), fsys, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	var r *RefusedError
	_, err = findCompanyBirth(FindInput{FS: fsys}, s, rf, pf.cards, &history.State{})
	if !errors.As(err, &r) || r.Reasons[0] != ReasonSetStands || !strings.Contains(err.Error(), "move that empty folder out of the bundle") {
		t.Errorf("%v", err)
	}
}

// The folder of a request is not made under the name of a delegation, and the answer is read only up to its limit.
func TestCompanyRequestFolderIsItsOwn(t *testing.T) {
	cardFS := map[string]string{"want/cards/root-a.yaml": "version: 1\nserial: \"101\"\nkind: root\napplications: [piv]\n"}
	card, err := wanted.ParseCard("root-a", []byte(cardFS["want/cards/root-a.yaml"]))
	if err != nil {
		t.Fatal(err)
	}
	var r *RefusedError
	_, _, err = askCardSecrets(cpFS(t, map[string]string{"want/delegations/card-secrets-root-a.yaml": "x"}), card)
	if !errors.As(err, &r) || !strings.Contains(err.Error(), "a delegation has the name of the request folder") {
		t.Errorf("a delegation: %v", err)
	}
	const answer = "requests/card-secrets-root-a/card-secrets-root-a.card-secrets.age"
	if _, _, err = askCardSecrets(cpFS(t, map[string]string{answer: strings.Repeat("x", maxSealedAnswer+1)}), card); !errors.Is(err, fsx.ErrTooLarge) {
		t.Errorf("a long answer: %v", err)
	}
}

func TestCompanyHalfBornKeysAreDeletedFirst(t *testing.T) {
	plan := func() *files.CompanyBirthPlan {
		b := &files.CompanyBirthPlan{}
		for _, serial := range []string{"101", "202"} {
			b.Keys = append(b.Keys, files.CompanyKeyPlan{Label: "A", Card: "root-a", Serial: serial, Row: 3,
				Slots:     files.CompanySlots{X509Root: "86", OpenPGPPrimary: "87", BackupRecovery: "89"},
				CardSteps: files.StepsOfCompanyKey(0, true)})
		}
		return b
	}
	slot := func(serial, slot string) personalstate.HalfBornSlot {
		return personalstate.HalfBornSlot{Serial: serial, Slot: slot, Card: "root-a", Ceremony: "20260101T000000Z-apply", Label: "C"}
	}
	b := plan()
	if err := planCompanyHalfBorn(b, []personalstate.HalfBornSlot{slot("101", "86"), slot("101", "89"), slot("202", "87"), slot("303", "86")}); err != nil {
		t.Fatal(err)
	}
	a, z := b.Keys[0], b.Keys[1]
	if a.HalfBorn.X509Root == nil || a.HalfBorn.BackupRecovery == nil || a.HalfBorn.OpenPGPPrimary != nil || z.HalfBorn.OpenPGPPrimary == nil ||
		!slices.Equal(a.CardSteps, files.StepsOfCompanyKey(2, true)) || !slices.Equal(z.CardSteps, files.StepsOfCompanyKey(1, true)) ||
		len(b.LeftBehind) != 1 || b.LeftBehind[0].Serial != "303" {
		t.Errorf("%+v", b)
	}
	words := strings.Join(append(companyHalfBornWords(a), companyHalfBornWords(z)...), "\n")
	for _, want := range []string{"slot 86, public key not read", "slot 89", "serial 202, slot 87", "a confirmation of its own"} {
		if !strings.Contains(words, want) {
			t.Errorf("no %q in %s", want, words)
		}
	}
	var r *RefusedError
	err := planCompanyHalfBorn(plan(), []personalstate.HalfBornSlot{slot("101", "83")})
	if !errors.As(err, &r) || r.Reasons[0] != ReasonBirthStopped {
		t.Fatalf("a slot of another row: %v", err)
	}
	for _, want := range []string{"add a row that is missing in other_rows", "take out a row that was added to it",
		"Do not take back a row that another bundle uses now: that bundle's key is in it"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("no %q in %v", want, err)
		}
	}
}
