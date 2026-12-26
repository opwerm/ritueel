//go:build linux || darwin

package ceremony

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

func cpFS(t *testing.T, held map[string]string) fsx.FS {
	t.Helper()
	dir := t.TempDir()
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
	if err := planCompanyHalfBorn(plan(), []personalstate.HalfBornSlot{slot("101", "83")}); !errors.As(err, &r) || r.Reasons[0] != ReasonBirthStopped {
		t.Errorf("a slot of another row: %v", err)
	}
}
