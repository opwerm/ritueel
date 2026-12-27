package personalstate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

func recOf(command, outcome string, applied ...map[string]any) *files.Record {
	r := &files.Record{Command: command, Outcome: outcome}
	for _, a := range applied {
		r.Applied = append(r.Applied, a)
	}
	return r
}

func change(word string) map[string]any { return map[string]any{"change": word, "object": "openpgp/A"} }

func TestKindOfTellsTheFiveKindsOfRecord(t *testing.T) {
	for name, c := range map[string]struct {
		rec  *files.Record
		want Kind
	}{
		"a new subkey":               {recOf("apply", "completed", change("bind-subkey")), KindBinding},
		"a renewal":                  {recOf("apply", "completed", change("renew")), KindRenewal},
		"a renewal of two":           {recOf("apply", "completed", change("renew"), change("renew")), KindRenewal},
		"two new subkeys":            {recOf("apply", "completed", change("bind-subkey"), change("bind-subkey")), KindBinding},
		"a subkey and an identity":   {recOf("apply", "completed", change("bind-subkey"), change("identity")), KindOther},
		"an adoption and a subkey":   {recOf("apply", "completed", change("adopt"), change("bind-subkey")), KindOther},
		"two adoptions in one":       {recOf("apply", "completed", change("adopt"), change("adopt")), KindOther},
		"two identities in one":      {recOf("apply", "completed", change("identity"), change("identity")), KindOther},
		"a declined subkey":          {recOf("apply", "declined", change("bind-subkey")), KindOther},
		"a closing record":           {recOf("close", "closed"), KindClose},
		"an adoption":                {recOf("apply", "completed", change("adopt")), KindAdoption},
		"a change of the user IDs":   {recOf("apply", "completed", change("identity")), KindIdentity},
		"a test root":                {recOf("apply", "completed", change("create")), KindOther},
		"a declined apply":           {recOf("apply", "declined", change("adopt")), KindOther},
		"an adoption and a change":   {recOf("apply", "completed", change("adopt"), change("identity")), KindOther},
		"a completed apply, nothing": {recOf("apply", "completed"), KindOther},
		"a list that cannot be read": {&files.Record{Command: "apply", Outcome: "completed", Applied: []any{"adopt"}}, KindOther},
	} {
		if got := KindOf(c.rec); got != c.want {
			t.Errorf("%s: kind %d, want %d", name, got, c.want)
		}
	}
}

func TestARecordIsAMainKeyBirthByItsWordAndItsFiles(t *testing.T) {
	made := func(label string) map[string]any {
		return map[string]any{"change": "make-main-key", "object": "openpgp/" + label}
	}
	born := []files.FileRef{{Path: "roots/B/root.json"}, {Path: "roots/C/root.json"}, {Path: "trust/2-3fa9c1d2/vouches/openpgp-B-by-A.pgp"}}
	for name, c := range map[string]struct {
		applied []map[string]any
		files   []files.FileRef
		want    Kind
	}{
		"both":                {[]map[string]any{made("B"), made("C")}, born, KindBirth},
		"the files, no word":  {nil, born, KindOther},
		"the files, one word": {[]map[string]any{made("B")}, born, KindOther},
		"one key": {[]map[string]any{made("B")},
			[]files.FileRef{{Path: "roots/B/root.json"}, {Path: "trust/2-3fa9c1d2/vouches/openpgp-B-by-A.pgp"}}, KindBirth},
		"the word of two more": {[]map[string]any{made("D"), made("E")}, born, KindOther},
		"the word, no files":   {[]map[string]any{made("B"), made("C")}, nil, KindOther},
	} {
		rec := recOf("apply", "completed", c.applied...)
		rec.Artifacts = c.files
		if got := KindOf(rec); got != c.want {
			t.Errorf("%s: kind %d, want %d", name, got, c.want)
		}
	}
}

func TestEveryPhaseOfTheFacts(t *testing.T) {
	for name, c := range map[string]struct {
		f    Facts
		want Phase
		word string
	}{
		"nothing":                       {Facts{}, PhaseFirst, "first"},
		"closing records":               {Facts{Closes: 2}, PhaseClosedOnly, "closed-only"},
		"an open attempt":               {Facts{Open: []string{"x"}}, PhaseOpen, "open"},
		"an open attempt after a close": {Facts{Open: []string{"x"}, Closes: 1}, PhaseOpen, "open"},
		"an open attempt first":         {Facts{Open: []string{"x"}, Others: 1, Adoptions: 2}, PhaseOpen, "open"},
		"an adoption":                   {Facts{Adoptions: 1}, PhaseAdopted, "adopted"},
		"an adoption and changes":       {Facts{Adoptions: 1, Changes: 2, Closes: 1}, PhaseChanged, "adopted-and-changed"},
		"an adoption and a close":       {Facts{Adoptions: 1, Closes: 3}, PhaseAdoptedClosed, "adopted-and-closed"},
		"a test root":                   {Facts{Others: 1}, PhaseOtherKind, "other-kind"},
		"a change with no adoption":     {Facts{Changes: 1}, PhaseOtherKind, "other-kind"},
		"two adoptions":                 {Facts{Adoptions: 2}, PhaseOtherKind, "other-kind"},
		"an adoption and a test root":   {Facts{Adoptions: 1, Others: 1}, PhaseOtherKind, "other-kind"},
	} {
		got := c.f.Phase()
		if got != c.want || got.String() != c.word {
			t.Errorf("%s: phase %v (%s), want %v (%s)", name, got, got.String(), c.want, c.word)
		}
		if got.Adopted() != (got == PhaseAdopted || got == PhaseChanged || got == PhaseAdoptedClosed) {
			t.Errorf("%s: Adopted() is wrong", name)
		}
	}
}

func TestFilesStandNamesWhatNoRecordListsAndAllowsAnEmptyFolderOfARoot(t *testing.T) {
	put := func(root string, paths ...string) fsx.FS {
		t.Helper()
		for _, p := range paths {
			full := filepath.Join(root, filepath.FromSlash(p))
			if strings.HasSuffix(p, "/") {
				if err := os.MkdirAll(full, 0o755); err != nil {
					t.Fatal(err)
				}
				continue
			}
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		fsys, err := fsx.OpenFS(root)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = fsys.Close() })
		return fsys
	}
	for name, c := range map[string]struct {
		paths []string
		want  string
	}{
		"nothing":                       {nil, ""},
		"empty folders":                 {[]string{"roots/A/", "trust/"}, ""},
		"a root file":                   {[]string{"roots/A/root.json"}, "roots/A/root.json"},
		"a file in roots":               {[]string{"roots/x"}, "roots/x"},
		"a trust set":                   {[]string{"trust/1-abcdef12/a.pgp"}, "trust/1-abcdef12"},
		"an empty trust set":            {[]string{"trust/1-abcdef12/"}, "trust/1-abcdef12"},
		"temporary names are skipped":   {[]string{"roots/A/.rt-abc", "roots/.rt-def/x", "trust/.rt-ghi/x"}, ""},
		"a temporary name beside a set": {[]string{"trust/.rt-ghi/x", "trust/1-abcdef12/a.pgp"}, "trust/1-abcdef12"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := FilesStand(put(t.TempDir(), c.paths...))
			if err != nil || got != c.want {
				t.Errorf("FilesStand = %q, %v, want %q", got, err, c.want)
			}
		})
	}
}

func TestNotJudgedIsAChangeAnotherKindOrASecondAdoption(t *testing.T) {
	for name, c := range map[string]struct {
		f    Facts
		want bool
	}{
		"nothing":                      {Facts{}, false},
		"closing records":              {Facts{Closes: 2}, false},
		"one adoption":                 {Facts{Adoptions: 1, Closes: 1}, false},
		"an adoption and a change":     {Facts{Adoptions: 1, Changes: 1}, false},
		"another kind":                 {Facts{Others: 1}, true},
		"two adoptions":                {Facts{Adoptions: 2}, true},
		"an adoption and another kind": {Facts{Adoptions: 1, Others: 1}, true},
		"an open attempt hides none":   {Facts{Open: []string{"x"}, Others: 1}, true},
	} {
		if got := c.f.NotJudged(); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
