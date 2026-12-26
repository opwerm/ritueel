package files

import (
	"strings"
	"testing"
)

// The journal members of "closes" are both there or both absent, and each is a digest or the word absent.
func TestClosesJournalMembers(t *testing.T) {
	read := func(members string) error {
		rec := &Record{Version: FormatVersion, Ceremony: "c", Command: CommandClose, Outcome: OutcomeClosed,
			TranscriptSHA256: Digest(nil), Closes: &Closes{Ceremony: "a", AttemptSHA256: Digest(nil), Reason: "r"}}
		b, err := rec.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		_, err = ReadRecord([]byte(strings.Replace(string(b), `"ceremony":"a"`, `"ceremony":"a"`+members, 1)))
		return err
	}
	d := `"` + Digest(nil) + `"`
	for _, good := range []string{"", `,"births_sha256":"absent","signatures_sha256":` + d} {
		if err := read(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for members, words := range map[string]string{
		`,"births_sha256":` + d:                              "one journal and not the other",
		`,"signatures_sha256":"absent"`:                      "one journal and not the other",
		`,"births_sha256":"gone","signatures_sha256":` + d:   "not the word absent",
		`,"births_sha256":` + d + `,"signatures_sha256":""`:  "is an empty text",
		`,"births_sha256":` + d + `,"a_later_member":"here"`: "unknown member",
	} {
		err := read(members)
		if err == nil || !strings.Contains(err.Error(), words) {
			t.Errorf("%s: %v, want %q", members, err, words)
		} else if words == "unknown member" {
			t.Logf("an unknown member is refused as: %v", err)
		}
	}
}
