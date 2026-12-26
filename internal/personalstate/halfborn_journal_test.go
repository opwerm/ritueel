package personalstate

import (
	"os"
	"path/filepath"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

// The journal of births of a closed birth is read only when it is what the closing record says.
func TestHalfBornAfterHoldsTheJournalToTheClosingRecord(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "history", "c"), 0o755); err != nil {
		t.Fatal(err)
	}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	read := func(said string) error {
		_, err := halfBornAfter(fsys, &files.Closes{Ceremony: "c", BirthsSHA256: said}, &files.MainKeyBirthPlan{}, nil)
		return err
	}
	for _, said := range []string{"", files.JournalAbsent} {
		if err := read(said); err != nil {
			t.Errorf("no journal, the record says %q: %v", said, err)
		}
	}
	if read(files.Digest(nil)) == nil {
		t.Error("a journal that was removed is read as empty")
	}
	if err := os.WriteFile(filepath.Join(dir, "history", "c", files.BirthsFile), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, said := range []string{"", files.Digest([]byte("x\n"))} {
		if err := read(said); err != nil {
			t.Errorf("the record says %q: %v", said, err)
		}
	}
	for _, said := range []string{files.JournalAbsent, files.Digest(nil)} {
		if read(said) == nil {
			t.Errorf("the record says %q and another journal is read", said)
		}
	}
}
