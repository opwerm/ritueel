package personalstate

import (
	"os"
	"path/filepath"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/wanted"
)

// A closed attempt whose plan is a birth of one key is read as a birth.
func TestAClosedOneKeyBirthIsABirth(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	const name = "20261127T150000Z-apply"
	plan := []byte(`{"applies":[{"change":"make-main-key","object":"openpgp/D"}],"ceremony":"` + name + `","ceremony_time":"2026-11-27T15:00:00Z",` +
		`"command":"apply","main_key_birth":{"certifier":{"label":"B"},"keys":[{"label":"D"}]},"made_at":"2026-11-27T15:00:00Z",` +
		`"trust_sequence":2,"version":1}`)
	attempt := []byte(`{"ceremony":"` + name + `","plan_sha256":"` + files.Digest(plan) + `","version":1}`)
	dir := t.TempDir()
	folder := filepath.Join(dir, "history", name)
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for file, data := range map[string][]byte{files.PlanFile: plan, files.AttemptFile: attempt} {
		if err := os.WriteFile(filepath.Join(folder, file), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	b, err := closedBirth(fsys, &files.Record{Closes: &files.Closes{Ceremony: name, AttemptSHA256: files.Digest(attempt)}})
	if err != nil || b == nil || len(b.Keys) != 1 {
		t.Errorf("%+v %v", b, err)
	}
}
