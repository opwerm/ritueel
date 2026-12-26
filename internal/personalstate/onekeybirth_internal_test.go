package personalstate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/wanted"
)

// The facts of a chain that holds a completed birth of one key are refused. The history refuses such a record first, so the chain is given here
// as it is.
func TestACompletedOneKeyBirthIsRefused(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	const name = "20261127T150000Z-apply"
	d := strings.Repeat("1", 64)
	record := []byte(`{"applied":[{"change":"make-main-key","object":"openpgp/D"}],` +
		`"artifacts":[{"path":"roots/D/root.json","sha256":"` + d + `"},{"path":"trust/2-3fa9c1d2/vouches/openpgp-D-by-B.pgp","sha256":"` + d + `"}],` +
		`"ceremony":"` + name + `","command":"apply","outcome":"completed","plan_sha256":"` + d + `","prev_record_sha256":"` + d + `",` +
		`"transcript_sha256":"` + d + `","trust_sequence":2,"version":1,"wanted":[{"path":"ritueel.yaml","sha256":"` + d + `"}]}`)
	dir := t.TempDir()
	folder := filepath.Join(dir, "history", name)
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, files.RecordFile), record, 0o600); err != nil {
		t.Fatal(err)
	}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	_, err = ReadFacts(fsys, &history.State{Chain: []history.CeremonyInfo{
		{Folder: name, Command: files.CommandApply, Outcome: files.OutcomeCompleted, SHA256: files.Digest(record)},
	}})
	if err == nil || !strings.Contains(err.Error(), files.OneKeyBirthNotBuilt) {
		t.Errorf("%v", err)
	}
}

// A closed attempt whose plan is a birth of one key is refused: what follows from it is not built.
func TestAClosedOneKeyBirthIsRefused(t *testing.T) {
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
	_, err = closedBirth(fsys, &files.Record{Closes: &files.Closes{Ceremony: name, AttemptSHA256: files.Digest(attempt)}})
	if err == nil || !strings.Contains(err.Error(), files.OneKeyBirthNotBuilt) {
		t.Errorf("%v", err)
	}
}
