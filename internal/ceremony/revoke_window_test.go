//go:build linux || darwin

package ceremony_test

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// A revocation that the person confirms in the window (record 0018, rules 7 and 8): the name, typed, and the record says so.

func rvwRun(t *testing.T, dir string, w ceremony.Window, file []byte) (*ceremony.RevokeDone, error) {
	t.Helper()
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	return ceremony.Revoke(context.Background(), ceremony.RevokeIn{
		Writer: &fsx.Writer{FS: fsys}, Label: "B", Reason: openpgp.Compromised, File: file, Window: w,
		Env: ceremony.Env{Now: func() time.Time { return severaltest.Born.AddDate(0, 1, 0) }, Out: ceremony.NewConsole(io.Discard, io.Discard)},
	})
}

func TestRevokeInTheWindow(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	// the kit's bundle has no whole settings file, and the question names the person
	settings := "version: 1\nkind: personal\nperson:\n  name: \"Quokka Tester (TEST ONLY)\"\n  address: \"quokka@example.org\"\n" +
		"policy:\n  stores: [openpgp-card, software, piv]\n  min_firmware: 5.7.4\n  pin_policy: [once, always]\n  require_name_constraints: true\n  validity_months: 13\n"
	if err := os.WriteFile(b.Dir+"/ritueel.yaml", []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	fingerprint := rvkPublished(t, b.Dir)
	file := b.RevocationArmour("B", openpgp.Compromised)

	before := rvkFiles(t, b.Dir)
	no := &wyWindow{err: ceremony.ErrNotConfirmed}
	if _, err := rvwRun(t, b.Dir, no, file); !errors.Is(err, ceremony.ErrNotConfirmed) {
		t.Fatalf("a person who says no: %v", err)
	}
	if after := rvkFiles(t, b.Dir); len(after) != len(before) {
		t.Fatalf("a no wrote files: %d, then %d", len(before), len(after))
	}

	yes := &wyWindow{again: true}
	done, err := rvwRun(t, b.Dir, yes, file)
	if err != nil {
		t.Fatal(err)
	}
	if len(yes.asked) != 1 || !yes.signed[0] {
		t.Fatalf("the name is typed, a button is not enough: %d questions, typed %v", len(yes.asked), yes.signed)
	}
	q := yes.asked[0]
	if q.Name == "" || q.Signatures != 0 || !slices.ContainsFunc(q.Words, func(l string) bool { return strings.Contains(l, fingerprint) }) {
		t.Errorf("the question: %+v", q)
	}
	data, err := os.ReadFile(b.Dir + "/" + done.RecordPath)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := files.ReadRecord(data)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Version != files.WindowRecordVersion || rec.Confirmation.By != files.ConfirmedName {
		t.Errorf("the record: version %d, confirmed by %s", rec.Version, rec.Confirmation.By)
	}
}
