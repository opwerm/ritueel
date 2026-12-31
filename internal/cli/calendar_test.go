package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/calendar"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/owners"
)

func TestFilesCalendarWritesOneFileForAllOwners(t *testing.T) {
	r := ovNew(t)
	gpg := ovGPG(t, "key")
	co := ovCompany(t)
	gone := filepath.Join(t.TempDir(), "gone")
	r.save(func(l *owners.List) {
		r.add(l, "Eve Example", gpg.Dir, gone)
		r.add(l, "Example Co", co)
	})

	out := r.shows("files", "calendar")
	mkWant(t, out, "ritueel-dates.ics", "open your calendar program", "Its entries replace the old ones", gone+": it is not there.")
	data, err := os.ReadFile(calendar.Name)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(data), "\r\n ", "")
	for _, s := range []string{"Eve", "Example", "root-a", "day-a", ovDay, ovSpare} {
		if strings.Contains(text, s) {
			t.Errorf("the file holds %q", s)
		}
	}
	if !strings.Contains(text, "your machines need the new files by") {
		t.Error("the dates of the company are not there")
	}

	// again: its own file is replaced
	r.shows("files", "calendar")

	// a file of another is not
	other := filepath.Join(t.TempDir(), "mine.ics")
	if err := os.WriteFile(other, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := r.run("files", "calendar", "--out", other)
	if code != cli.ExitFailure || !strings.Contains(stderr, "ritueel did not write it") {
		t.Errorf("exit code %d, stdout %q, stderr %q", int(code), stdout, stderr)
	}
	if now, _ := os.ReadFile(other); string(now) != "mine" {
		t.Error("the file of another was changed")
	}
}

func TestFilesCalendarWithNoDateWritesNothing(t *testing.T) {
	r := ovNew(t)
	code, _, stderr := r.run("files", "calendar")
	if code != cli.ExitFailure || !strings.Contains(stderr, "no file was written") {
		t.Errorf("exit code %d: %s", int(code), stderr)
	}
	if _, err := os.Stat(calendar.Name); !os.IsNotExist(err) {
		t.Error("a file was written")
	}
	if code, _, _ := r.run("files", "calendar", "extra"); code != cli.ExitUsage {
		t.Errorf("an argument: exit code %d", int(code))
	}
}
