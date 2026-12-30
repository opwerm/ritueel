//go:build linux || darwin

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/ceremonytest"
	"ritueel.id/ritueel/internal/testrepo"
)

// The bundle in testdata/recorded-bundles/first-apply-in-the-window holds a record of version 2: the yes was a name
// typed in the window. Every later build must read it, as it must read the bundle with a record of version 1.

func recordedWindowBundle(t *testing.T) (dir, record string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "ca")
	ceremonytest.Copy(t, testrepo.Path(t, "testdata", "recorded-bundles", "first-apply-in-the-window"), dir)
	return dir, filepath.Join(dir, "history", "20261120T100000Z-apply", "record.json")
}

func statusOf(t *testing.T, dir string) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"--dir", dir, "status"}, Env{
		Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr, Build: testBuild, Now: func() time.Time { return apClock },
	})
	return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func TestARecordOfTheWindowIsReadByCheckHistoryAndStatus(t *testing.T) {
	dir, _ := recordedWindowBundle(t)
	r := checkHistoryOf(t, dir)
	if r.code != ExitOK || r.stdout != "history: 1 ceremony records, end 5d97ac74\n" || r.stderr != "" {
		t.Errorf("check history: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	// status says of it what it says of the same root whose yes was given on the command line
	if got, want := statusOf(t, dir), statusOf(t, recordedBundle(t)); got != want {
		t.Errorf("status says %+v, and of a record of version 1 %+v", got, want)
	}
}

func TestAVersionOrAWordThatIsNotKnownIsRefusedByCheckHistoryAndStatus(t *testing.T) {
	for name, c := range map[string]struct{ old, new, code, words string }{
		"version 3":           {`"version":2`, `"version":3`, "record-version-unknown", "version 3 is not known"},
		"an unknown word":     {`"by":"name"`, `"by":"click"`, "record-invalid", "confirmation.by"},
		"a word of version 1": {`"by":"name"`, `"by":"typed"`, "record-invalid", "confirmation.by"},
		"version 1":           {`"version":2`, `"version":1`, "record-invalid", "confirmation.by"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, record := recordedWindowBundle(t)
			data, err := os.ReadFile(record)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Count(data, []byte(c.old)) != 1 {
				t.Fatalf("%s is not once in the record", c.old)
			}
			if err := os.WriteFile(record, bytes.Replace(data, []byte(c.old), []byte(c.new), 1), 0o644); err != nil {
				t.Fatal(err)
			}
			r := checkHistoryOf(t, dir)
			if said := r.stdout + r.stderr; r.code != ExitRefused || !strings.Contains(said, c.code) || !strings.Contains(said, c.words) {
				t.Errorf("check history: exit %d, %q; want %s and %q", r.code, said, c.code, c.words)
			}
			if s := statusOf(t, dir); s.code != ExitCritical || !strings.Contains(s.stdout+s.stderr, c.code) {
				t.Errorf("status: exit %d, %q%q", s.code, s.stdout, s.stderr)
			}
		})
	}
}
