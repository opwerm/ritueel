//go:build linux || darwin

package history

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
)

// A check that reads a file twice holds the second read to the first: a file that changes between the two ends the
// check with an error. Without that, a judgement that skips a file that is not the listed one, because the walk of the
// listed files reports it, would give a clean history for bytes that nothing looked at.

// changingFS gives other bytes for the files that end in suffix from the second read of each on.
type changingFS struct {
	fsx.FS
	here, suffix string
	reads        map[string]int
}

func (c changingFS) OpenDir(name string) (fsx.FS, error) {
	d, err := c.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return changingFS{FS: d, here: c.here + name + "/", suffix: c.suffix, reads: c.reads}, nil
}

func (c changingFS) ReadFile(name string) ([]byte, error) {
	data, err := c.FS.ReadFile(name)
	if err != nil || !strings.HasSuffix(c.here+name, c.suffix) {
		return data, err
	}
	if c.reads[c.here+name]++; c.reads[c.here+name] > 1 {
		return append(data, '\n'), nil
	}
	return data, nil
}

func TestAFileThatChangesBetweenTwoReadsIsNotACleanHistory(t *testing.T) {
	// the journal of signatures is read by the check of the listed files and again after the chain; a root.json by
	// that check and again for the keys that the ceremony bears
	for _, suffix := range []string{"/signatures.jsonl", "/root.json"} {
		t.Run(suffix[1:], func(t *testing.T) {
			w, bn, b := born(t)
			b.apply(bn.write(t, w, 2, theSigners().write(w)))
			wantFindings(t, b.run(), nil)
			root, err := fsx.OpenFS(b.dir)
			if err != nil {
				t.Fatalf("OpenFS: %v", err)
			}
			defer func() { _ = root.Close() }()
			rep, err := runFS(t, changingFS{FS: root, suffix: suffix, reads: map[string]int{}}, nil)
			if err == nil || !strings.Contains(err.Error(), "the bundle changed while it was read") {
				t.Fatalf("error %v, report %+v", err, rep)
			}
		})
	}
}
