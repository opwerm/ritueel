package ceremony

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/recoverypair"
)

// pairFault is a folder that fails one call. Each write of a file is a create, a rename to the name and a flush of
// the folder; the first write is the test write of the folder.
type pairFault struct {
	fsx.FS
	create, rename, sync, read int // the number of the call that fails; 0 none
	n                          *[4]int
}

var errPairFault = errors.New("injected fault")

func (f pairFault) hit(i, at int) bool { f.n[i]++; return f.n[i] == at }

func (f pairFault) CreateExcl(name string, perm fs.FileMode) (fsx.File, error) {
	if f.hit(0, f.create) {
		return nil, errPairFault
	}
	return f.FS.CreateExcl(name, perm)
}

func (f pairFault) RenameNoReplace(from, to string) error {
	if f.hit(1, f.rename) {
		return errPairFault
	}
	return f.FS.RenameNoReplace(from, to)
}

func (f pairFault) Sync() error {
	if f.hit(2, f.sync) {
		return errPairFault
	}
	return f.FS.Sync()
}

func (f pairFault) ReadFile(name string) ([]byte, error) {
	if f.hit(3, f.read) {
		return nil, errPairFault
	}
	return f.FS.ReadFile(name)
}

func TestAWriteFaultOfARecoveryPair(t *testing.T) {
	const closed, public = "recovery-software.age", "recovery-software-pair.json"
	pass := func(context.Context) ([]byte, error) { return []byte("a passphrase of the fault test"), nil }
	for name, tc := range map[string]struct {
		fault  pairFault
		open   bool // the closed file does not open
		appear string
		want   []string
		stand  []string
	}{
		"create of the closed file": {fault: pairFault{create: 2}, want: []string{"the file " + closed + " was not written", "delete " + closed}},
		"rename of the closed file": {fault: pairFault{rename: 2}, want: []string{"the file " + closed + " was not written", "temporary files"}},
		"flush of the closed file":  {fault: pairFault{sync: 2}, want: []string{"the file " + closed + " was not written"}, stand: []string{closed}},
		"read of the closed file":   {fault: pairFault{read: 2}, want: []string{"the file " + closed + " does not read back"}, stand: []string{closed}},
		"the closed file opens not": {open: true, want: []string{"does not open as it was closed", "delete " + closed}, stand: []string{closed}},
		"create of the public file": {fault: pairFault{create: 3}, want: []string{"the file " + public + " was not written", "delete " + closed + " and " + public}, stand: []string{closed}},
		"rename of the public file": {fault: pairFault{rename: 3}, want: []string{"the file " + public + " was not written"}, stand: []string{closed}},
		"flush of the public file":  {fault: pairFault{sync: 3}, want: []string{"the file " + public + " was not written"}, stand: []string{public, closed}},
		"read of the public file":   {fault: pairFault{read: 3}, want: []string{"the file " + public + " does not read back"}, stand: []string{public, closed}},
		"a closed file appears":     {appear: closed, want: []string{"a file of the name " + closed + " stands", "not changed"}, stand: []string{closed}},
		"a public file appears":     {appear: public, want: []string{"a file of the name " + public + " stands", "delete " + closed}, stand: []string{public, closed}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			oldOpen, oldSoftware := openRevocations, openSoftware
			t.Cleanup(func() { openRevocations, openSoftware = oldOpen, oldSoftware })
			openRevocations = func(path string) (*fsx.Writer, error) {
				w, err := oldOpen(path)
				if err == nil {
					f := tc.fault
					f.FS, f.n = w.FS, new([4]int)
					w.FS = f
				}
				return w, err
			}
			if tc.open {
				openSoftware = func([]byte, []byte, recoverypair.Pair) (*recoverypair.Software, error) { return nil, errPairFault }
			}
			made, err := MakeRecoveryPair(t.Context(), MakePairIn{Dir: dir, Say: func(string) {}, Ask: func(ctx context.Context) ([]byte, error) {
				if tc.appear != "" {
					if err := os.WriteFile(filepath.Join(dir, tc.appear), []byte("kept"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				return pass(ctx)
			}})
			if made != nil || err == nil {
				t.Fatal("the run did not stop", err)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the words %q lack %q", err, want)
				}
			}
			entries, rerr := os.ReadDir(dir)
			if rerr != nil {
				t.Fatal(rerr)
			}
			var stand []string
			for _, e := range entries {
				if !strings.HasPrefix(e.Name(), fsx.TempPrefix) {
					stand = append(stand, e.Name())
				}
			}
			slices.Sort(stand)
			want := slices.Clone(tc.stand)
			slices.Sort(want)
			if !slices.Equal(stand, want) {
				t.Errorf("stand %v, want %v", stand, want)
			}
			// a public file never stands without the closed file
			if slices.Contains(stand, public) && !slices.Contains(stand, closed) {
				t.Error("a public file stands alone")
			}
			if tc.appear != "" {
				if data, _ := os.ReadFile(filepath.Join(dir, tc.appear)); string(data) != "kept" {
					t.Error("a file was written over")
				}
			}
		})
	}
}

func TestARecoveryPairThatIsStoppedWritesNothing(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	made, err := MakeRecoveryPair(ctx, MakePairIn{Dir: dir, Say: func(string) {}, Ask: func(context.Context) ([]byte, error) {
		cancel()
		return []byte("a passphrase of the fault test"), nil
	}})
	entries, rerr := os.ReadDir(dir)
	if made != nil || err == nil || rerr != nil || len(entries) != 0 {
		t.Error(err, entries, rerr)
	}
}
