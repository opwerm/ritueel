package fsx_test

import (
	"errors"
	"io/fs"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
)

func oneFile(name string) []fsx.NewFile {
	return []fsx.NewFile{{Name: name, Data: []byte(name), Perm: 0o600}}
}

func TestWriteSetWithFolderStandsWhole(t *testing.T) {
	f := newMemFS("trust")
	w := newWriter(t, f, 1)
	if err := w.WriteSetWithFolder("trust/2-a", oneFile("k.asc"), "vouches", oneFile("v.sig")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"trust/2-a/k.asc", "trust/2-a/vouches/v.sig"} {
		if _, ok := f.lookup(p); !ok {
			t.Errorf("%s is missing", p)
		}
	}
}

func TestWriteSetWithFolderRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		files    []fsx.NewFile
		sub      string
		subFiles []fsx.NewFile
	}{
		"a folder name with a path":   {oneFile("k.asc"), "a/b", oneFile("v.sig")},
		"no folder name":              {oneFile("k.asc"), "", oneFile("v.sig")},
		"a file with the folder name": {oneFile("Vouches"), "vouches", oneFile("v.sig")},
		"a bad name in the folder":    {oneFile("k.asc"), "vouches", oneFile("../v.sig")},
	} {
		t.Run(name, func(t *testing.T) {
			f := newMemFS("trust")
			w := newWriter(t, f, 1)
			err := w.WriteSetWithFolder("trust/2-a", c.files, c.sub, c.subFiles)
			if !errors.Is(err, fsx.ErrInvalid) {
				t.Errorf("got %v, want ErrInvalid", err)
			}
			if _, ok := f.lookup("trust/2-a"); ok {
				t.Error("the set stands")
			}
		})
	}
}

// A failure inside the folder leaves no set at its final name.
func TestWriteSetWithFolderFailsInTheFolder(t *testing.T) {
	f := newMemFS("trust")
	w := newWriter(t, f, 1)
	err := w.WriteSetWithFolder("trust/2-a", nil, "vouches", []fsx.NewFile{{Name: "v.sig", Perm: fs.ModeDir}})
	if err == nil {
		t.Fatal("no error")
	}
	if _, ok := f.lookup("trust/2-a"); ok {
		t.Error("the set stands")
	}
}
