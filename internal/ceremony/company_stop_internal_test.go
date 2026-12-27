//go:build linux || darwin

package ceremony

import (
	"os"
	"path/filepath"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

// A sealed file whose write was only tried is read: without a file it is dropped, and with one it is named for what it holds.
func TestCompanyStopProbesTheSealedFiles(t *testing.T) {
	dir := t.TempDir()
	for name, data := range map[string]string{"right": "sealed", "wrong": "other"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w, err := fsx.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	entry := func(name string) companySealed {
		return companySealed{ref: files.FileRef{Path: name, SHA256: files.Digest([]byte("sealed"))}, file: writeTried}
	}
	prep := &companyPrep{sealed: []companySealed{entry("none"), entry("right"), entry("wrong")}}
	(&companyRun{run: &run{in: RunIn{Writer: w}}, prep: prep}).probeCompany()
	got := prep.sealed
	if len(got) != 2 || got[0].ref.Path != "right" || got[0].file != written || got[0].misnamed || got[1].ref.Path != "wrong" || !got[1].misnamed {
		t.Errorf("%+v", got)
	}
}
