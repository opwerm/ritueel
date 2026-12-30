//go:build linux || darwin

package ceremony_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/fsx"
)

// A signature of a root cannot be taken back. So a run in the cloud key service that could not write its record is stopped before the service is
// asked for the first one, and not after the last.

// ktSaved writes the plan that the bundle asks for into its folder, as apply --plan-only does, and reads it again.
func ktSaved(t *testing.T, w *klW, now time.Time) *ceremony.PlanOut {
	t.Helper()
	plan, found, err := w.plan(now)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := fsx.Open(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	folder, err := ceremony.NewFolder(writer, plan.Name)
	if err == nil {
		err = folder.WritePlan(plan.JSON, found.Wanted)
	}
	if err == nil {
		plan, err = ceremony.ReadSavedPlan(writer.FS, "history/"+plan.Name+"/plan.json")
	}
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestCloudRootSignsNothingWhenTheRecordCouldNotBeWritten(t *testing.T) {
	closedFolder := func(name string) func(t *testing.T, w *klW, plan *ceremony.PlanOut) {
		return func(t *testing.T, w *klW, _ *ceremony.PlanOut) {
			dir := filepath.Join(w.dir, filepath.FromSlash(name))
			if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // the test takes the write bit away
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // the folder of the test
		}
	}
	// the copy of a wanted file changes after the run read it, while the session is taken
	damaged := func(t *testing.T, w *klW, plan *ceremony.PlanOut) {
		w.asked = func(string) { cbWrite(t, w.dir, "history/"+plan.Name+"/wanted/ritueel.yaml", "version: 1\n") }
	}
	for name, c := range map[string]struct {
		plain bool
		spoil func(t *testing.T, w *klW, plan *ceremony.PlanOut)
		want  string
	}{
		"a request with a proof, a copy is damaged": {false, damaged, "ritueel.yaml"},
		"a plain request, a copy is damaged":        {true, damaged, "ritueel.yaml"},
		"the folder of the answer takes no file":    {false, closedFolder("requests/" + ciStem), "requests/" + ciStem},
		"the folder of the trust sets takes none":   {true, closedFolder("trust"), "trust"},
	} {
		t.Run(name, func(t *testing.T) {
			w, _, now := klAsked(t, false)
			if c.plain {
				if err := os.RemoveAll(filepath.Join(w.dir, "requests", ciStem)); err != nil {
					t.Fatal(err)
				}
				requesttest.NewPlain(t, ciStem).Write(t, w.dir, "x509", ciName)
			}
			plan := ktSaved(t, w, now)
			c.spoil(t, w, plan)
			signed := w.world.Count("Sign")
			_, err := w.apply(now.Add(time.Minute), plan, nil, klRun{saved: true})
			var stop *ceremony.StoppedError
			if err == nil || errors.As(err, &stop) {
				t.Errorf("the run is not refused before its attempt: %v", err)
			}
			if err != nil && (!strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "nothing was signed")) {
				t.Errorf("the refusal does not say %q and that nothing was signed: %v", c.want, err)
			}
			if n := w.world.Count("Sign") - signed; n != 0 {
				t.Errorf("%d signatures were made", n)
			}
		})
	}
}

// A folder that takes no file is found before a key is made.
func TestCloudBirthMakesNoKeyWhenAFolderTakesNoFile(t *testing.T) {
	w := klNew(t, false)
	plan := ktSaved(t, w, aoClock)
	dir := filepath.Join(w.dir, "roots")
	if err := os.Mkdir(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // the folder of the test
	_, err := w.apply(aoClock.Add(time.Minute), plan, nil, klRun{saved: true})
	var stop *ceremony.StoppedError
	if err == nil || errors.As(err, &stop) || !strings.Contains(err.Error(), "roots/ cannot be written") {
		t.Errorf("%v", err)
	}
	if n := w.world.Count("CreateKey"); n != 0 {
		t.Errorf("%d keys were made", n)
	}
}

// At a birth the keys are part of the record, so the trial comes after them. The keys stand, and nothing was signed.
func TestCloudBirthSignsNothingWhenTheRecordCouldNotBeWritten(t *testing.T) {
	w := klNew(t, false)
	plan := ktSaved(t, w, aoClock)
	w.asked = func(string) { cbWrite(t, w.dir, "history/"+plan.Name+"/wanted/ritueel.yaml", "version: 1\n") }
	_, err := w.apply(aoClock.Add(time.Minute), plan, nil, klRun{saved: true})
	if err == nil || !strings.Contains(err.Error(), "nothing was signed") {
		t.Errorf("%v", err)
	}
	if n := w.world.Count("Sign"); n != 0 {
		t.Errorf("%d signatures were made", n)
	}
	w.stopped(err, 0)
}
