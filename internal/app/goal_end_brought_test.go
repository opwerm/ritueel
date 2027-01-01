//go:build linux

package app

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The goal "end the key that you brought along", walked with the made-up cards.

// broughtWish is the wish of the page of the old key.
func (r *rig) broughtWish(goal string) string {
	return `{"goal":"` + goal + `","key":"` + strings.TrimSuffix(r.keyOf(), "/main") + `/brought"}`
}

// keyFolderChoice copies the key directory of the old key from the first stick to a folder, and chooses that folder.
func (r *rig) keyFolderChoice() string {
	r.t.Helper()
	to := r.computer.at("Documents", "oldkeys")
	found := false
	err := filepath.WalkDir(r.places.folders[0].Path, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || d.Name() != oldKeyFolderName || found {
			return err
		}
		found = true
		return os.CopyFS(to, os.DirFS(p))
	})
	if err != nil || !found {
		r.t.Fatalf("no key directory on the first stick: %v", err)
	}
	return pick("choose-use", r.computer.at("Documents"), "oldkeys")
}

// walkChoosingKeys walks as walk does, and chooses the key directory when the goal asks for a folder.
func (r *rig) walkChoosingKeys(until func(View) bool, folder string) View {
	r.t.Helper()
	return r.walk(func(v View) bool {
		if v.Choose != nil && v.Choose.Kind == chooseEndPlace {
			if err := r.do(folder); err != nil {
				r.t.Logf("%v", err)
			}
		}
		return until(v)
	})
}

func TestTheOldKeyThatWasBroughtAlongEnds(t *testing.T) {
	t.Parallel()
	r := made(t)
	folder := r.keyFolderChoice()
	early := r.preview(r.broughtWish("end"))
	if early.CanStart || !strings.Contains(asJSON(t, early), "overlap-open") {
		t.Fatalf("before the day: %+v", early)
	}
	if p := r.preview(r.broughtWish("stolen")); !p.CanStart {
		t.Fatalf("as stolen it ends on any day: %+v", p)
	}
	r.stop()
	r.mu.Lock()
	r.now = r.now.AddDate(0, 6, 2)
	r.mu.Unlock()
	r.start()
	p := r.preview(r.broughtWish("end"))
	if !p.CanStart {
		t.Fatalf("after the day: %+v", p)
	}
	r.wish(r.broughtWish("end"))
	r.walkChoosingKeys(r.over(), folder)
	r.clean()
	if f := r.factsNow(); f.Brought == nil || !f.Brought.Ended {
		t.Fatalf("the old key: %+v; said %q", f.Brought, r.person.said)
	}
	if said := strings.Join(r.person.said, " "); !strings.Contains(said, noOldMail) {
		t.Errorf("it said %q", said)
	}
	_, v := r.view(0)
	for _, k := range v.Changes.Keys {
		if k.Kind == broughtTile {
			t.Errorf("the ended key still has a sheet: %+v", k)
		}
	}
}

func TestAStolenOldKeyEndsAtOnce(t *testing.T) {
	t.Parallel()
	r := made(t)
	folder := r.keyFolderChoice()
	r.wish(r.broughtWish("stolen"))
	r.walkChoosingKeys(r.over(), folder)
	r.clean()
	if f := r.factsNow(); f.Brought == nil || !f.Brought.Ended {
		t.Fatalf("the old key: %+v; said %q", f.Brought, r.person.said)
	}
}
