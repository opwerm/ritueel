//go:build linux

package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/folderoff"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
)

// listKeeper is the memory keeper whose folders are those of a list on the disk, which a folder can be taken off.
type listKeeper struct {
	*memory
	store *owners.Store
}

func (k listKeeper) Read() (Book, error) {
	l, err := k.store.Read()
	if err != nil {
		return Book{}, err
	}
	var b Book
	for _, o := range l.Owners {
		b.Owners = append(b.Owners, BookOwner{ID: o.Folder, Name: o.Name, Bundles: o.Bundles})
	}
	return b, nil
}

func (k listKeeper) LookFolder(ctx context.Context, dir string) (*folderoff.Facts, error) {
	return folderoff.Look(ctx, k.store, dir)
}

// plans is the person, who keeps the plans that were shown.
type plans struct {
	*person0
	shown []question.Plan
}

func (p *plans) Confirm(ctx context.Context, q question.Plan) error {
	p.shown = append(p.shown, q)
	return p.person0.Confirm(ctx, q)
}

func TestAFolderGoesOffTheListOnlyAfterTheYes(t *testing.T) {
	t.Parallel()
	for name, typed := range map[string]string{"Eve Example": "Eve Example", "Évé Example": "take it off"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			store, err := owners.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(t.TempDir(), "gone")
			l := &owners.List{}
			if _, err := l.AddOwner(name); err != nil {
				t.Fatal(err)
			}
			if err := l.AddBundle(name, dir); err != nil {
				t.Fatal(err)
			}
			if err := store.Save(l); err != nil {
				t.Fatal(err)
			}
			r.stored = func() Keeper { return listKeeper{r.keeper, store} }
			r.start()
			listed := func() int {
				l, err := store.Read()
				if err != nil {
					t.Fatal(err)
				}
				return len(l.Owner(name).Bundles)
			}

			// a computer with no key, whose folder is not there, still has the page
			v := r.wait(func(v View) bool { return v.Changes != nil && len(v.Changes.Folders) == 1 })
			if f := v.Changes.Folders[0]; f.Path != dir || !f.Off {
				t.Fatalf("%+v", f)
			}
			off := `{"do":"folder-off","path":"` + dir + `"}`
			r.refused(window.ErrNotNow, off) // nothing was looked at
			look := `{"do":"folder-off-look","path":"` + dir + `"}`
			v = r.press(look, func(v View) bool { return v.Changes != nil && v.Changes.Off != nil })
			if off := v.Changes.Off; off.Owner != name || off.Why != "" || !strings.Contains(strings.Join(off.Lines, " "), "no longer warns") {
				t.Fatalf("%+v", off)
			}

			// a no changes nothing
			asked := &plans{person0: r.person}
			r.s.cfg.Window = asked
			r.person.instead = func(string) (string, error, bool) { return "", question.ErrNo, true }
			r.refused(window.ErrNotNow, `{"do":"folder-off","path":"/another"}`)
			if err := r.do(off); err != nil {
				t.Fatal(err)
			}
			r.s.goals.Wait()
			if listed() != 1 {
				t.Fatal("a no took the folder off")
			}

			r.person.instead = nil
			v = r.press(off, func(v View) bool { return v.Changes != nil && v.Changes.Off != nil && v.Changes.Off.Done != nil })
			r.s.goals.Wait()
			if len(asked.shown) != 2 || asked.shown[1].Name != typed {
				t.Errorf("the person types: %+v", asked.shown)
			}
			if listed() != 0 || len(v.Changes.Folders) != 0 {
				t.Errorf("%d folders listed, %+v", listed(), v.Changes.Folders)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Errorf("the folder: %v", err)
			}
			r.refused(window.ErrNotNow, off) // it is done
		})
	}
}

// A look that fails leaves no page of the folder before, whose button would ask about that one.
func TestALookThatFailsLeavesNoOldPage(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	store, err := owners.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	one := filepath.Join(t.TempDir(), "one")
	l := &owners.List{}
	if _, err := l.AddOwner("Eve Example"); err != nil {
		t.Fatal(err)
	}
	if err := l.AddBundle("Eve Example", one); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(l); err != nil {
		t.Fatal(err)
	}
	r.stored = func() Keeper { return listKeeper{r.keeper, store} }
	r.start()
	r.wait(func(v View) bool { return v.Changes != nil && len(v.Changes.Folders) == 1 })
	r.press(`{"do":"folder-off-look","path":"`+one+`"}`, func(v View) bool { return v.Changes.Off != nil })
	r.refused(window.ErrNotNow, `{"do":"folder-off-look","path":"/not/on/the/list"}`, `{"do":"folder-off","path":"`+one+`"}`)
	if _, v := r.view(0); v.Changes.Off != nil {
		t.Errorf("the page stays: %+v", v.Changes.Off)
	}
}
