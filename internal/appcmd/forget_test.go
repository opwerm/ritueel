package appcmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/folderoff"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/owners"
)

// The app does not start with a plan whose folder is damaged. It names the command, and what the command does makes the
// app start again.
func TestADamagedFolderOfAPlanNamesTheCommand(t *testing.T) {
	home := t.TempDir()
	k := newKeeper(t, home)
	practice, err := practiceKeeper(home, "", time.Now, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(t.TempDir(), "My Keys")
	ok(os.MkdirAll(filepath.Join(dir, "history"), 0o700))
	ok(os.WriteFile(filepath.Join(dir, "ritueel.yaml"), []byte("nonsense: ["), 0o600))
	l := &owners.List{}
	_, err = l.AddOwner("Eve Example")
	ok(err)
	ok(l.AddBundle("Eve Example", dir))
	ok(k.store.Save(l))
	o := *l.Owner("Eve Example")
	ok(os.MkdirAll(k.store.OwnerPath(o), 0o700))
	ok(k.store.SavePlan(o, &owners.Plan{AgreedAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), Bundle: "My Keys",
		Answers: guide.Answers{Goal: guide.GoalAddCard, Key: guide.KeyGPG, Place: guide.PlaceCards,
			Names: guide.Names{Root: []string{"root-a", "root-b"}, NewDaily: []string{"day-b"}}}}))

	start := func() error {
		_, err := app.New(context.Background(), app.Config{Keeper: k, Now: time.Now})
		return err
	}
	var unread *app.FolderError
	if err := start(); !errors.As(err, &unread) || unread.Dir != dir {
		t.Fatalf("%v", err)
	}
	hint := forgetHint(context.Background(), k.store, practice.store, dir)
	if hint == nil || !strings.Contains(hint.Error(), "ritueel files forget '"+dir+"'") {
		t.Fatalf("%v", hint)
	}
	facts, err := folderoff.LookBoth(context.Background(), k.store, practice.store, dir)
	ok(err)
	ok(facts.Forget(context.Background(), "Eve Example"))
	ok(start())
}
