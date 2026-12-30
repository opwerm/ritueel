//go:build linux || darwin

package owners_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/owners"
)

func TestSaveAndRead(t *testing.T) {
	s, home := newStore(t)
	if _, err := s.Read(); !errors.Is(err, owners.ErrMissing) {
		t.Fatalf("no list: %v, want ErrMissing", err)
	}
	if got := names(t, home); len(got) != 0 {
		t.Fatalf("a read made %q", got)
	}
	l := twoOwners(t)
	ok(t, s.Save(l))
	got, err := s.Read()
	ok(t, err)
	if !reflect.DeepEqual(got, l) {
		t.Errorf("read %+v, wrote %+v", got, l)
	}
	want := `{"cards":[{"colour":"blue","name":"root-a","serial":"12"},{"colour":"gold","serial":"34"}],` +
		`"owners":[{"bundles":["/srv/keys/gpg"],"folder":"ada-example","github":"ada-example","name":"Ada Example"},` +
		`{"bundles":["/srv/keys/acme-root"],"folder":"acme","name":"Acme"}],"version":1}` + "\n"
	if s.ListPath() != filepath.Join(home, ".config/ritueel/list.json") || text(t, s.ListPath()) != want {
		t.Errorf("%s holds\n%swant\n%s", s.ListPath(), text(t, s.ListPath()), want)
	}
	for path, mode := range map[string]os.FileMode{s.ListPath(): 0o600, filepath.Dir(s.ListPath()): 0o700} {
		info, err := os.Lstat(path)
		ok(t, err)
		if info.Mode().Perm() != mode {
			t.Errorf("%s has the mode %o, want %o", path, info.Mode().Perm(), mode)
		}
	}
	// a second change of the same list is written, and nothing is left beside it
	if !got.RemoveBundle("/srv/keys/gpg") || got.RemoveBundle("/srv/keys/gpg") {
		t.Error("the folder was not taken off once")
	}
	ok(t, s.Save(got))
	if n := names(t, filepath.Dir(s.ListPath())); !reflect.DeepEqual(n, []string{"list.json", "ritueel.lock"}) {
		t.Errorf("the folder holds %q", n)
	}
}

func TestAnEmptyListHasListsAndNoNull(t *testing.T) {
	s, _ := newStore(t)
	l := &owners.List{}
	ok(t, s.Save(l))
	if got := text(t, s.ListPath()); got != `{"cards":[],"owners":[],"version":1}`+"\n" {
		t.Errorf("%s", got)
	}
	_, err := l.AddOwner("Ada Example")
	ok(t, err)
	ok(t, s.Save(l))
	_, err = s.Read()
	ok(t, err)
}

func TestTheSecondOfTwoProgramsIsRefused(t *testing.T) {
	s, _ := newStore(t)
	ok(t, s.Save(twoOwners(t)))
	first, err := s.Read()
	ok(t, err)
	second, err := s.Read()
	ok(t, err)
	ok(t, first.SetCard("12", "root-a", "rose"))
	ok(t, second.SetCard("12", "root-a", "teal"))
	ok(t, s.Save(first))
	before := text(t, s.ListPath())
	if err := s.Save(second); !errors.Is(err, owners.ErrChanged) {
		t.Errorf("the second write: %v, want ErrChanged", err)
	}
	if text(t, s.ListPath()) != before {
		t.Error("the refused write changed the list")
	}
	// a list that was never read does not take the place of one that is there, and one that was deleted does not come back
	if err := s.Save(&owners.List{}); !errors.Is(err, owners.ErrChanged) {
		t.Errorf("a new list over an old one: %v, want ErrChanged", err)
	}
	ok(t, os.Remove(s.ListPath()))
	if err := s.Save(first); !errors.Is(err, owners.ErrChanged) {
		t.Errorf("a list whose file is gone: %v, want ErrChanged", err)
	}
}

// Many writers at once: every change that was not refused is in the list, and a reader never sees a part of a file.
func TestManyWritersLoseNothing(t *testing.T) {
	s, _ := newStore(t)
	ok(t, s.Save(&owners.List{}))
	stop, readerDone := make(chan struct{}), make(chan error, 1)
	go func() {
		for {
			select {
			case <-stop:
				readerDone <- nil
				return
			default:
				if _, err := s.Read(); err != nil {
					readerDone <- err
					return
				}
			}
		}
	}()
	var wg sync.WaitGroup
	for _, serial := range []string{"1", "2", "3", "4", "5", "6", "7", "8"} {
		wg.Go(func() {
			for {
				l, err := s.Read()
				if err == nil {
					if err = l.SetCard(serial, "", "blue"); err == nil {
						err = s.Save(l)
					}
				}
				if err == nil {
					return
				}
				if !errors.Is(err, owners.ErrChanged) && !errors.Is(err, owners.ErrBusy) {
					t.Errorf("writer %s: %v", serial, err)
					return
				}
			}
		})
	}
	wg.Wait()
	close(stop)
	if err := <-readerDone; err != nil {
		t.Errorf("the reader: %v", err)
	}
	l, err := s.Read()
	ok(t, err)
	if len(l.Cards) != 8 {
		t.Errorf("%d cards, want 8", len(l.Cards))
	}
}

func TestALockThatIsHeldIsSaid(t *testing.T) {
	defer owners.SetLockWait(20 * time.Millisecond)()
	s, _ := newStore(t)
	l := twoOwners(t)
	ok(t, s.Save(l))
	lock, err := os.OpenFile(filepath.Join(filepath.Dir(s.ListPath()), "ritueel.lock"), os.O_RDWR, 0)
	ok(t, err)
	defer func() { _ = lock.Close() }()
	ok(t, syscall.Flock(int(lock.Fd()), syscall.LOCK_EX))
	if err := s.Save(l); !errors.Is(err, owners.ErrBusy) {
		t.Errorf("%v, want ErrBusy", err)
	}
	if _, err := s.Read(); err != nil {
		t.Errorf("a reader needs no lock: %v", err)
	}
}

func TestNoHomeFolder(t *testing.T) {
	home := filepath.Join(t.TempDir(), "gone")
	s, err := owners.New(home)
	ok(t, err)
	if _, err := s.Read(); !errors.Is(err, owners.ErrNoHome) {
		t.Errorf("read: %v, want ErrNoHome", err)
	}
	if err := s.Save(twoOwners(t)); !errors.Is(err, owners.ErrNoHome) {
		t.Errorf("save: %v, want ErrNoHome", err)
	}
	if _, _, err := s.Rebuild(); !errors.Is(err, owners.ErrNoHome) {
		t.Errorf("rebuild: %v, want ErrNoHome", err)
	}
	if _, err := os.Lstat(home); !os.IsNotExist(err) {
		t.Errorf("the home folder was made: %v", err)
	}
	for _, home := range []string{"", ".", "home/ada"} {
		if _, err := owners.New(home); err == nil {
			t.Errorf("the home folder %q was taken", home)
		}
	}
}

// damage makes a file in the place of the list that cannot be used, and says a part of the reason.
var damage = map[string]struct {
	make func(t *testing.T, path string)
	why  string
}{
	"half a file": {func(t *testing.T, p string) { put(t, p, `{"version":1,"owners":[`) }, "not a file that ritueel wrote"},
	"empty":       {func(t *testing.T, p string) { put(t, p, "") }, "not a file that ritueel wrote"},
	"no version":  {func(t *testing.T, p string) { put(t, p, `{"owners":[],"cards":[]}`) }, "names no version"},
	"a member that nobody knows": {func(t *testing.T, p string) {
		put(t, p, `{"version":1,"owners":[],"cards":[],"key_dir":"/x"}`)
	}, "not a list"},
	"a name twice": {func(t *testing.T, p string) {
		put(t, p, `{"version":1,"cards":[],"owners":[{"name":"Ada","folder":"a","bundles":[]},{"name":"ADA","folder":"b","bundles":[]}]}`)
	}, "twice"},
	"a folder name that leads away": {func(t *testing.T, p string) {
		put(t, p, `{"version":1,"cards":[],"owners":[{"name":"Ada","folder":"../../x","bundles":[]}]}`)
	}, "not one that ritueel gives"},
	"a bundle that is no whole path": {func(t *testing.T, p string) {
		put(t, p, `{"version":1,"cards":[],"owners":[{"name":"Ada","folder":"a","bundles":["keys/gpg"]}]}`)
	}, "not a whole path"},
	"a bundle with a way up": {func(t *testing.T, p string) {
		put(t, p, `{"version":1,"cards":[],"owners":[{"name":"Ada","folder":"a","bundles":["/a/../b"]}]}`)
	}, "not a whole path"},
	"two folders with one name": {func(t *testing.T, p string) {
		put(t, p, `{"version":1,"cards":[],"owners":[{"name":"Ada","folder":"a","bundles":["/a/gpg","/b/gpg"]}]}`)
	}, "two folders"},
	"a card twice": {func(t *testing.T, p string) {
		put(t, p, `{"version":1,"owners":[],"cards":[{"serial":"1"},{"serial":"1"}]}`)
	}, "twice"},
	"a serial with a zero before it": {func(t *testing.T, p string) {
		put(t, p, `{"version":1,"owners":[],"cards":[{"serial":"01"}]}`)
	}, "serial"},
	"a colour that nobody knows": {func(t *testing.T, p string) {
		put(t, p, `{"version":1,"owners":[],"cards":[{"serial":"1","colour":"pink"}]}`)
	}, "colour"},
	"a control character in a name": {func(t *testing.T, p string) {
		put(t, p, `{"version":1,"cards":[],"owners":[{"name":"Ada\u001b[2J","folder":"a","bundles":[]}]}`)
	}, "can be seen"},
	"too long": {func(t *testing.T, p string) { put(t, p, strings.Repeat(" ", 1<<20+1)) }, "too long"},
	"a link": {func(t *testing.T, p string) {
		put(t, p+".real", `{"version":1,"owners":[],"cards":[]}`)
		ok(t, os.Symlink(p+".real", p))
	}, "is a link"},
	"a folder": {func(t *testing.T, p string) { ok(t, os.MkdirAll(p, 0o700)) }, "not a plain file"},
	"a pipe": {func(t *testing.T, p string) {
		ok(t, os.MkdirAll(filepath.Dir(p), 0o700))
		ok(t, syscall.Mkfifo(p, 0o600))
	}, "not a plain file"},
	"open for others to write": {func(t *testing.T, p string) {
		put(t, p, `{"version":1,"owners":[],"cards":[]}`)
		ok(t, os.Chmod(p, 0o666))
	}, "others can write"},
}

func TestADamagedListIsSaidAndKept(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	for name, d := range damage {
		t.Run(name, func(t *testing.T) {
			s, _ := newStore(t)
			d.make(t, s.ListPath())
			before, err := os.Lstat(s.ListPath())
			ok(t, err)
			var damaged *owners.Damaged
			if _, err := s.Read(); !errors.As(err, &damaged) || !strings.Contains(err.Error(), d.why) {
				t.Fatalf("read: %v, want a damaged file with %q", err, d.why)
			}
			if err := s.Save(&owners.List{}); err == nil {
				t.Fatal("a damaged list was written over")
			}
			l := twoOwners(t)
			kept, err := s.Restore(l, now)
			ok(t, err)
			if kept != "list-damaged-20261230T100000Z.json" {
				t.Errorf("kept as %q", kept)
			}
			after, err := os.Lstat(filepath.Join(filepath.Dir(s.ListPath()), kept))
			ok(t, err)
			if !os.SameFile(before, after) {
				t.Error("the file that was kept is another one")
			}
			got, err := s.Read()
			ok(t, err)
			if !reflect.DeepEqual(got, l) {
				t.Errorf("%+v", got)
			}
			ok(t, s.Save(got))
		})
	}
}

func TestRestore(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	s, _ := newStore(t)
	kept, err := s.Restore(twoOwners(t), now)
	if err != nil || kept != "" {
		t.Fatalf("no list: %q, %v", kept, err)
	}
	if _, err := s.Restore(&owners.List{}, now); !errors.Is(err, owners.ErrChanged) {
		t.Errorf("a good list: %v, want ErrChanged", err)
	}
	// two damaged lists in one second are both kept
	for _, want := range []string{"list-damaged-20261230T100000Z.json", "list-damaged-20261230T100000Z-2.json"} {
		put(t, s.ListPath(), want)
		kept, err := s.Restore(twoOwners(t), now)
		if err != nil || kept != want {
			t.Fatalf("%q, %v, want %q", kept, err, want)
		}
		if got := text(t, filepath.Join(filepath.Dir(s.ListPath()), kept)); got != want {
			t.Errorf("%s holds %q", kept, got)
		}
	}
}

func TestTheListOfALaterVersionStays(t *testing.T) {
	s, _ := newStore(t)
	later := `{"version":2,"people":[]}`
	put(t, s.ListPath(), later)
	if _, err := s.Read(); !errors.Is(err, owners.ErrNewer) {
		t.Errorf("read: %v, want ErrNewer", err)
	}
	if _, err := s.Restore(&owners.List{}, time.Now()); !errors.Is(err, owners.ErrNewer) {
		t.Errorf("restore: %v, want ErrNewer", err)
	}
	if err := s.Save(&owners.List{}); !errors.Is(err, owners.ErrChanged) {
		t.Errorf("save: %v, want ErrChanged", err)
	}
	if text(t, s.ListPath()) != later {
		t.Error("the list was changed")
	}
}

func TestNoLinkIsFollowedBelowTheHomeFolder(t *testing.T) {
	for _, link := range []string{".config", ".config/ritueel"} {
		t.Run(link, func(t *testing.T) {
			s, home := newStore(t)
			away := t.TempDir()
			put(t, filepath.Join(away, "list.json"), `{"version":1,"owners":[],"cards":[]}`)
			put(t, filepath.Join(away, "ritueel", "list.json"), `{"version":1,"owners":[],"cards":[]}`)
			ok(t, os.MkdirAll(filepath.Dir(filepath.Join(home, link)), 0o700))
			ok(t, os.Symlink(away, filepath.Join(home, link)))
			var damaged *owners.Damaged
			if _, err := s.Read(); !errors.As(err, &damaged) || !strings.Contains(err.Error(), "is a link") {
				t.Errorf("read: %v", err)
			}
			if err := s.Save(&owners.List{}); !errors.As(err, &damaged) {
				t.Errorf("save: %v", err)
			}
			if got := names(t, away); len(got) != 2 {
				t.Errorf("behind the link: %q", got)
			}
		})
	}
}

func TestAFolderThatIsOpenToOthers(t *testing.T) {
	s, _ := newStore(t)
	ok(t, s.Save(twoOwners(t)))
	dir := filepath.Dir(s.ListPath())
	ok(t, os.Chmod(dir, 0o777))
	var damaged *owners.Damaged
	if _, err := s.Read(); !errors.As(err, &damaged) || !strings.Contains(err.Error(), "others can write") {
		t.Errorf("%v", err)
	}
	// a folder that others can only look into is read, and the next write closes it
	ok(t, os.Chmod(dir, 0o755))
	l, err := s.Read()
	ok(t, err)
	ok(t, s.Save(l))
	info, err := os.Stat(dir)
	ok(t, err)
	if info.Mode().Perm() != 0o700 {
		t.Errorf("the folder has the mode %o after a write", info.Mode().Perm())
	}
}

func TestAWriteThatFailsLeavesTheOldList(t *testing.T) {
	s, _ := newStore(t)
	l := twoOwners(t)
	ok(t, s.Save(l))
	before := text(t, s.ListPath())
	// a folder that is not empty stands where the new file is written
	put(t, s.ListPath()+".new/x", "")
	ok(t, l.SetCard("99", "day-a", "plum"))
	if err := s.Save(l); err == nil {
		t.Fatal("the write did not fail")
	}
	if text(t, s.ListPath()) != before {
		t.Error("the old list is gone")
	}
	// what a stopped run left is taken away
	ok(t, os.RemoveAll(s.ListPath()+".new"))
	put(t, s.ListPath()+".new", "half")
	ok(t, s.Save(l))
	if n := names(t, filepath.Dir(s.ListPath())); len(n) != 2 {
		t.Errorf("the folder holds %q", n)
	}
}

func TestNoBundleInTheFolderOfTheList(t *testing.T) {
	s, _ := newStore(t)
	l := &owners.List{}
	_, err := l.AddOwner("Ada Example")
	ok(t, err)
	ok(t, l.AddBundle("Ada Example", filepath.Join(filepath.Dir(s.ListPath()), "gpg")))
	if err := s.Save(l); err == nil {
		t.Error("the list was written")
	}
	if _, err := s.Restore(l, time.Now()); err == nil {
		t.Error("the list was restored")
	}
}
