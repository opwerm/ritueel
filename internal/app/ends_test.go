//go:build linux

package app

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
)

// The program ends before one write of a ceremony, between the first thing that it puts into the bundle for the record
// and the record itself: its transcript, a root file, a trust set, the record. After that the goal must go on. These tests
// do not run beside others: the hook for the changes of files is one for the whole program.
//
// The normal run ends at one write of each goal, one that left a goal that could not go on or the last one before the
// record. RITUEEL_SLOW_TESTS=1 ends at every write of every ceremony of each goal.

// glob is the files below the bundles of the computer.
func (r *rig) glob(pattern string) []string {
	found, _ := filepath.Glob(filepath.Join(r.keeper.dir, "keys-*", pattern))
	return found
}

// tree is every file below a folder, with what it holds.
func (r *rig) tree(top string) map[string]string {
	r.t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(top, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		out[path] = string(data)
		return err
	})
	if err != nil {
		r.t.Error(err)
	}
	return out
}

// artifacts are the files that ceremonies write outside their own folders.
func (r *rig) artifacts() map[string]bool {
	out := map[string]bool{}
	for _, top := range []string{"roots", "trust"} {
		for _, dir := range r.glob(top) {
			for path := range r.tree(dir) {
				out[path] = true
			}
		}
	}
	return out
}

// openAttempt is the folder of the ceremony that has an attempt and no record, "" when there is none.
func (r *rig) openAttempt() string {
	for _, a := range r.glob("history/*/attempt.json") {
		dir := filepath.Dir(a)
		if _, err := os.Lstat(filepath.Join(dir, "record.json")); err != nil {
			return dir
		}
	}
	return ""
}

// endAtWrite walks until done, and ends the program before the n-th such write of the c-th ceremony, both from 1, that
// writes during the walk. It says whether that write came. before, when not nil, is told the moment of the end.
func (r *rig) endAtWrite(c, n int, done func(View) bool, before func()) bool {
	r.t.Helper()
	// the hook runs on the one goroutine that writes
	seen := map[string]bool{}
	for _, a := range r.glob("history/*/attempt.json") {
		seen[filepath.Dir(a)] = true // a ceremony that was there before the walk
	}
	current, stood, writes, ended := "", map[string]bool(nil), 0, false
	stop := fsx.OnChange(func() {
		if ended {
			return
		}
		open := r.openAttempt()
		if open == "" || seen[open] && open != current {
			return
		}
		if open != current {
			seen[open], current, stood, writes = true, open, r.artifacts(), 0
			c--
		}
		if c != 0 {
			return
		}
		if writes == 0 {
			_, err := os.Lstat(filepath.Join(open, "transcript.txt"))
			changed := err == nil
			for path := range r.artifacts() {
				changed = changed || !stood[path]
			}
			if !changed {
				return
			}
		}
		if writes++; writes != n {
			return
		}
		ended = true
		if before != nil {
			before()
		}
		r.kill()
	})
	defer stop()
	r.walk(done)
	return ended
}

// goalSetUp is a computer on which a goal is about to start, and the state in which it is done.
type goalSetUp func(*testing.T) (*rig, func(View) bool)

func setUpOldKey(t *testing.T) (*rig, func(View) bool) {
	r := newRig(t)
	r.start()
	return r, finished
}

func setUpNoEarlierKey(t *testing.T) (*rig, func(View) bool) {
	r := newRig(t)
	r.born = true
	r.start()
	return r, finished
}

func setUpCertificateRoot(t *testing.T) (*rig, func(View) bool) {
	r := newRig(t)
	r.want = rootWish
	r.start()
	return r, finished
}

func setUpOneMoreCard(t *testing.T) (*rig, func(View) bool) {
	r := made(t)
	r.wish(r.addCard())
	return r, r.over()
}

func setUpRenewal(t *testing.T) (*rig, func(View) bool) {
	r := madeAndDue(t)
	r.wish(r.renew())
	return r, r.over()
}

// A root card is lost, the one with the standby key or the one with the published key, and a new one takes its place.
func setUpLostRoot(lost, other string) goalSetUp {
	return func(t *testing.T) (*rig, func(View) bool) {
		r := made(t)
		r.newRootCard("root-c")
		r.wish(r.lostRoot(lost))
		r.unplug(lost)
		r.plug(other)
		return r, r.over()
	}
}

func setUpLostDayCard(t *testing.T) (*rig, func(View) bool) {
	r := made(t)
	wish := r.lostCard("day-a")
	r.unplug("day-a")
	r.wish(wish)
	return r, r.over()
}

func setUpFoundKeys(t *testing.T) (*rig, func(View) bool) {
	r := made(t)
	label, fp := dailyKey(t, r.bundle())
	r.wish(r.foundToEnd(label, fp))
	return r, r.over()
}

// endWhen ends the program before the first write of a file at which is holds. before is told the moment of the end.
func (r *rig) endWhen(done func(View) bool, is func() bool, before func()) bool {
	r.t.Helper()
	ended := false // the hook runs on the one goroutine that writes
	stop := fsx.OnChange(func() {
		if !ended && is() {
			ended = true
			before()
			r.kill()
		}
	})
	defer stop()
	r.walk(done)
	return ended
}

// The program ends after the first file of the new standby key and before the record of its birth. It starts again, reads
// the keys although a file stands that no record lists yet, and the goal goes on.
func endInTheNewStandby(t *testing.T, setUp goalSetUp) {
	t.Helper()
	r, done := setUp(t)
	aFile := func() bool {
		return r.openAttempt() != "" && slices.ContainsFunc(r.glob("roots/D"), func(dir string) bool { return len(r.tree(dir)) > 0 })
	}
	stood := ""
	if !r.endWhen(done, aFile, func() { stood = r.copyOfBundle() }) {
		t.Fatal("the new standby key has no write after its first file")
	}
	holdsOnlyTheOpenBirth(t, r, stood)
	if f := r.factsNow(); f.Standby != "root-c" || len(f.Ended) != 1 {
		t.Errorf("published %s, standby %s, ended %v", f.Published, f.Standby, f.Ended)
	}
	r.clean()
}

// copyOfBundle is the bundle of the person as it stands now, in a folder of its own.
func (r *rig) copyOfBundle() string {
	to := r.t.TempDir()
	if err := os.CopyFS(to, os.DirFS(r.bundle())); err != nil {
		r.t.Error(err)
	}
	return to
}

// holdsOnlyTheOpenBirth reads the bundle that the program ended in: the files of the open birth are passed over, and
// everything else that disagrees is still an error.
func holdsOnlyTheOpenBirth(t *testing.T, r *rig, stood string) {
	t.Helper()
	read := func(damage func(dir string) error) (*Facts, error) {
		t.Helper()
		dir := t.TempDir()
		if err := errors.Join(os.CopyFS(dir, os.DirFS(stood)), damage(dir)); err != nil {
			t.Fatal(err)
		}
		return readFacts(t.Context(), Book{}, dir)
	}
	if f, err := read(func(string) error { return nil }); err != nil || f.Open == "" || len(f.Labels) == 0 {
		t.Fatalf("the bundle that the program ended in: %+v, %v", f, err)
	}
	change := func(rel string) func(string) error {
		return func(dir string) error { return os.WriteFile(filepath.Join(dir, rel), []byte("{}"), 0o600) }
	}
	sets, err := filepath.Glob(filepath.Join(stood, "trust", "*", "*.pgp"))
	if err != nil || len(sets) == 0 {
		t.Fatalf("no trust set: %v", err)
	}
	newest, err := filepath.Rel(stood, slices.Max(sets))
	if err != nil {
		t.Fatal(err)
	}
	for name, damage := range map[string]func(string) error{
		"a changed root file":                 change("roots/B/root.json"),
		"a file beside a recorded key":        change("roots/B/more"),
		"a file that the birth does not make": change("roots/D/more"),
		"a changed trust set":                 change(newest),
		"a root file that cannot be read": func(dir string) error {
			return os.Chmod(filepath.Join(dir, "roots", "B", "root.json"), 0)
		},
	} {
		if f, err := read(damage); err == nil {
			t.Errorf("%s is read: %+v", name, f)
		}
	}
}

func TestALostStandbyRootCardGoesOnAfterAnEndOfTheProgram(t *testing.T) {
	endInTheNewStandby(t, setUpLostRoot("root-b", "root-a"))
}

func TestALostPublishedRootCardGoesOnAfterAnEndOfTheProgram(t *testing.T) {
	endInTheNewStandby(t, setUpLostRoot("root-a", "root-b"))
}

// The program ends after the record of the end of the lost key and before the file of the main keys leaves it out. No
// attempt is open then. The goal goes on, and says again that the new files are to be published.
//
// The wanted file is not written through the hook for the changes of files, so its folder is closed for writing: the
// record is made, the change of the file is not, and the program is closed there.
func endBeforeTheTakeOver(t *testing.T, lost, other, label string) {
	t.Helper()
	r, done := setUpLostRoot(lost, other)(t)
	wantedDir := filepath.Join(r.bundle(), filepath.FromSlash(filepath.Dir(openpgpRootPath)))
	named := func() bool { return namesKey(r.bundle(), label) }
	if err := os.Chmod(wantedDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(wantedDir, 0o700) })
	r.walk(func(View) bool { return len(r.saidNow()) > 0 }) // the step failed
	r.stop()
	if len(r.glob("history/*-revoke/record.json")) != 1 || !named() {
		t.Fatal("the program did not end between the record and the file of the main keys")
	}
	if err := os.Chmod(wantedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	r.start()
	r.walk(done)
	if named() {
		t.Errorf("the file of the main keys still names %s", label)
	}
	if f := r.factsNow(); f.Published != other || f.Standby != "root-c" || f.Ended[lost] != label {
		t.Errorf("published %s, standby %s, ended %v", f.Published, f.Standby, f.Ended)
	}
	if said := r.saidNow(); !slices.ContainsFunc(said, func(s string) bool {
		return strings.HasPrefix(s, "Publish the new files now") && strings.Contains(s, "in your bundle, in trust/")
	}) {
		t.Errorf("said %q", said)
	}
	r.clean()
}

func TestALostStandbyRootCardGoesOnAfterAnEndBeforeTheTakeOver(t *testing.T) {
	endBeforeTheTakeOver(t, "root-b", "root-a", "C")
}

func TestALostPublishedRootCardGoesOnAfterAnEndBeforeTheTakeOver(t *testing.T) {
	endBeforeTheTakeOver(t, "root-a", "root-b", "B")
}

func TestALostDayCardGoesOnAfterAnEndOfTheProgram(t *testing.T) { endOnce(t, setUpLostDayCard, 1, 1) }

func TestAChangeOfFoundKeysGoesOnAfterAnEndOfTheProgram(t *testing.T) {
	endOnce(t, setUpFoundKeys, 1, 1)
}

func TestEveryEndOfTheProgramOfALostStandbyRootCard(t *testing.T) {
	endsAtEveryWrite(t, setUpLostRoot("root-b", "root-a"))
}

func TestEveryEndOfTheProgramOfALostPublishedRootCard(t *testing.T) {
	endsAtEveryWrite(t, setUpLostRoot("root-a", "root-b"))
}

func TestEveryEndOfTheProgramOfALostDayCard(t *testing.T) { endsAtEveryWrite(t, setUpLostDayCard) }

func TestEveryEndOfTheProgramOfFoundKeys(t *testing.T) { endsAtEveryWrite(t, setUpFoundKeys) }

// endOnce ends the program at one write of a goal, which must then go on to its end.
func endOnce(t *testing.T, setUp goalSetUp, c, n int) {
	t.Helper()
	r, done := setUp(t)
	if !r.endAtWrite(c, n, done, nil) {
		t.Fatalf("ceremony %d has no write %d", c, n)
	}
	r.clean()
}

// The first write after a root file of the new main keys: the next birth needs other labels and an empty folder for the
// files that can end a key.
func TestTheFirstKeysGoOnAfterAnEndOfTheProgram(t *testing.T) { endOnce(t, setUpNoEarlierKey, 3, 1) }

// The first write of the set-up of the first root card: the goal goes on past the step of the places.
func TestTheCertificateRootGoesOnAfterAnEndInASetUp(t *testing.T) {
	endOnce(t, setUpCertificateRoot, 1, 1)
}

// The first write after a root file of the two root keys.
func TestTheCertificateRootGoesOnAfterAnEndOfTheProgram(t *testing.T) {
	endOnce(t, setUpCertificateRoot, 3, 1)
}

func TestOneMoreCardGoesOnAfterAnEndOfTheProgram(t *testing.T) { endOnce(t, setUpOneMoreCard, 2, 2) }

func TestARenewalGoesOnAfterAnEndOfTheProgram(t *testing.T) { endOnce(t, setUpRenewal, 1, 2) }

// The program ends after the root file of the old key and before its record: the window is closed, the computer loses
// power. Close does not settle that, so the goal goes on in a new folder, and the old one stays byte for byte.
func TestAnEndOfTheProgramAfterTheRootFileOfAnAdoption(t *testing.T) {
	r, done := setUpOldKey(t)
	var old string
	var stood map[string]string
	if !r.endAtWrite(1, 4, done, func() {
		old = filepath.Dir(r.glob("roots")[0])
		stood = r.tree(old)
	}) {
		t.Fatal("the adoption has no fourth write")
	}
	if _, ok := stood[filepath.Join(old, "roots", adoptedLabel, "root.json")]; !ok {
		t.Fatal("the program did not end after the root file")
	}
	if !maps.Equal(stood, r.tree(old)) {
		t.Error("the folder that stopped was changed")
	}
	if found := r.glob("history/*/record.json"); len(found) == 0 || filepath.Dir(filepath.Dir(filepath.Dir(found[0]))) == old {
		t.Errorf("the keys were not made in a new folder: %q", found)
	}
	r.clean()
	// the old folder has no dates, and building the calendar says nothing about it
	if _, err := r.s.calendarDates(t.Context()); err != nil {
		t.Fatal(err)
	}
	book, err := r.keeper.Read()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(slices.Concat(ownersBundles(book)...)); n != 2 {
		t.Fatalf("the list holds %d folders, not the old and the new one", n)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, err := range r.faults {
		var unread *unreadFolder
		if errors.As(err, &unread) {
			t.Errorf("fault: %v", err)
		}
	}
}

func ownersBundles(b Book) (all [][]string) {
	for _, o := range b.Owners {
		all = append(all, o.Bundles)
	}
	return all
}

// The program ends three times while a new day-to-day card gets its PIN, each time one command later. One of these ends
// is after the card refused the typed PIN, which leaves two tries. The goal still goes on with that card.
func TestAnEndInTheSetUpOfANewDayCardLeavesTheCardUsable(t *testing.T) {
	r := made(t)
	r.wish(r.addCard())
	ends, count := 0, 0
	r.days[serials["day-b"]].before = func(ins byte) {
		if !changesACard(ins) || ends == 3 {
			return
		}
		if count++; count == ends+1 {
			count = 0
			ends++
			r.kill()
		}
	}
	r.walk(r.over())
	if !r.holdsKeys("day-b") {
		t.Error("day-b holds no keys")
	}
	r.clean()
}

// Each try that stopped leaves the folder that it wrote into. Many such folders do not end the goal.
func TestManyStoppedTriesLeaveRoomForTheNextOne(t *testing.T) {
	place := t.TempDir()
	l := &Leader{s: &Sitting{dir: filepath.Join(t.TempDir(), "keys-1")}, places: []Spot{{Path: place}}}
	for range 100 {
		for _, newFolder := range []func() (string, error){l.noticeFolder, l.newKeyFolder} {
			dir, err := newFolder()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "0123.compromised.asc"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := l.savedNotices(l.places[0], "0123.compromised.asc"); got != noticeName(100) {
		t.Errorf("the newest folder of the files: %q", got)
	}
}

// The same end, and then the person ends the plan: nothing is closed, and the folder stays.
func TestEndingThePlanOfAnAdoptionThatCannotBeClosed(t *testing.T) {
	r, _ := setUpOldKey(t)
	ended := false
	var old string
	var stood map[string]string
	r.endAtWrite(1, 4, func(v View) bool { return ended && v.Goal != nil && !v.Goal.Open }, func() {
		ended = true
		old = filepath.Dir(r.glob("roots")[0])
		stood = r.tree(old)
	})
	if err := r.do(`{"do":"end-plan"}`); err != nil {
		t.Fatal(err)
	}
	v := r.walk(func(v View) bool { return v.Goal == nil && v.Just != nil && v.Just.Ended != nil })
	if !slices.Contains(v.Just.Ended.Notes, newFolderStays) {
		t.Errorf("the page does not say that the folder stays: %q", v.Just.Ended.Notes)
	}
	if !maps.Equal(stood, r.tree(old)) {
		t.Error("the folder that stopped was changed")
	}
	r.clean()
}

// endsAtEveryWrite ends the program before each write of each ceremony of a goal, in a computer of its own each time.
func endsAtEveryWrite(t *testing.T, setUp goalSetUp) {
	t.Helper()
	if !slow {
		t.Skip("an end at every write takes minutes: run with RITUEEL_SLOW_TESTS=1")
	}
	for c := 1; ; c++ {
		n := 1
		for ; ; n++ {
			ended := false
			t.Run(fmt.Sprintf("ceremony %d write %d", c, n), func(t *testing.T) {
				r, done := setUp(t)
				ended = r.endAtWrite(c, n, done, nil)
				r.clean()
			})
			if !ended || t.Failed() {
				break
			}
		}
		t.Logf("ceremony %d: %d writes", c, n-1)
		if n == 1 || t.Failed() {
			return
		}
	}
}

func TestEveryEndOfTheProgramWithAnOldKey(t *testing.T) { endsAtEveryWrite(t, setUpOldKey) }

func TestEveryEndOfTheProgramWithNoEarlierKey(t *testing.T) {
	endsAtEveryWrite(t, setUpNoEarlierKey)
}

func TestEveryEndOfTheProgramOfACertificateRoot(t *testing.T) {
	endsAtEveryWrite(t, setUpCertificateRoot)
}

func TestEveryEndOfTheProgramOfOneMoreCard(t *testing.T) { endsAtEveryWrite(t, setUpOneMoreCard) }

func TestEveryEndOfTheProgramOfARenewal(t *testing.T) { endsAtEveryWrite(t, setUpRenewal) }
