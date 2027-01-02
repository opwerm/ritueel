//go:build linux || darwin

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// The tests of ritueel alone, keys, cards and files. The home folder of every run is made up, and so is every card.

// ovWords are the four words, ritueel alone first.
var ovWords = [][]string{nil, {"keys"}, {"cards"}, {"files"}}

const (
	ovPolicy   = "policy:\n  stores: [openpgp-card]\n  min_firmware: 5.7.0\n  pin_policy: [once]\n  require_name_constraints: true\n  validity_months: 13\n"
	ovPersonal = "version: 1\nkind: personal\nperson:\n  name: Eve Example\n  address: eve@example.com\n" + ovPolicy
	ovSpare    = "7654321"
	ovDay      = "31337"
)

type ovRig struct {
	t     *testing.T
	home  string
	store *owners.Store
	now   time.Time
}

// ovNew makes an empty home folder, and stands in a folder that is no bundle.
func ovNew(t *testing.T) *ovRig {
	t.Helper()
	home := t.TempDir()
	store, err := owners.New(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	return &ovRig{t: t, home: home, store: store, now: severaltest.Born.AddDate(0, 1, 0)}
}

func (r *ovRig) run(args ...string) (code cli.ExitCode, stdout, stderr string) {
	r.t.Helper()
	var out, errOut bytes.Buffer
	code = cli.Run(context.Background(), args, cli.Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Home: r.home,
		Build: buildinfo.Info{Version: "v1.2.3", Commit: "abc"}, Now: func() time.Time { return r.now },
	})
	return code, out.String(), errOut.String()
}

// shows runs the command, which has to end with 0, and returns what it shows.
func (r *ovRig) shows(args ...string) string {
	r.t.Helper()
	code, stdout, stderr := r.run(args...)
	if code != cli.ExitOK {
		r.t.Fatalf("%q ended with %d: %s", args, int(code), stderr)
	}
	return stdout
}

// ovObject is what the tests read of the JSON object.
type ovObject struct {
	Command  string           `json:"command"`
	ExitCode int              `json:"exit_code"`
	Outcome  string           `json:"outcome"`
	Warnings []string         `json:"warnings"`
	Owners   *[]cli.OwnerRef  `json:"owners"`
	Cards    *[]cli.CardRef   `json:"cards"`
	Files    *cli.FilesRef    `json:"files"`
	Error    string           `json:"error"`
	Rest     *json.RawMessage `json:"text"`
}

func (r *ovRig) object(args ...string) ovObject {
	r.t.Helper()
	code, stdout, stderr := r.run(append([]string{"--output", "json"}, args...)...)
	if code != cli.ExitOK {
		r.t.Fatalf("%q ended with %d: %s%s", args, int(code), stdout, stderr)
	}
	var o ovObject
	if err := json.Unmarshal([]byte(stdout), &o); err != nil {
		r.t.Fatalf("%v: %q", err, stdout)
	}
	return o
}

func (r *ovRig) ok(err error) {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err)
	}
}

func (r *ovRig) put(path, text string) {
	r.t.Helper()
	r.ok(os.MkdirAll(filepath.Dir(path), 0o700))
	r.ok(os.WriteFile(path, []byte(text), 0o600))
}

// save writes a list with the owners, each with the folders.
func (r *ovRig) save(edit func(l *owners.List)) {
	r.t.Helper()
	l, err := r.store.Read()
	if err != nil {
		l = &owners.List{}
	}
	edit(l)
	r.ok(r.store.Save(l))
}

func (r *ovRig) add(l *owners.List, name string, bundles ...string) *owners.Owner {
	r.t.Helper()
	_, err := l.AddOwner(name)
	r.ok(err)
	for _, b := range bundles {
		r.ok(l.AddBundle(name, b))
	}
	return l.Owner(name)
}

// ovGPG is the bundle of a GPG key on two root cards and one day-to-day card, in a folder with the name.
func ovGPG(t *testing.T, name string) *severaltest.Bundle {
	t.Helper()
	b := severaltest.New(t)
	b.EditRoot = func(r *files.RootJSON) {
		if r.Label == "C" {
			r.StoreRef.Serial = ovSpare
		}
	}
	b.Adopt()
	b.Birth()
	b.BindCard("B", "sign", "day-a-sign", severaltest.Card{Name: "day-a", Serial: ovDay}, true, severaltest.Born.Add(time.Hour))
	to := filepath.Join(t.TempDir(), name)
	if err := os.Rename(b.Dir, to); err != nil {
		t.Fatal(err)
	}
	b.Dir = to
	for file, text := range map[string]string{
		"ritueel.yaml":           ovPersonal,
		"want/cards/root-a.yaml": "version: 1\nserial: \"" + severaltest.Serial + "\"\nkind: root\napplications: [piv]\n",
		"want/cards/root-b.yaml": "version: 1\nserial: \"" + ovSpare + "\"\nkind: root\napplications: [piv]\n",
	} {
		path := filepath.Join(to, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

// ovCompany is the bundle of a certificate root whose first root card is the one of [ovGPG].
func ovCompany(t *testing.T) string {
	t.Helper()
	b := companytest.New(t)
	b.Birth("A", "B")
	b.Files["want/cards/root-a.yaml"] = []byte("version: 1\nserial: \"" + severaltest.Serial + "\"\nkind: root\napplications: [piv]\n")
	b.Write()
	return b.Dir
}

// ovTree is every file below the folders with its content and mode, so that a test sees any change.
func ovTree(t *testing.T, dirs ...string) string {
	t.Helper()
	var b strings.Builder
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			b.WriteString(path + " " + info.Mode().String() + "\n")
			if d.Type().IsRegular() {
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				b.Write(data)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

// ovBoth is a home folder with the list of two owners: a GPG key, and a certificate root that shares a root card with it.
func ovBoth(t *testing.T) (r *ovRig, gpg *severaltest.Bundle, co string) {
	t.Helper()
	r = ovNew(t)
	r.now = companytest.Born.AddDate(0, 0, 3)
	gpg, co = ovGPG(t, "gpg"), ovCompany(t)
	r.save(func(l *owners.List) {
		r.add(l, "Eve Example", gpg.Dir).GitHub = "eve-example"
		r.add(l, "Example Co", co)
		r.ok(l.SetCard(ovDay, "day-a", "blue"))
		r.ok(l.SetCard("99", "found-in-a-drawer", ""))
	})
	return r, gpg, co
}

// dayCard gives a day-to-day card its card file, as a bundle has it for every card that apply uses.
func (r *ovRig) dayCard(dir, name, serial string) {
	r.t.Helper()
	r.put(filepath.Join(dir, "want", "cards", name+".yaml"), "version: 1\nserial: \""+serial+"\"\nkind: day-to-day\napplications: [openpgp]\n")
}

// plan saves a plan of the owner to make a GPG key on two root cards and two day-to-day cards.
func (r *ovRig) plan(owner, bundle string) {
	r.t.Helper()
	l, err := r.store.Read()
	r.ok(err)
	r.ok(r.store.SavePlan(*l.Owner(owner), &owners.Plan{AgreedAt: r.now, Bundle: bundle,
		Answers: guide.Answers{Goal: guide.GoalMakeGPG, Key: guide.KeyGPG, Place: guide.PlaceCards, DailyCards: 2}}))
}

// ovLacks fails for each part that the text has.
func ovLacks(t *testing.T, out string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if strings.Contains(out, p) {
			t.Errorf("%q is in:\n%s", p, out)
		}
	}
}

func TestTheFirstRunShowsWhatCanBeMadeAndWritesNothing(t *testing.T) {
	r := ovNew(t)
	for _, words := range ovWords[:3] {
		out := r.shows(words...)
		mkWant(t, out, "ritueel knows no keys of yours yet.\n", "Make my GPG key\n", "Name their folder: ritueel --dir DIR\n")
		ovLacks(t, out, "is not there", "warning")
	}
	mkWant(t, r.shows("files"), "ritueel knows no keys of yours yet.\n",
		"The list of your owners and the names of your cards: "+r.store.ListPath()+". No key is in it. It is not there yet.\n",
		"The folder for new owners: "+r.store.DataPath()+"\n")
	o := r.object()
	if o.Command != "" || o.Outcome != "done" || len(o.Warnings) != 0 || o.Owners == nil || len(*o.Owners) != 0 || o.Cards != nil {
		t.Errorf("the object is %+v", o)
	}
	if o.Files == nil || o.Files.ListState != "missing" || o.Files.List != r.store.ListPath() || o.Files.Default != r.store.DataPath() {
		t.Errorf("the files are %+v", o.Files)
	}
	if left, err := os.ReadDir(r.home); err != nil || len(left) != 0 {
		t.Errorf("the home folder holds %v (%v)", left, err)
	}
}

func TestTheWordsForAPersonShowTheKeysOfEveryOwner(t *testing.T) {
	r, gpg, co := ovBoth(t)
	r.dayCard(gpg.Dir, "day-a", ovDay)
	r.plan("Eve Example", "gpg")
	before := ovTree(t, r.home, gpg.Dir, co)

	out := r.shows()
	mkWant(t, out,
		"Four things are left.\n\nEve Example\n  - Your plan stopped at day-b. root-a, root-b and day-a are done.\n    Next: ritueel --dir "+gpg.Dir+" apply --plan-only\n",
		"  - You have no key to log in under your new main key.\n    Next: ritueel --dir "+gpg.Dir+" apply --plan-only\n",
		"  - You have no key to open mail under your new main key.\n",
		"\nExample Co\n  - ",
		"\nWhat ends first: a key to sign (Eve Example), on 1 Apr 2027.\n",
		"  ritueel keys\n", "  ritueel cards\n", "  ritueel files\n", "  ritueel --help\n")

	mkWant(t, r.shows("keys"),
		"\nEve Example\n  GPG key, in the folder "+gpg.Dir+"\n    Old GPG key, in a locked file. Valid until 2 Jan 2029.\n",
		"    Main key, on the root card root-a. Valid until 2 Jan 2029.\n      Fingerprint: "+gpg.Fingerprint("B")+"\n",
		"    Standby main key, on the root card root-b. Valid until 2 Jan 2029.\n",
		"    Keys to sign, on the card day-a.\n",
		"\nExample Co\n  Certificate root \"Example Co\", in the folder "+co+"\n    These are TEST keys: never rely on them and never publish them.\n",
		"    Root key on the root card root-1. Valid until 14 Nov 2029.\n",
		"    The list of these root keys. Valid until 14 Dec 2027.\n")

	cards := r.shows("cards")
	mkWant(t, cards,
		"\nRoot cards\n  root-a\n    The published main key of Eve Example.\n    It holds no valid key of Example Co.\n",
		"  day-a, blue\n    Keys to sign of Eve Example.\n",
		"  found-in-a-drawer\n    It is only in the list. No folder of your keys names it.\n",
		"A card is lost or stolen?\n")
	if n := strings.Count(cards, "  root-a\n"); n != 1 {
		t.Errorf("the card of two owners stands %d times in the list:\n%s", n, cards)
	}

	// No serial number is for a person: it is in the object for scripts only.
	for _, words := range ovWords {
		ovLacks(t, r.shows(words...), "serial")
	}
	if o := r.object("cards"); o.Cards == nil || !slices.ContainsFunc(*o.Cards, func(c cli.CardRef) bool { return c.Name == "day-a" && c.Serial == ovDay }) {
		t.Errorf("the object of the cards has no serial number: %+v", o.Cards)
	}

	mkWant(t, r.shows("files"), "  Eve Example: folder "+gpg.Dir+"\n", "  Example Co: folder "+co+"\n", r.store.ListPath()+". No key is in it.\n")

	if after := ovTree(t, r.home, gpg.Dir, co); after != before {
		t.Error("a word that only reads changed a file")
	}
}

func TestTheWordsForAPersonAsAnObject(t *testing.T) {
	r, gpg, co := ovBoth(t)
	r.dayCard(gpg.Dir, "day-a", ovDay)
	r.plan("Eve Example", "gpg")
	for _, words := range [][]string{nil, {"keys"}, {"files"}} {
		o := r.object(words...)
		if o.Command != strings.Join(words, " ") || o.Outcome != "done" || len(o.Warnings) != 0 || o.Cards != nil || o.Files == nil || o.Files.ListState != "read" {
			t.Errorf("%q: %+v", words, o)
		}
		if o.Owners == nil || len(*o.Owners) != 2 {
			t.Fatalf("%q: the owners are %+v", words, o.Owners)
		}
		eve, acme := (*o.Owners)[0], (*o.Owners)[1]
		if eve.Name != "Eve Example" || eve.GitHub != "eve-example" || len(eve.Bundles) != 1 || len(acme.Bundles) != 1 {
			t.Fatalf("%q: %+v and %+v", words, eve, acme)
		}
		b := eve.Bundles[0]
		if b.Path != gpg.Dir || b.State != "read" || b.Kind != "gpg" || len(b.Roots) != 3 || b.FirstEnd != "2027-04-01T11:00:00Z" {
			t.Errorf("%q: %+v", words, b)
		}
		if len(b.Left) != 2 || b.Left[0].Code != "key-due" || b.Left[0].Command != "ritueel --dir "+gpg.Dir+" apply --plan-only" || b.Left[1].Code != "encryption-key-due" {
			t.Errorf("%q: left are %+v", words, b.Left)
		}
		if p := eve.Plan; p == nil || p.Goal != "make-gpg" || p.Bundle != "gpg" || p.Next != "day-b" || !slices.Equal(p.Done, []string{"root-a", "root-b", "day-a"}) {
			t.Errorf("%q: the plan is %+v", words, p)
		}
		if a := acme.Bundles[0]; a.Path != co || a.Kind != "root" || len(a.Roots) != 2 || acme.Plan != nil {
			t.Errorf("%q: %+v", words, acme)
		}
	}
	o := r.object("cards")
	if o.Cards == nil || o.Owners != nil {
		t.Fatalf("cards: %+v", o)
	}
	at := slices.IndexFunc(*o.Cards, func(c cli.CardRef) bool { return c.Serial == severaltest.Serial })
	if at < 0 {
		t.Fatalf("no card %s in %+v", severaltest.Serial, *o.Cards)
	}
	if c := (*o.Cards)[at]; c.Name != "root-a" || c.Kind != "root" || len(c.Holds) != 2 || !slices.Equal(c.Holds[0].Keys, []string{"published-main-key"}) || c.Holds[1].Keys == nil {
		t.Errorf("the shared card is %+v", c)
	}
}

func TestWhatEndsAndWhatStoppedIsLeftToDo(t *testing.T) {
	r, gpg, co := ovBoth(t)
	r.now = time.Date(2027, 12, 1, 9, 0, 0, 0, time.UTC)
	mkWant(t, r.shows(),
		" ended on 1 Apr 2027.\n    Next: ritueel --dir "+gpg.Dir+" status\n",
		"  - You have no key to sign and to log in under your new main key.\n    Next: ritueel --dir "+gpg.Dir+" apply --plan-only\n",
		"  - The list of your root keys ends soon, on 14 Dec 2027.\n    Next: ritueel --dir "+co+" ",
		"\nWhat ends first: the list of the root keys (Example Co), on 14 Dec 2027.\n")

	r.now = time.Date(2028, 12, 20, 9, 0, 0, 0, time.UTC)
	mkWant(t, r.shows(), "  - Your main key ends soon, on 2 Jan 2029.\n", "  - The list of your root keys ended on 14 Dec 2027.\n")
	mkWant(t, r.shows("keys"), "    The list of these root keys. It ended on 14 Dec 2027.\n")

	// a ceremony that stopped and was not closed: the folder of its closing record, the newest one, is taken away
	r.now = companytest.Born.AddDate(0, 0, 3)
	gpg.StoppedBind("B", "authenticate", "day-a-login", severaltest.Card{Name: "day-a", Serial: ovDay}, severaltest.Born.Add(3*time.Hour))
	folders, err := os.ReadDir(filepath.Join(gpg.Dir, "history"))
	r.ok(err)
	r.ok(os.RemoveAll(filepath.Join(gpg.Dir, "history", folders[len(folders)-1].Name())))
	mkWant(t, r.shows(), "  - A step stopped before its end, and it has to be closed before the next one.\n    Next: ritueel --dir "+gpg.Dir+" close ")

	// a record that was changed: nothing of the keys is shown as true
	r.ok(os.WriteFile(filepath.Join(gpg.Dir, "history", folders[0].Name(), "record.json"), []byte("{}"), 0o600))
	mkWant(t, r.shows(), "  - The records of this folder do not hold, so nothing of its keys is shown.\n    Next: ritueel --dir "+gpg.Dir+" check history\n")
	out := r.shows("keys")
	mkWant(t, out, "    Nothing of its keys can be shown. ritueel alone says why.\n")
	ovLacks(t, out, gpg.Fingerprint("B"))
}

// A plan that has not begun, one whose cards are all done, and one whose folder is not there: what is done comes from the
// bundle and never from the plan (record 0028, rule 3).
func TestWhatIsDoneOfAPlanIsReadFromTheBundle(t *testing.T) {
	r := ovNew(t)
	empty, gpg := filepath.Join(t.TempDir(), "new-keys"), ovGPG(t, "gpg")
	gpg.BindCard("B", "sign", "day-b-sign", severaltest.Card{Name: "day-b", Serial: "4242"}, true, severaltest.Born.Add(2*time.Hour))
	r.put(filepath.Join(empty, "ritueel.yaml"), ovPersonal)
	r.dayCard(gpg.Dir, "day-a", ovDay)
	r.dayCard(gpg.Dir, "day-b", "4242")
	r.save(func(l *owners.List) {
		r.add(l, "New", empty)
		r.add(l, "All done", gpg.Dir)
		r.add(l, "Elsewhere")
		r.ok(l.SetCard(ovDay, "day-a", ""))
		r.ok(l.SetCard("4242", "day-b", ""))
	})
	r.plan("New", "new-keys")
	r.plan("All done", "gpg")
	r.plan("Elsewhere", "gone")
	mkWant(t, r.shows(),
		"\nNew\n  - Your plan has not begun: Make my GPG key. The first card is root-a.\n    Next: ritueel --dir "+empty+" apply --plan-only\n",
		"\nAll done\n  - Every card of your plan is done: Make my GPG key.\n",
		"\nElsewhere\n  - Your plan is not finished: Make my GPG key.\n")
}

func TestAPlanThatCannotBeReadIsSaid(t *testing.T) {
	r, _, _ := ovBoth(t)
	l, err := r.store.Read()
	r.ok(err)
	r.put(filepath.Join(r.store.OwnerPath(*l.Owner("Eve Example")), "plan.json"), "{")
	mkWant(t, r.shows(), "The file of a plan that you did not finish cannot be read: ", "Your keys do not depend on it.\n")
	if o := r.object(); !slices.Equal(o.Warnings, []string{"plan-unreadable"}) || (*o.Owners)[0].Plan != nil {
		t.Errorf("%+v", o)
	}
}

// With the usual umask 002 the folder of an owner can be writable by a group. Without a plan in it there is no plan.
func TestNoPlanIsNoPlanInAFolderThatAGroupCanWrite(t *testing.T) {
	r, _, _ := ovBoth(t)
	l, err := r.store.Read()
	r.ok(err)
	dir := r.store.OwnerPath(*l.Owner("Eve Example"))
	r.ok(os.MkdirAll(dir, 0o700))
	r.ok(os.Chmod(dir, 0o775))
	ovLacks(t, r.shows(), "of a plan", "Your plan")
	if o := r.object(); len(o.Warnings) != 0 {
		t.Errorf("the warnings are %q", o.Warnings)
	}
}

// What cannot be looked at in the default place is named with its fault, and the rest is shown (docs/reference/cli.md).
func TestWhatCannotBeLookedAtInTheDefaultPlaceIsLeftOut(t *testing.T) {
	for _, link := range []string{".local", ".local/share"} {
		t.Run(link, func(t *testing.T) {
			r := ovNew(t)
			away := t.TempDir()
			r.ok(os.MkdirAll(filepath.Join(away, "share", "ritueel"), 0o700))
			r.ok(os.MkdirAll(filepath.Dir(filepath.Join(r.home, link)), 0o700))
			r.ok(os.Symlink(away, filepath.Join(r.home, link)))
			for _, words := range ovWords {
				mkWant(t, r.shows(words...), "Something in "+r.store.DataPath()+" is not shown: ")
				if o := r.object(words...); !slices.Equal(o.Warnings, []string{"folder-left-out"}) {
					t.Errorf("%q: the warnings are %q", words, o.Warnings)
				}
			}
		})
	}
	t.Run("a folder of an owner", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("the root user reads every folder")
		}
		r := ovNew(t)
		gpg := ovGPG(t, "gpg")
		at := filepath.Join(r.store.DataPath(), "eve-example", "gpg")
		r.ok(os.MkdirAll(filepath.Dir(at), 0o700))
		r.ok(os.Rename(gpg.Dir, at))
		closed := filepath.Join(r.store.DataPath(), "closed")
		r.ok(os.Mkdir(closed, 0o700))
		r.ok(os.Chmod(closed, 0))
		t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
		for _, words := range ovWords {
			mkWant(t, r.shows(words...), "Something in "+closed+" is not shown: ")
			if o := r.object(words...); !slices.Contains(o.Warnings, "folder-left-out") {
				t.Errorf("%q: the warnings are %q", words, o.Warnings)
			}
		}
		mkWant(t, r.shows("keys"), "\nEve Example\n  GPG key, in the folder "+at+"\n")
	})
}

// The list is a pointer and no proof: a card that only the list names does not make a step of a plan done.
func TestANameFromTheListMakesNoStepDone(t *testing.T) {
	r := ovNew(t)
	gpg := ovGPG(t, "gpg")
	r.ok(os.Remove(filepath.Join(gpg.Dir, "want", "cards", "root-a.yaml")))
	r.save(func(l *owners.List) {
		r.add(l, "Eve Example", gpg.Dir)
		r.ok(l.SetCard(severaltest.Serial, "day-b", ""))
	})
	r.plan("Eve Example", "gpg")
	mkWant(t, r.shows("cards"), "  day-b\n")
	p := (*r.object().Owners)[0].Plan
	if p == nil || slices.Contains(p.Done, "day-b") || p.Next == "" {
		t.Errorf("the plan is %+v", p)
	}
}

// Rule 9 of record 0020: --dir, then the bundle in which the person stands, then the list.
func TestWhichFolderTheWordsLookAt(t *testing.T) {
	r, gpg, co := ovBoth(t)
	listed := ovTree(t, r.home)

	out := r.shows("--dir", co, "keys")
	mkWant(t, out, "\nExample Co\n  Certificate root")
	ovLacks(t, out, "Eve Example", "This is only the folder")
	mkWant(t, r.shows("--dir", co), "  ritueel --dir "+co+" keys\n")
	if o := r.object("--dir", co); o.Files != nil || len(*o.Owners) != 1 {
		t.Errorf("with --dir: %+v", o)
	}

	t.Chdir(gpg.Dir)
	for _, words := range ovWords {
		out = r.shows(words...)
		mkWant(t, out, "This is only the folder in which you are. In another folder, ritueel shows all your keys.\n")
		ovLacks(t, out, "Example Co", gpg.Dir)
	}
	mkWant(t, r.shows(), "    Next: ritueel apply --plan-only\n")
	mkWant(t, r.shows("--dir", co, "keys"), "Example Co") // --dir wins

	// neither way needs a list, or a home folder that is known
	home := r.home
	r.home = ""
	mkWant(t, r.shows("keys"), "Main key, on the root card root-a.")
	t.Chdir(t.TempDir())
	// its name is in the list only
	out = r.shows("--dir", gpg.Dir, "cards")
	mkWant(t, out, "  Card without a name\n    Its serial number is shown by the same command with --output json.\n    Keys to sign.\n")
	ovLacks(t, out, ovDay)
	mkWant(t, r.shows("--dir", gpg.Dir, "keys"), "    Keys to sign, on the card without a name.\n")
	if ovTree(t, home) != listed {
		t.Error("the list was changed")
	}
}

func TestAFolderOfDirThatCannotBeReadIsAFault(t *testing.T) {
	r, _, _ := ovBoth(t)
	gone := filepath.Join(t.TempDir(), "gone")
	for _, words := range ovWords {
		code, stdout, stderr := r.run(append([]string{"--dir", gone}, words...)...)
		if code != cli.ExitFailure || stdout != "" || !strings.Contains(stderr, gone) {
			t.Errorf("%q: (%d, %q, %q)", words, int(code), stdout, stderr)
		}
	}
}

func TestAFolderThatIsNotThereStaysInTheList(t *testing.T) {
	r, gpg, co := ovBoth(t)
	r.ok(os.Rename(co, co+"-away"))
	before := ovTree(t, r.home)
	says := "The folder " + co + " is not there. It stays in the list. If it is on a disk or a stick, connect that first.\n"
	for _, words := range ovWords[:3] {
		mkWant(t, r.shows(words...), says)
	}
	mkWant(t, r.shows("files"), "  Example Co: folder "+co+" (it is not there)\n")
	mkWant(t, r.shows("keys"), "Main key, on the root card root-a.", gpg.Dir) // the other owner is still shown
	o := r.object()
	if !slices.Equal(o.Warnings, []string{"folder-missing"}) || (*o.Owners)[1].Bundles[0].State != "missing" {
		t.Errorf("%+v", o)
	}
	if ovTree(t, r.home) != before {
		t.Error("the list was changed")
	}
}

func TestFoldersWithoutKeysAndFoldersThatCannotBeRead(t *testing.T) {
	r := ovNew(t)
	bare, broken := t.TempDir(), t.TempDir()
	r.put(filepath.Join(broken, "ritueel.yaml"), ovPersonal)
	r.put(filepath.Join(broken, "history"), "a file in the place of the folder")
	r.save(func(l *owners.List) {
		r.add(l, "Bare", bare)
		r.add(l, "Nobody")
		r.add(l, "Broken", broken)
	})
	out := r.shows()
	mkWant(t, out, "\nBare\n  - The folder "+bare+" holds no keys of ritueel.\n", "\nNobody\n  - No folder of keys is in the list for this owner.\n", "\nBroken\n  - ")
	ovLacks(t, out, "Your keys are in order")
	mkWant(t, r.shows("keys"), "  No folder of keys is in the list for this owner.\n")
	if o := r.object("files"); !slices.Equal(o.Warnings, []string{"folder-no-keys", "folder-unreadable"}) {
		t.Errorf("the warnings are %q", o.Warnings)
	}
	if code, _, stderr := r.run("--dir", bare); code != cli.ExitFailure || !strings.Contains(stderr, "it is not a bundle") {
		t.Errorf("--dir with a folder that is no bundle: (%d, %q)", int(code), stderr)
	}
}

// Without a list, or with one that cannot be used, the words show what they find in the default place, say so, and write
// nothing: the damaged file stays as it is (record 0020, rule 12, and record 0022, rule 2).
func TestAListThatCannotBeUsed(t *testing.T) {
	for name, tc := range map[string]struct{ list, state, warning, says string }{
		"missing": {"", "missing", "list-missing", "The list of your owners is not there. This is what ritueel found in "},
		"damaged": {`{"version":1,"owners":[`, "damaged", "list-damaged", " cannot be used: "},
		"newer":   {`{"version":2}`, "newer", "list-newer", " cannot be used: "},
	} {
		t.Run(name, func(t *testing.T) {
			r := ovNew(t)
			gpg := ovGPG(t, "gpg")
			at := filepath.Join(r.store.DataPath(), "eve-example", "gpg")
			r.ok(os.MkdirAll(filepath.Dir(at), 0o700))
			r.ok(os.Rename(gpg.Dir, at))
			if tc.list != "" {
				r.put(r.store.ListPath(), tc.list)
			}
			before := ovTree(t, r.home)
			for _, words := range ovWords {
				shown := r.shows(words...)
				mkWant(t, shown, tc.says, "Keys in another place are not shown: name their folder with --dir.\n")
				// a list that is built again has no marks; the one of a later version stays as it is
				if gone := strings.Contains(shown, "\nIf you marked a card “Never empty this card”, ritueel does not know that now. Set the mark again after the list is built again.\n"); gone != (name != "newer") {
					t.Errorf("%q: the marks are said to be gone: %v: %s", words, gone, shown)
				}
				if o := r.object(words...); !slices.Equal(o.Warnings, []string{tc.warning}) || o.Files.ListState != tc.state {
					t.Errorf("%q: %+v", words, o)
				}
			}
			mkWant(t, r.shows("keys"), "\nEve Example\n  GPG key, in the folder "+at+"\n    Old GPG key", "    Main key, on the root card root-a.")
			if ovTree(t, r.home) != before {
				t.Error("a word that only reads changed a file")
			}
		})
	}
}

// A link in the place of the list, or of a folder on the way to it, is not followed.
func TestALinkInThePlaceOfTheListIsNotFollowed(t *testing.T) {
	for name, link := range map[string]string{"the list": ".config/ritueel/list.json", "its folder": ".config/ritueel"} {
		t.Run(name, func(t *testing.T) {
			r, other := ovNew(t), ovNew(t)
			other.save(func(l *owners.List) { r.add(l, "Mallory") })
			at := filepath.Join(r.home, link)
			r.ok(os.MkdirAll(filepath.Dir(at), 0o700))
			r.ok(os.Symlink(filepath.Join(other.home, link), at))
			for _, words := range ovWords {
				_, stdout, stderr := r.run(words...)
				ovLacks(t, stdout+stderr, "Mallory")
				mkWant(t, stdout+stderr, "ritueel")
			}
		})
	}
}

func TestAHomeFolderThatIsNotThereOrNotKnown(t *testing.T) {
	r := ovNew(t)
	r.home = filepath.Join(r.home, "gone")
	for _, words := range ovWords {
		code, stdout, stderr := r.run(words...)
		if code != cli.ExitFailure || stdout != "" || !strings.Contains(stderr, r.home) {
			t.Errorf("%q without the folder: (%d, %q, %q)", words, int(code), stdout, stderr)
		}
	}
	if _, err := os.Lstat(r.home); err == nil {
		t.Error("a home folder was made")
	}
	r.home = ""
	for _, words := range ovWords {
		code, stdout, stderr := r.run(words...)
		if code != cli.ExitUsage || stdout != "" || !strings.Contains(stderr, "give a folder with --dir DIR") {
			t.Errorf("%q without a known home folder: (%d, %q, %q)", words, int(code), stdout, stderr)
		}
	}
}

// A name beyond printable ASCII is written with escapes, as in every text of ritueel, and as it is in the object. A command
// can be pasted into a shell, and nothing raw reaches the terminal.
func TestStrangeNamesOfOwnersAndFolders(t *testing.T) {
	r := ovNew(t)
	gpg := ovGPG(t, "it's $HOME; my keys")
	const name = `Žofie "Zo" O'Neil & $(id)`
	r.save(func(l *owners.List) { r.add(l, name, gpg.Dir) })
	mkWant(t, r.shows(), "    Next: ritueel --dir '"+filepath.Dir(gpg.Dir)+`/it'\''s $HOME; my keys' apply --plan-only`+"\n")
	mkWant(t, r.shows("--dir", gpg.Dir), "    Next: ritueel --dir '"+filepath.Dir(gpg.Dir)+`/it'\''s $HOME; my keys' apply --plan-only`+"\n")
	for _, words := range ovWords {
		o := r.object(words...)
		if o.Owners == nil {
			continue // cards names the owners only when there are several
		}
		mkWant(t, r.shows(words...), `\u017dofie "Zo" O'Neil & $(id)`)
		if got := (*o.Owners)[0].Name; got != name {
			t.Errorf("%q: the name is %q", words, got)
		}
	}
	// the list takes no folder with a control character in its name, and --dir takes every folder
	raw := gpg.Dir + "\t\x1b[31m"
	r.ok(os.Rename(gpg.Dir, raw))
	for _, words := range ovWords {
		ovLacks(t, r.shows(append([]string{"--dir", raw}, words...)...), "\x1b", "\t")
	}
	mkWant(t, r.shows("--dir", raw), `; my keys\x09\x1b[31m' apply --plan-only`+"\n")
}

func TestAGoalThatIsNotBuiltSaysSo(t *testing.T) {
	r := ovNew(t)
	for typed, want := range map[string]string{
		"keys make":           "keys make needs a second word",
		"keys sign":           "keys sign needs a second word",
		"keys replace x":      "keys replace takes no argument",
		"cards name day-a":    "cards name is not built",
		"practise anything":   "practise takes no argument",
		"practice":            "practice is not built",
		"keys colour":         `keys: unknown command "colour"`,
		"cards \x1b[31m":      `cards: unknown command "\x1b[31m"`,
		"files anything else": `files: unknown command "anything"`,
		"keyz":                `unknown command "keyz"`,
		"practised":           `unknown command "practised"`,
		"keys end x":          "keys end takes no argument",
		// with the flags of the goal, which no word declares
		"keys make --place=cards": "-place",
		"keys end --x":            "-x",
		"cards lost --reason x":   "-reason",
		"practise --cards 2":      "-cards",
		// a wrong flag of a word that is built is still said as that
		"keys --place cards":  "-place",
		"cards --colour":      "-colour",
		"apply --nope":        "-nope",
		"--nope keys end":     "-nope",
		"status --place file": "-place",
	} {
		code, stdout, stderr := r.run(strings.Split(typed, " ")...)
		if code != cli.ExitUsage || stdout != "" || !strings.Contains(stderr, want) {
			t.Errorf("%q: (%d, %q, %q), want exit code 2 and %q", typed, int(code), stdout, stderr, want)
		}
	}
	// what is not built stands in no help
	for _, args := range [][]string{{"--help"}, {"keys", "--help"}, {"cards", "--help"}} {
		ovLacks(t, r.shows(args...), "make gpg", "calendar")
	}
	mkWant(t, r.shows("--help"), "keys ", "cards ", "files ", "Without a command it shows what is left to do.")
}

// The list of goals says which command is built, and the app and the guides show that. The command line must say the same.
// A flag that no word has stops a command that is built before it does anything.
func TestAGoalSaysWhetherItsCommandIsBuilt(t *testing.T) {
	r := ovNew(t)
	for _, g := range guide.Goals() {
		words := strings.Fields(g.Command)[1:]
		code, _, stderr := r.run(append(words, "--no-such-flag")...)
		if code != cli.ExitUsage {
			t.Errorf("%s: exit %d, %q", g.Command, int(code), stderr)
		}
		if built := !strings.Contains(stderr, g.Command+" is not built"); built != g.CommandBuilt {
			t.Errorf("%s: command_built is %v, and the command line says %q", g.ID, g.CommandBuilt, stderr)
		}
	}
}
