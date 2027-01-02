//go:build linux

package appcmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/places"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

func newKeeper(t *testing.T, home string) *keeper {
	t.Helper()
	store, err := owners.New(home)
	if err != nil {
		t.Fatal(err)
	}
	return &keeper{store: store, now: time.Now, fault: func(err error) { t.Log(err) }}
}

func read(t *testing.T, k *keeper) app.Book {
	t.Helper()
	b, err := k.Read()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTheKeeperKeepsOwnersCardsAndThePlan(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	k := newKeeper(t, home)
	if b := read(t, k); len(b.Owners)+len(b.Cards) != 0 || b.Plan != nil {
		t.Fatalf("a new computer has %+v", b)
	}
	dir, err := k.NewBundle("Quokka Tester (TEST ONLY)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the folder of the bundle is there already: %v", err)
	}
	if info, err := os.Stat(filepath.Dir(dir)); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("the folder above it: %v %v", info, err)
	}
	other, err := k.NewBundle("Quokka Tester (TEST ONLY)")
	if err != nil || other == dir {
		t.Fatalf("a second bundle: %q %v", other, err)
	}
	for _, c := range []app.KnownCard{
		{Serial: 20000101, Name: "root-a", Colour: "blue", Role: app.RoleRoot},
		{Serial: 20000303, Name: "day-a", Colour: "rose", Role: app.RoleDay},
		{Serial: 20000909, Name: "root-a", Colour: "blue", Role: app.RoleRoot}, // another card takes the name
	} {
		if err := k.KeepCard(c); err != nil {
			t.Fatal(err)
		}
	}
	plan := app.Plan{Goal: "first-gpg", Owner: "Quokka Tester (TEST ONLY)", Dir: dir, AgreedAt: time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC),
		Roots: []string{"root-a", "root-b"}, Days: []string{"day-a"}}
	if err := k.KeepPlan(plan); err != nil {
		t.Fatal(err)
	}
	if err := k.KeepPlan(plan); err != nil {
		t.Fatalf("the plan is kept again: %v", err)
	}

	next := newKeeper(t, home)
	b := read(t, next)
	if len(b.Owners) != 1 || !slices.Equal(b.Owners[0].Bundles, []string{dir, other}) {
		t.Errorf("owners %+v", b.Owners)
	}
	want := []app.KnownCard{
		{Serial: 20000303, Name: "day-a", Colour: "rose", Role: app.RoleDay},
		{Serial: 20000909, Name: "root-a", Colour: "blue", Role: app.RoleRoot},
	}
	if !slices.Equal(b.Cards, want) {
		t.Errorf("cards %+v", b.Cards)
	}
	if b.Plan == nil || b.Plan.Dir != dir || b.Plan.Goal != "first-gpg" || !slices.Equal(b.Plan.Roots, plan.Roots) ||
		!slices.Equal(b.Plan.Days, plan.Days) || !b.Plan.AgreedAt.Equal(plan.AgreedAt) {
		t.Fatalf("plan %+v", b.Plan)
	}
	if err := next.DropPlan(); err != nil {
		t.Fatal(err)
	}
	if b := read(t, next); b.Plan != nil {
		t.Errorf("the plan is still there: %+v", b.Plan)
	}
}

// How a card looks is on the card, so it stays when a new practice forgets the names of the cards.
func TestTheKeeperKeepsHowACardLooks(t *testing.T) {
	t.Parallel()
	k := newKeeper(t, t.TempDir())
	if err := k.KeepLook(20000101, app.Look{Name: "Red"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []app.KnownCard{
		{Serial: 20000101, Name: "root-a", Colour: "blue", Role: app.RoleRoot},
		{Serial: 20000303, Name: "day-a", Colour: "rose", Role: app.RoleDay},
	} {
		if err := k.KeepCard(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := k.ForgetCards(); err != nil {
		t.Fatal(err)
	}
	b := read(t, k)
	if len(b.Cards) != 0 || len(b.Looks) != 1 || b.Looks[20000101] != (app.Look{Name: "Red"}) {
		t.Errorf("cards %+v, looks %+v", b.Cards, b.Looks)
	}
}

// The mark "Never empty this card" reaches the app by the serial number, and no writer of the app takes it away.
func TestTheKeeperLeavesTheMarkOfACard(t *testing.T) {
	t.Parallel()
	k := newKeeper(t, t.TempDir())
	for _, serial := range []string{"20000101", "20000202"} { // the second one never gets a name
		if err := k.store.MarkNeverEmpty(serial); err != nil {
			t.Fatal(err)
		}
	}
	marks := func(what string) {
		t.Helper()
		b := read(t, k)
		if !reflect.DeepEqual(b.NeverEmpty, map[openpgpapp.Serial]bool{20000101: true, 20000202: true}) || b.BuiltAgain {
			t.Errorf("%s: %+v", what, b)
		}
	}
	marks("after the marks")
	for what, write := range map[string]func() error{
		"a name": func() error {
			return k.KeepCard(app.KnownCard{Serial: 20000101, Name: "root-a", Colour: "blue", Role: app.RoleRoot})
		},
		"the name moved": func() error {
			return k.KeepCard(app.KnownCard{Serial: 20000303, Name: "root-a", Colour: "blue", Role: app.RoleRoot})
		},
		"a look":            func() error { return k.KeepLook(20000101, app.Look{Name: "Red"}) },
		"no look":           func() error { return k.KeepLook(20000101, app.Look{}) },
		"the name is taken": func() error { return k.ForgetCard(20000101) },
		"every name":        k.ForgetCards,
	} {
		if err := write(); err != nil {
			t.Fatal(err)
		}
		marks(what)
	}
}

// A list that was built again has lost its marks, and the person hears it once, with what to do. Who never had a list hears
// nothing, and practising has a list of its own without marks.
func TestAListThatWasBuiltAgainSaysThatTheMarksAreGone(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		list     string
		owner    bool
		practice bool
		says     bool
	}{
		"damaged":                {list: "{", says: true},
		"not there":              {owner: true, says: true},
		"never there":            {},
		"good":                   {list: `{"cards":[{"never_empty":true,"serial":"20000101"}],"owners":[],"version":1}`},
		"damaged, for practice":  {list: "{", practice: true},
		"a mark that is no mark": {list: `{"cards":[{"never_empty":false,"serial":"20000101"}],"owners":[],"version":1}`, says: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			k := newKeeper(t, t.TempDir())
			if tc.practice {
				practice, err := owners.OpenPractice(t.TempDir(), "")
				if err != nil {
					t.Fatal(err)
				}
				k.store, k.practice = practice, true
			}
			var said []string
			k.fault = func(err error) { said = append(said, faultLine(err)) }
			if tc.owner {
				bundle := filepath.Join(k.store.DataPath(), "ada", "gpg")
				if err := os.MkdirAll(bundle, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(bundle, "ritueel.yaml"), []byte("version: 1\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.list != "" {
				if err := os.MkdirAll(filepath.Dir(k.store.ListPath()), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(k.store.ListPath(), []byte(tc.list), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				if b := read(t, k); b.BuiltAgain != tc.says {
					t.Errorf("the book says %v", b.BuiltAgain)
				}
			}
			// also after the new list was written
			if err := k.KeepLook(20000202, app.Look{Name: "Red"}); err != nil {
				t.Fatal(err)
			}
			if b := read(t, k); b.BuiltAgain != tc.says {
				t.Errorf("the book says %v after a write", b.BuiltAgain)
			}
			var want []string
			if tc.says {
				want = []string{"the list of your owners was not there or damaged, so ritueel built it again from your folders. " +
					"If you marked a card “Never empty this card”, that mark is gone: set it again"}
			}
			if !slices.Equal(said, want) {
				t.Errorf("said %q", said)
			}
		})
	}
}

func TestTheKeeperKeepsThePlanOfACertificateRoot(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	k := newKeeper(t, home)
	dir, err := k.NewBundle("Quokka Lab Root")
	if err != nil {
		t.Fatal(err)
	}
	plan := app.Plan{Goal: "first-root", Owner: "Quokka Lab Root", Dir: dir, AgreedAt: time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC),
		Roots: []string{"root-c", "root-d"}}
	if err := k.KeepPlan(plan); err != nil {
		t.Fatal(err)
	}
	next := newKeeper(t, home)
	b := read(t, next)
	if b.Plan == nil || b.Plan.Goal != "first-root" || b.Plan.Dir != dir || !slices.Equal(b.Plan.Roots, plan.Roots) || len(b.Plan.Days) != 0 {
		t.Fatalf("plan %+v", b.Plan)
	}
	if err := next.DropPlan(); err != nil {
		t.Fatal(err)
	}
}

// The plan of "sign an intermediate" keeps the program and the name of the service, to go on with.
func TestTheKeeperKeepsThePlanOfASignature(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	k := newKeeper(t, home)
	dir, err := k.NewBundle("Quokka Lab Root")
	if err != nil {
		t.Fatal(err)
	}
	plan := app.Plan{Goal: "sign-intermediate", Owner: "Quokka Lab Root", Dir: dir, AgreedAt: time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC),
		Roots: []string{"root-c", "root-d"}, Request: guide.RequestSluis, Service: "mesh"}
	if err := k.KeepPlan(plan); err != nil {
		t.Fatal(err)
	}
	next := newKeeper(t, home)
	b := read(t, next)
	if b.Plan == nil || b.Plan.Goal != plan.Goal || b.Plan.Request != plan.Request || b.Plan.Service != "mesh" || !slices.Equal(b.Plan.Roots, plan.Roots) {
		t.Fatalf("plan %+v", b.Plan)
	}
}

// The plans of the goals for keys that are there come back as they were kept.
func TestTheKeeperKeepsThePlansOfADayCard(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	k := newKeeper(t, home)
	dir, err := k.NewBundle("Quokka Tester (TEST ONLY)")
	if err != nil {
		t.Fatal(err)
	}
	roots := []string{"root-a", "root-b"}
	for _, plan := range []app.Plan{
		{Goal: "first-gpg", Roots: roots, Days: []string{"day-a"}},
		{Goal: "first-gpg", Roots: roots, Days: []string{"day-a"}, NoOldKey: true},
		{Goal: "add-card", Roots: roots, Days: []string{"day-b"}},
		{Goal: "lost-card", Roots: roots, Days: []string{"day-a"}},
		{Goal: "lost-card", Roots: roots, Days: []string{"day-a", "day-b"}},
		{Goal: "renew", Roots: roots},
		{Goal: "renew", Roots: []string{"root-b", "root-a"}, Root: true},
		// a lost root card: the published key, the standby, and a root key alone
		{Goal: "lost-root", Roots: []string{"root-a", "root-b", "root-c"}, Days: []string{"day-b"}},
		{Goal: "lost-root", Roots: []string{"root-b", "root-a", "root-c"}},
		{Goal: "lost-root", Roots: []string{"root-a", "root-b"}, Root: true},
	} {
		plan.Dir, plan.AgreedAt = dir, time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
		if err := k.KeepPlan(plan); err != nil {
			t.Fatalf("%+v: %v", plan, err)
		}
		got := read(t, newKeeper(t, home)).Plan
		if got == nil || got.Goal != plan.Goal || got.Dir != dir || !slices.Equal(got.Roots, plan.Roots) || !slices.Equal(got.Days, plan.Days) || got.NoOldKey != plan.NoOldKey || got.Root != plan.Root {
			t.Errorf("kept %+v, read %+v", plan, got)
		}
	}
}

func TestTheKeeperKeepsThePlanOfFoundKeys(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	k := newKeeper(t, home)
	dir, err := k.NewBundle("Quokka Tester (TEST ONLY)")
	if err != nil {
		t.Fatal(err)
	}
	fp := strings.Repeat("ab", 20)
	plan := app.Plan{Goal: "found-keys", Dir: dir, AgreedAt: time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC),
		FoundKeys: []owners.FoundKeys{{Label: "B", End: []owners.FoundEnd{{Fingerprint: fp, Reason: "superseded"}}, RootCard: "root-a"}}}
	if err := k.KeepPlan(plan); err != nil {
		t.Fatal(err)
	}
	next := newKeeper(t, home)
	got := read(t, next).Plan
	if got == nil || got.Goal != plan.Goal || got.Dir != dir || !reflect.DeepEqual(got.FoundKeys, plan.FoundKeys) {
		t.Fatalf("plan %+v", got)
	}
	if err := next.DropPlan(); err != nil {
		t.Fatal(err)
	}
}

func TestADamagedListIsKeptAndBuiltAgain(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	config := filepath.Join(home, ".config", "ritueel")
	if err := os.MkdirAll(config, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(config, "list.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	k := newKeeper(t, home)
	read(t, k)
	if err := k.KeepCard(app.KnownCard{Serial: 20000101, Name: "root-a", Colour: "blue", Role: app.RoleRoot}); err != nil {
		t.Fatal(err)
	}
	if kept, _ := filepath.Glob(filepath.Join(config, "list-damaged-*.json")); len(kept) != 1 {
		t.Errorf("the damaged file is kept: %q", kept)
	}
	if b := read(t, k); len(b.Cards) != 1 {
		t.Errorf("cards %+v", b.Cards)
	}
}

func TestAListOfALaterVersionIsLeftAlone(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	config := filepath.Join(home, ".config", "ritueel")
	if err := os.MkdirAll(config, 0o700); err != nil {
		t.Fatal(err)
	}
	later := []byte(`{"version":2}`)
	if err := os.WriteFile(filepath.Join(config, "list.json"), later, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newKeeper(t, home).Read(); !errors.Is(err, owners.ErrNewer) {
		t.Errorf("%v", err)
	}
}

func TestANameFromTheCardPageGivesNoRole(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	k := newKeeper(t, home)
	if err := k.NameCard(20000101, "travel"); err != nil {
		t.Fatal(err)
	}
	// a name that is taken, and a second name for the same card
	for serial, name := range map[openpgpapp.Serial]string{20000303: "travel", 20000101: "other"} {
		if err := k.NameCard(serial, name); !errors.Is(err, app.ErrNameTaken) {
			t.Errorf("%d %s: %v", serial, name, err)
		}
	}
	want := []app.KnownCard{{Serial: 20000101, Name: "travel", Role: app.RoleNew}}
	got := read(t, newKeeper(t, home)).Cards
	for i := range got {
		got[i].Colour = ""
	}
	if !slices.Equal(got, want) {
		t.Errorf("cards %+v", got)
	}
}

type oneDisk string

func (oneDisk) Path(string, []string) (string, bool, error) { return "", false, places.ErrGone }

func (d oneDisk) Places() ([]places.Place, error) {
	return []places.Place{{Kind: places.Stick, Name: "Stick", Path: string(d)}}, nil
}

func (d oneDisk) List(string, []string) (places.Listing, error) {
	entries, err := os.ReadDir(string(d))
	out := places.Listing{}
	for _, e := range entries {
		out.Entries = append(out.Entries, places.Entry{Name: e.Name(), Folder: e.IsDir()})
	}
	return out, err
}

func TestOnlyFilesWithASecretKeyAreOldKeys(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, data := range map[string]string{
		"a-armored.asc": "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\n",
		"b-binary.gpg":  "\x95\x01\x00",
		"c-new.pgp":     "\xc5\x10",
		"public.asc":    "-----BEGIN PGP PUBLIC KEY BLOCK-----\n",
		"public.gpg":    "\x99\x01\x00",
		"notes.txt":     "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\n",
		"empty.gpg":     "",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "b-binary.gpg"), filepath.Join(dir, "d-link.gpg")); err != nil {
		t.Fatal(err)
	}
	spots, err := finder{Disks: oneDisk(dir)}.OldKeys()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range spots {
		names = append(names, s.Name)
	}
	if want := []string{"a-armored.asc", "b-binary.gpg", "c-new.pgp"}; !slices.Equal(names, want) {
		t.Errorf("%q", names)
	}
}

func TestACardIsFoundByItsNumberAndNotByItsPort(t *testing.T) {
	t.Parallel()
	list := func() ([]string, error) { return []string{"1-1", "1-2", "1-3"}, nil }
	open := func(c usbreader.Choice) (string, error) {
		switch c.Port {
		case "1-1":
			return "", openpgpapp.ErrWrongSerial
		case "1-2":
			return "", usbreader.ErrBusy
		}
		return "the card at " + c.Port, nil
	}
	got, err := bySerial(context.Background(), 20000101, list, open)
	if err != nil || got != "the card at 1-3" {
		t.Errorf("%q %v", got, err)
	}
	two := func() ([]string, error) { return []string{"1-1", "1-2"}, nil }
	var held *ceremony.BackendError
	if _, err := bySerial(context.Background(), 20000101, two, open); !errors.As(err, &held) || !slices.Equal(held.Reasons, []string{"card-held"}) {
		t.Errorf("a card that another program holds: %v", err)
	}
	none := func() ([]string, error) { return []string{"1-1"}, nil }
	if _, err := bySerial(context.Background(), 20000101, none, open); !errors.Is(err, openpgpapp.ErrWrongSerial) {
		t.Errorf("no such card: %v", err)
	}
}
