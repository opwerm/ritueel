//go:build linux || darwin

package owners_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/owners"
)

func gpgPlan() *owners.Plan {
	return &owners.Plan{
		AgreedAt: time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC),
		Bundle:   "gpg",
		Answers: guide.Answers{
			Goal: guide.GoalMakeGPG, Key: guide.KeyGPG, Place: guide.PlaceCards, Below: guide.PlaceCards, OldKey: true, DailyCards: 2,
			Names: guide.Names{Root: []string{"root-a", "root-b"}, Daily: []string{"day-a", "day-b"}},
		},
	}
}

func TestAPlanIsKeptReadAndDropped(t *testing.T) {
	s, _ := newStore(t)
	o := owners.Owner{Name: "Ada Example", Folder: "ada-example"}
	if _, err := s.ReadPlan(o); !errors.Is(err, owners.ErrMissing) {
		t.Fatalf("no plan: %v", err)
	}
	p := gpgPlan()
	if err := s.DropPlan(o, p); err == nil {
		t.Error("a plan that was never written was dropped")
	}
	ok(t, s.SavePlan(o, p))
	path := filepath.Join(s.OwnerPath(o), "plan.json")
	if got := text(t, path); !strings.HasPrefix(got, `{"agreed_at":"2026-12-30T10:00:00Z","answers":{`) {
		t.Errorf("%s", got)
	}
	got, err := s.ReadPlan(o)
	ok(t, err)
	if !reflect.DeepEqual(got, p) {
		t.Errorf("read %+v, wrote %+v", got, p)
	}
	if want := []string{"root-a", "root-b", "day-a", "day-b"}; !reflect.DeepEqual(got.Cards(), want) {
		t.Errorf("cards %q", got.Cards())
	}
	if err := s.SavePlan(o, gpgPlan()); !errors.Is(err, owners.ErrChanged) {
		t.Errorf("another plan over this one: %v, want ErrChanged", err)
	}
	ok(t, s.DropPlan(o, got))
	if _, err := s.ReadPlan(o); !errors.Is(err, owners.ErrMissing) {
		t.Errorf("after it was dropped: %v", err)
	}
	if err := s.DropPlan(o, p); !errors.Is(err, owners.ErrChanged) {
		t.Errorf("dropped twice: %v, want ErrChanged", err)
	}
}

// With the usual umask 002 a folder can be writable by a group. That says nothing about a plan that is not there, and a
// plan that is there in such a folder is not read.
func TestNoPlanFileIsNoPlanWhateverTheModeOfTheFolder(t *testing.T) {
	s, _ := newStore(t)
	o := owners.Owner{Name: "Ada", Folder: "ada"}
	ok(t, os.MkdirAll(s.OwnerPath(o), 0o700))
	for _, dir := range []string{s.DataPath(), s.OwnerPath(o)} {
		ok(t, os.Chmod(dir, 0o775))
		if _, err := s.ReadPlan(o); !errors.Is(err, owners.ErrMissing) {
			t.Errorf("no plan, %s open: %v, want ErrMissing", dir, err)
		}
		ok(t, os.Chmod(dir, 0o700))
	}
	ok(t, s.SavePlan(o, gpgPlan()))
	ok(t, os.Chmod(s.OwnerPath(o), 0o775))
	var damaged *owners.Damaged
	if _, err := s.ReadPlan(o); !errors.As(err, &damaged) || !strings.Contains(err.Error(), "chmod go-w '"+s.OwnerPath(o)+"'") {
		t.Errorf("a plan in a folder that a group can write: %v", err)
	}
}

// The folder of ritueel above the folder of an owner is ritueel's own too. The folders above it are not judged.
func TestTheFolderOfRitueelAboveAnOwnerIsChecked(t *testing.T) {
	s, home := newStore(t)
	o := owners.Owner{Name: "Ada", Folder: "ada"}
	p := gpgPlan()
	ok(t, s.SavePlan(o, p))
	for _, above := range []string{".local", ".local/share"} {
		ok(t, os.Chmod(filepath.Join(home, above), 0o775))
	}
	_, err := s.ReadPlan(o)
	ok(t, err)
	ok(t, os.Chmod(s.DataPath(), 0o775))
	says := "others can write into the folder "
	for what, run := range map[string]func() error{
		"read":  func() error { _, err := s.ReadPlan(o); return err },
		"write": func() error { return s.SavePlan(o, p) },
		"drop":  func() error { return s.DropPlan(o, p) },
	} {
		var damaged *owners.Damaged
		if err := run(); !errors.As(err, &damaged) || !strings.Contains(err.Error(), says) || !strings.Contains(err.Error(), "chmod go-w '"+s.DataPath()+"'") {
			t.Errorf("%s: %v", what, err)
		}
	}
	info, err := os.Stat(s.DataPath())
	ok(t, err)
	if info.Mode().Perm() != 0o775 {
		t.Errorf("the mode of the folder was changed to %o", info.Mode().Perm())
	}
}

func TestWhatAPlanNeverHolds(t *testing.T) {
	s, _ := newStore(t)
	o := owners.Owner{Name: "Ada", Folder: "ada"}
	for what, change := range map[string]func(p *owners.Plan){
		"a serial as a name":          func(p *owners.Plan) { p.Answers.Names.Daily[0] = "1234567" },
		"a serial in a name":          func(p *owners.Plan) { p.Answers.Names.Root[1] = "card-1234567" },
		"a serial as the lost card":   func(p *owners.Plan) { p.Answers.Lost = "1234567" },
		"a serial as the folder":      func(p *owners.Plan) { p.Bundle = "1234567" },
		"a path as the folder":        func(p *owners.Plan) { p.Bundle = "/srv/keys" },
		"the folder above":            func(p *owners.Plan) { p.Bundle = ".." },
		"no folder":                   func(p *owners.Plan) { p.Bundle = "" },
		"a path in an answer":         func(p *owners.Plan) { p.Answers.Lost = "/media/stick" },
		"no time":                     func(p *owners.Plan) { p.AgreedAt = time.Time{} },
		"no goal":                     func(p *owners.Plan) { p.Answers.Goal = "" },
		"a number that nobody can do": func(p *owners.Plan) { p.Answers.DailyCards = 40 },
	} {
		p := gpgPlan()
		change(p)
		if err := s.SavePlan(o, p); err == nil {
			t.Errorf("%s was written", what)
		}
	}
	if err := s.SavePlan(owners.Owner{Name: "x", Folder: "../x"}, gpgPlan()); err == nil {
		t.Error("a plan was written outside the default place")
	}
	for _, line := range []string{"", "{}", `{"version":1}`,
		`{"version":1,"agreed_at":"2026-12-30T10:00:00Z","bundle":"gpg","serial":"1","answers":{"goal":"make-gpg","old_key":false,"daily_cards":0,"test":false,"names":{}}}`,
		`{"version":1,"agreed_at":"yesterday","bundle":"gpg","answers":{"goal":"make-gpg","old_key":false,"daily_cards":0,"test":false,"names":{}}}`} {
		put(t, filepath.Join(s.OwnerPath(o), "plan.json"), line)
		var damaged *owners.Damaged
		if _, err := s.ReadPlan(o); !errors.As(err, &damaged) {
			t.Errorf("%s: %v", line, err)
		}
	}
	put(t, filepath.Join(s.OwnerPath(o), "plan.json"), `{"version":9}`)
	if _, err := s.ReadPlan(o); !errors.Is(err, owners.ErrNewer) {
		t.Errorf("a later version: %v", err)
	}
}

// A plan keeps the name that sluis gives a request, which ends in digits of its digest, and no other name with a serial in it.
func TestAPlanKeepsANameOfSluis(t *testing.T) {
	s, _ := newStore(t)
	o := owners.Owner{Name: "Ada", Folder: "ada"}
	for name, c := range map[string]struct {
		request guide.RequestID
		kept    bool
	}{
		"dev-node-a-123456ab":          {guide.RequestSluis, true},
		"node-31415926-123456ab":       {guide.RequestSluis, false},
		"dev-node-a-123456abc":         {guide.RequestSluis, false},
		"dev-node-a-1234567":           {guide.RequestSluis, false},
		"dev-node-a123456ab":           {guide.RequestSluis, false},
		"dev-node-a-123456ab-31415926": {guide.RequestSluis, false},
		"mesh-123456ab":                {guide.RequestOpenBao, false},
	} {
		p := &owners.Plan{
			AgreedAt: time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC), Bundle: "root",
			Answers: guide.Answers{Goal: guide.GoalSignIntermediate, Key: guide.KeyRoot, Place: guide.PlaceCards, Request: c.request, Service: name, Names: guide.Names{Root: []string{"root-a", "root-b"}}},
		}
		ok(t, os.RemoveAll(s.OwnerPath(o)))
		if err := s.SavePlan(o, p); (err == nil) != c.kept {
			t.Errorf("%s of %s: %v", name, c.request, err)
		}
	}
}
