package wanted_test

import (
	"testing"
	"time"

	"ritueel.id/ritueel/internal/wanted"
)

// The check without the days passes a key that has ended or that ends too far ahead, and refuses every other fault that CheckPersonal refuses.
func TestCheckPersonalFilesJudgesNoDayAndEverythingElse(t *testing.T) {
	s := mustPersonal(t)
	root := mustRoot(t, "openpgp", personalOpenPGP)
	roots := []*wanted.Root{root}
	deleg, err := wanted.ParseDelegation("daily", []byte(personalSign), s)
	if err != nil {
		t.Fatal(err)
	}
	delegations := []*wanted.Delegation{deleg}
	cards := []*wanted.Card{mustCard(t, "day-ana", personalCard)}
	end := root.Keys()[0].ValidUntil.Time()
	for name, now := range map[string]time.Time{"it has ended": end, "it ends too far ahead": end.AddDate(-4, 0, 0)} {
		if err := wanted.CheckPersonal(s, roots, delegations, cards, nil, now); err == nil {
			t.Errorf("%s: CheckPersonal takes it", name)
		}
	}
	if err := wanted.CheckPersonalFiles(s, roots, delegations, cards, nil); err != nil {
		t.Errorf("the files: %v", err)
	}
	for name, err := range map[string]error{
		"nil settings":     wanted.CheckPersonalFiles(nil, roots, delegations, cards, nil),
		"no root":          wanted.CheckPersonalFiles(s, nil, delegations, cards, nil),
		"a nil root":       wanted.CheckPersonalFiles(s, []*wanted.Root{nil}, delegations, cards, nil),
		"no card file":     wanted.CheckPersonalFiles(s, roots, delegations, nil, nil),
		"a delegation two": wanted.CheckPersonalFiles(s, roots, []*wanted.Delegation{deleg, deleg}, cards, nil),
		"zero user IDs":    wanted.CheckPersonalFiles(s, roots, delegations, cards, &wanted.UserIDs{}),
	} {
		if err == nil {
			t.Errorf("%s: the files are taken", name)
		}
	}
}
