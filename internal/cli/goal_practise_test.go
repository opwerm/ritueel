//go:build linux

package cli

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

func TestPractiseAtATerminalKeepsAwayFromTheRealKeys(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	// practising looks at both parts of each card before it takes it
	day := mgSerials["day-a"]
	m.roots[day] = rootcardtest.New(t, rootcardtest.Options{Serial: day})
	m.spare = map[uint32]*crCard{}
	trusted := pinnedCertificates // that of the maker of the day-to-day card: a card that is made here pins its own
	defer func() { pinnedCertificates = trusted }()
	for _, name := range []string{"root-a", "root-b"} {
		serial := mgSerials[name]
		card := crNewCard(t, m.now, openpgpcardtest.Options{Serial: fmt.Sprint(serial), UserPIN: "123456", AdminPIN: stFactory})
		card.number = int64(serial)
		m.spare[serial] = card
	}
	pinnedCertificates = trusted
	p := &mgPerson{t: t, m: m, say: func(news string) (string, bool) {
		return "1", strings.HasSuffix(strings.TrimRight(news, "\n"), "Type a number from 1 to 2 and press Enter.")
	}}
	term := &mgTerm{p: p}
	r := mgRun(t, m, p, term, []string{"practise"})
	t.Logf("standard error:\n%s\nstandard output:\n%s", r.stderr, r.stdout)
	if r.code != ExitOK {
		t.Fatalf("(%d)", int(r.code))
	}
	mgNoSecret(t, r, term)
	for _, words := range []string{"What do you want to practise?", "Your practice is done.", "ykman openpgp reset", "ykman piv reset"} {
		if !strings.Contains(r.stderr, words) {
			t.Errorf("the person does not read %q", words)
		}
	}
	if strings.Contains(r.stdout, "Same as") {
		t.Error("practising names commands that do the same with the real keys")
	}
	if real := m.bundle(); filepath.Base(real) != "no-bundle" {
		t.Errorf("practising made keys beside the real ones: %s", real)
	}
	if list, err := m.store().Read(); !errors.Is(err, owners.ErrMissing) {
		t.Errorf("practising wrote the list of the real keys: %+v, %v", list, err)
	}
	found, err := filepath.Glob(filepath.Join(m.store().DataPath()+"-practise", "*", "*"))
	if err != nil || len(found) == 0 {
		t.Errorf("the practice made no folder of its own: %q, %v", found, err)
	}
}
