package ceremony

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/wanted"
)

// With the standby that took over revoked too, the published key is a revoked one, and no plan binds a subkey with it.
func TestNoSubkeyIsBoundWhenTheStandbyThatTookOverIsRevoked(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	b.RevokeKey("B", openpgp.Compromised)
	b.RevokeKey("C", openpgp.Compromised)
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	st, err := personalstate.Read(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	_, err = bindingKey(&Found{Key: st}, severaltest.Born.AddDate(0, 1, 0))
	pbRefused(t, err, ReasonKeyRevoked, "the published key B is revoked")
}

// After a takeover the former key is still a main key of the set that close judges, and a folder under roots/ that no
// record lists is none.
func TestPublishedCloseJudgesASetAfterATakeover(t *testing.T) {
	w := pbNew(t, nil)
	w.b.RevokeKey("B", openpgp.Compromised)
	w.write("roots/D/root.json", "no root file")
	if err := os.Mkdir(filepath.Join(w.b.Dir, "roots", "E"), 0o755); err != nil {
		t.Fatal(err)
	}
	insp, err := inspect(context.Background(), w.fs)
	if err != nil {
		t.Fatal(err)
	}
	sets, err := os.ReadDir(filepath.Join(w.b.Dir, "trust"))
	if err != nil {
		t.Fatal(err)
	}
	var newest string
	var sequence int64
	for _, s := range sets {
		number, _, _ := strings.Cut(s.Name(), "-")
		n, err := strconv.ParseInt(number, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if n > sequence {
			newest, sequence = s.Name(), n
		}
	}
	refs, err := rootCloseSet(w.fs, "trust/"+newest, sequence, w.b.Fingerprint("C"), insp.State.Chain)
	if err != nil {
		t.Fatal(err)
	}
	former := w.b.Fingerprint("B")
	if !slices.ContainsFunc(refs, func(f files.FileRef) bool { return strings.Contains(f.Path, former) }) {
		t.Errorf("the set holds no file of the former key: %+v", refs)
	}
}

// Nothing is planned once no key is left: not a binding, not an encryption key and not a card set-up.
func TestFindRefusesOnceNoKeyIsLeft(t *testing.T) {
	w := pbNew(t, nil)
	w.dayCard("day-new", pbDaySerial)
	w.delegation("work", "day-new", true)
	w.b.RevokeKey("B", openpgp.Compromised)
	w.b.RevokeKey("C", openpgp.Compromised)
	for _, generation := range []int{0, 1} {
		w.root(generation)
		found, err := Find(context.Background(), FindInput{FS: w.fs, Now: func() time.Time { return w.now }})
		if err == nil {
			t.Errorf("encryption_generation %d: applies %v, leaves out %v", generation, found.Applies, found.LeavesOut)
			continue
		}
		pbRefused(t, err, ReasonKeyRevoked, "the published key B is revoked", "no card is written")
	}
}

// The cards of B's and of C's time are not offered to a set-up or a load, and are refused by name.
func TestTheWrittenCardsStayOldOnceNoKeyIsLeft(t *testing.T) {
	var (
		first = severaltest.Card{Name: "day-b", Serial: pbDaySerial}
		later = severaltest.Card{Name: "day-c", Serial: pbOtherSerial}
	)
	w := pbNew(t, nil)
	w.b.BindCard("B", "sign", "daily", first, false, pbNow)
	w.b.RevokeKey("B", openpgp.Compromised)
	w.b.BindCard("C", "sign", "daily-2", later, false, pbNow.Add(time.Hour))
	w.b.RevokeKey("C", openpgp.Compromised)
	st, err := personalstate.Read(context.Background(), w.fs)
	if err != nil {
		t.Fatal(err)
	}
	var cards []*wanted.Card
	for _, c := range []severaltest.Card{first, later} {
		card, err := wanted.ParseCard(c.Name, []byte("version: 1\nserial: \""+c.Serial+"\"\nkind: day-to-day\napplications: [openpgp]\n"))
		if err != nil {
			t.Fatal(err)
		}
		cards = append(cards, card)
	}
	if got := usableCards(cards, st); len(got) != 0 {
		t.Fatalf("%d cards are usable", len(got))
	}
	for _, card := range cards {
		pbRefused(t, refuseDayCard("the test", card, nil, nil, nil, st), ReasonOldCard, card.Name)
	}
}
