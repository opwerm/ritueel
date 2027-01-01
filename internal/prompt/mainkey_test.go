package prompt

import (
	"context"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/keystore/software"
)

// The question names the stored revocation, and not the key file, and says which passphrase it is.
func TestTheStoredRevocationPassphraseSaysWhatIsOpened(t *testing.T) {
	term := newPM(pmGood)
	got, err := pmSource(t, term).StoredRevocationPassphrase(context.Background(), software.Purpose{Role: software.KeyFile, Label: "A"}, "A")
	if err != nil || string(got) != pmGood {
		t.Fatalf("%q, %v", got, err)
	}
	asked := strings.Join(term.written(), "")
	if !strings.HasPrefix(asked, "The passphrase of the stored revocation of key A (it is not shown).\nIt is the passphrase that you chose for the key directory when you brought this key along: ") ||
		strings.Contains(asked, "key file") || strings.Contains(asked, pmGood) {
		t.Errorf("asked %q", asked)
	}
}

// The question for a change of the connected cards before a birth. The names have BirthCards.

func TestBirthCardsSaysWhatToPutInAndWhatToTakeOut(t *testing.T) {
	both := []BirthCard{{"root-a", "101"}, {"root-b", "202"}}
	three := append([]BirthCard{{"root-0", "77"}}, both...)
	for name, c := range map[string]struct {
		change BirthCardChange
		want   string
	}{
		"one missing": {BirthCardChange{All: both, Missing: both[1:]}, "Put in the root card root-b, serial 202.\n"},
		"a fourth card beside three": {BirthCardChange{All: three, Connected: 4},
			"4 cards are connected. Leave the root cards root-0, root-a and root-b, and take out every other card.\n" +
				"A YubiKey can type characters when it is touched. They would go into a question that has one try, such as the one for a PIN.\n"},
		"a card with no name beside three": {BirthCardChange{All: three, Missing: both[1:], Unknown: true},
			"Take out the card that is none of root-0, root-a, root-b: it takes no part in this birth.\nPut in the root card root-b, serial 202.\n"},
		"both missing": {BirthCardChange{All: both, Missing: both},
			"Put in the root card root-a, serial 101.\nPut in the root card root-b, serial 202.\n"},
		"a wrong card": {BirthCardChange{All: both, Missing: both[1:], TakeOut: []string{"day-a"}},
			"Take out the card day-a: it takes no part in this birth.\nPut in the root card root-b, serial 202.\n"},
		"a card with no name": {BirthCardChange{All: both, Missing: both[1:], Unknown: true},
			"Take out the card that is neither root-a nor root-b: it takes no part in this birth.\nPut in the root card root-b, serial 202.\n"},
		"a port that was not read": {BirthCardChange{All: both, Missing: both[1:], Unread: "USB port 1-3: busy"},
			"Put in the root card root-b, serial 202.\nNot every USB port could be read. USB port 1-3: busy.\n"},
		"a third card": {BirthCardChange{All: both, Connected: 3},
			"3 cards are connected. Leave the root cards root-a and root-b, and take out every other card.\n" +
				"A YubiKey can type characters when it is touched. They would go into a question that has one try, such as the one for a PIN.\n"},
	} {
		t.Run(name, func(t *testing.T) {
			// what is typed before Enter is not looked at
			term := newPM("cccccctypedbyakey")
			if err := pmSource(t, term).BirthCards(context.Background(), c.change); err != nil {
				t.Fatal(err)
			}
			if asked := strings.Join(term.written(), ""); !strings.HasPrefix(asked, c.want+"Press Enter when it is done: ") || strings.Contains(asked, "typedbyakey") {
				t.Errorf("asked %q", asked)
			}
		})
	}
	if err := pmSource(t, newPM()).BirthCards(context.Background(), BirthCardChange{All: both, Missing: both[1:]}); err == nil {
		t.Error("a question that was not answered counts as done")
	}
}
