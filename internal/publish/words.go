package publish

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/jsonset"
)

// The words that the command and the app both say. Every text of a server or of a copy is escaped before it is in them.

// ActiveOf is the key in use, or the first one that others may have. It is nil when nothing is left but standby keys that the
// person did not name.
func ActiveOf(keys []*Key) *Key {
	for _, takes := range []func(*Key) bool{func(k *Key) bool { return k.Active }, (*Key).IsSent} {
		if i := slices.IndexFunc(keys, takes); i >= 0 {
			return keys[i]
		}
	}
	return nil
}

// Names says what a person calls the day-to-day keys of a bundle: Cards maps a fingerprint to the name of its card, and
// Encryption is the fingerprint of the encryption key that the cards hold, "" for none.
type Names struct {
	Cards      map[string]string
	Encryption string
}

// DayKey names a day-to-day key by its card, and one with no known card by what it can do and its fingerprint.
func (n Names) DayKey(fingerprint string, can uint8) string {
	switch {
	case n.Cards[fingerprint] != "":
		return "the keys of " + jsonset.Escape(n.Cards[fingerprint])
	case fingerprint == n.Encryption && fingerprint != "":
		return "the encryption key of your cards"
	}
	var does []string
	for _, f := range []struct {
		bits uint8
		word string
	}{{0x02, "sign"}, {0x04 | 0x08, "encrypt"}, {0x20, "sign in"}} {
		if can&f.bits != 0 {
			does = append(does, f.word)
		}
	}
	if len(does) == 0 {
		return "the key " + fingerprint
	}
	return "the key to " + strings.Join(does, " and ") + " " + fingerprint
}

var (
	hereWords = map[Change]string{
		New: "New here: %s", Ended: "Ended: %s", Longer: "Valid for longer here: %s", Shorter: "Ends earlier here: %s",
		Newer: "Signed again here: %s", Unread: "Ended here in a way that ritueel cannot read: a part of %s",
	}
	thereWords = map[Change]string{
		New: "Only there: %s", Ended: "Ended there only: %s", Longer: "Valid for longer there: %s", Shorter: "Ends earlier there: %s",
		Newer: "Signed again there only: %s", Unread: "Ended there in a way that ritueel cannot read: a part of %s",
	}
)

// Here are the lines for what the own copy has and the other lacks.
func (n Names) Here(ds []Difference) []string { return n.lines(ds, hereWords) }

// There are the lines for what only the other copy has.
func (n Names) There(ds []Difference) []string { return n.lines(ds, thereWords) }

// lines writes one line for each difference, and one for all day-to-day keys of a card with the same one.
func (n Names) lines(ds []Difference, words map[Change]string) []string {
	var out []string
	for _, d := range ds {
		what := n.object(d)
		if d.Change == Longer || d.Change == Shorter {
			what += ", " + Until(d.Until)
		}
		if l := fmt.Sprintf(words[d.Change], what); !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}

func (n Names) object(d Difference) string {
	switch d.Object {
	case MainKey:
		return "the main key"
	case UserID:
		return "the name or address " + jsonset.Escape(d.UserID)
	}
	return n.DayKey(d.Fingerprint, d.Can)
}

// Until is the end of a key in words.
func Until(end time.Time) string {
	if end.IsZero() {
		return "with no end"
	}
	return "until " + end.UTC().Format(time.DateOnly)
}

// Meaning says what it can mean that only the other copy has these. ds is not empty.
func Meaning(ds []Difference) string {
	switch {
	case !slices.ContainsFunc(ds, func(d Difference) bool { return d.Change != Unread }):
		return "Anybody can add such a part to a copy, so this alone says nothing about your main key."
	case slices.ContainsFunc(ds, func(d Difference) bool { return d.Object == Subkey && d.Change == New }):
		return "Did you make this key? If you did not, somebody else can use your main key."
	}
	return "Only your main key can do this. If you did not do it, somebody else can use your main key."
}

// CauseWords is why there is no answer. The causes are fixed words of this program, and are escaped all the same.
func CauseWords(err error) string {
	if err == nil {
		return "the reason is not known"
	}
	return jsonset.Escape(err.Error())
}

// UserIDWords are user IDs on one line.
func UserIDWords(ids []string) string {
	out := make([]string, 0, len(ids))
	for _, u := range ids {
		out = append(out, jsonset.Escape(u))
	}
	return strings.Join(out, ", ")
}

// Offer is what the one yes is about: what is sent with every name and address in it, every server by name, and that it is for
// ever (record 0021, rule 3). nameOf names a main key. A line that belongs to the one before it begins with spaces.
func Offer(orders []Order, nameOf func(*Key) string) []string {
	var out []string
	line := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	var shown []*Key
	for _, o := range orders {
		for _, k := range o.Keys {
			if slices.Contains(shown, k) {
				continue
			}
			shown = append(shown, k)
			var ids []string
			for _, u := range k.Own.UserIDs {
				ids = append(ids, u.Text)
			}
			line("  the public part of %s, fingerprint %s", nameOf(k), k.Fingerprint)
			if k.Standby {
				line("    This is a standby key. Others do not need it before it takes over. ritueel sends it only because you named it.")
			}
			line("    with these names and addresses, which everybody can then read: %s", UserIDWords(ids))
			switch n := k.Own.Photos; {
			case n == 1:
				line("    with 1 photograph")
			case n > 1:
				line("    with %d photographs", n)
			}
			if k.Vouched {
				line("    with the signatures of your other main keys on it")
			}
		}
	}
	for _, o := range orders {
		var labels []string
		for _, k := range o.Keys {
			labels = append(labels, nameOf(k))
		}
		line("  to %s: %s", o.Server, strings.Join(labels, ", "))
		if MailsAddresses(o.Server) {
			line("    It mails each address in your key. Your address can be found there only after you click the link in that mail.")
		}
	}
	line("What is sent can never be taken back. Later you can end a key, but what is sent stays on the servers.")
	return out
}
