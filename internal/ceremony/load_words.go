package ceremony

import (
	"fmt"

	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/wanted"
)

// loadTouchWords says what the touch setting of a load asks of the person later.
func loadTouchWords(touch string) string {
	if touch == wanted.TouchCached {
		return "cached: one touch lets the card decrypt for 15 seconds"
	}
	return "on: the card asks for a touch for every decryption"
}

// loadWords returns the plan of a load in words, one string a line, printable ASCII: the ceremony; the card; the key; what is replaced; what the card
// needs and what is asked; what the ceremony does not do; what it leaves out; the files; and last the plan digest.
func (p *PlanOut) loadWords() []string {
	l, esc := p.CardLoad, jsonset.EscapeExact
	card, serial := esc(l.Card), esc(l.Serial)
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("loads the encryption key on the card %s, serial %s: the key of its decryption slot", card, serial),
		fmt.Sprintf("the key is the encryption subkey %s, generation %d", esc(l.Key.Fingerprint), l.Key.Generation),
		fmt.Sprintf("its private half is in the backup %s, digest %s", esc(l.Key.Sealed.Path), esc(prefixOf(l.Key.Sealed.SHA256))),
		"the touch setting of the decryption key is set to " + loadTouchWords(l.Touch),
	}
	if len(l.Replaces) != 0 {
		lines = append(lines, "the card may hold one of these older keys, and the load overwrites the one that it holds:")
		for _, old := range l.Replaces {
			lines = append(lines, fmt.Sprintf("older key %s, generation %d, backup %s", esc(old.Fingerprint), old.Generation, esc(old.Sealed.Path)))
		}
		lines = append(lines,
			"after that the card does not open old mail of the key: that needs its backup in GnuPG",
			"that backup must open now, or nothing is sent to the card; a slot that holds another key is left as it is")
	} else {
		lines = append(lines, "the card is not known to hold an older key: a slot that holds another key is left as it is")
	}
	return append(append(lines,
		"you type the passphrase of the backup at the terminal; it is tried on the other files of this ceremony first",
		"the Admin PIN of the card is read from its sealed file, and sent once",
		"the card needs 2 tries left of its Admin PIN",
		"the main key and your key file are not used, no key is made, nothing is signed, and the user PIN stays as it is"),
		p.leftAndWanted()...)
}

// leftAndWanted are the last lines of the words: what is left out, the wanted files and the digest of the plan.
func (p *PlanOut) leftAndWanted() []string {
	esc := jsonset.EscapeExact
	var lines []string
	if len(p.LeavesOut) == 0 {
		lines = append(lines, "leaves out: nothing")
	}
	for _, l := range p.LeavesOut {
		lines = append(lines, fmt.Sprintf("leaves out %s: %s", esc(l.Object), jsonset.Escape(l.Reason)))
	}
	for _, w := range p.Wanted {
		lines = append(lines, fmt.Sprintf("wanted file %s, digest %s", esc(w.Path), esc(prefixOf(w.SHA256))))
	}
	return append(lines, "plan digest "+esc(p.SHA256))
}
