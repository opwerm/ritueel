package ceremony

import (
	"fmt"

	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/jsonset"
)

// setupWords returns the plan of a set-up in words, one string a line, printable ASCII: the ceremony; the card; what becomes of the PIN and of the sealed
// file; what the card needs and what is asked; what the ceremony does not do; what it writes and what to back up; what it leaves out; the files; and
// last the plan digest. The words are Proposed.
func (p *PlanOut) setupWords() []string {
	s, esc := p.CardSetup, jsonset.EscapeExact
	card, serial := esc(s.Card), esc(s.Serial)
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
	}
	tries, asked := daycard.MinTries, "the Admin PIN that the card has now"
	if f := s.Finishes; f == nil {
		lines = append(lines,
			fmt.Sprintf("sets up the card %s, serial %s: a new Admin PIN of its OpenPGP application, generation %d", card, serial, s.Generation),
			fmt.Sprintf("sets a random Admin PIN on the card %s; it is sealed in the bundle first; you will not know it", serial),
			"you type the passphrase of the sealed file twice, at the terminal; use the one of your key file or your backup",
			"the sealed file is written and opened with that passphrase before the card is changed")
	} else {
		tries, asked = daycard.FinishTries, "the Admin PIN that the card had before the stopped set-up"
		lines = append(lines,
			fmt.Sprintf("finishes the stopped set-up of the card %s, serial %s: its Admin PIN of generation %d", card, serial, s.Generation),
			"the stopped run may have set its new PIN; this run sets that same PIN, and you will not know it",
			fmt.Sprintf("the PIN is in the sealed file %s, digest %s", esc(f.Path), esc(prefixOf(f.SHA256))),
			"that file opens with the passphrase that you typed for it in the stopped run")
	}
	lines = append(lines,
		"the PIN is lost when the sealed file or its passphrase is lost",
		"a copy of the Admin PIN of this card in another bundle stops working",
		fmt.Sprintf("the card needs %d tries left of its Admin PIN", tries))
	// A first set-up has generation 1; a higher one may follow a sealed file of an earlier set-up.
	if s.Generation > 1 {
		lines = append(lines,
			"when the bundle has a sealed Admin PIN of this card from an earlier set-up, you are asked which PIN the card has:",
			"the factory PIN (the card was reset), the sealed one (its file opens with its passphrase), or one that you type",
			"when the bundle has none, you are asked for "+asked)
	} else {
		lines = append(lines, "you are asked for "+asked)
	}
	lines = append(lines,
		"press Enter alone if the card has the factory PIN; a typed 12345678 is refused",
		"a wrong answer spends a try",
		"no key file is opened, no key is made or changed, nothing is signed, and the user PIN stays as it is")
	if s.Finishes == nil {
		lines = append(lines, "writes sealed/cards/"+card+"-*.age", "after it, commit the bundle and back it up: the new file is the only copy of the PIN")
	} else {
		lines = append(lines, "writes no new sealed file", "after it, commit the bundle and back it up")
	}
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
