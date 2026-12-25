package ceremony

import (
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/jsonset"
)

// rootCardWords returns the plan of the adoption of a root card in words, one string a line, printable ASCII: the ceremony; the card; what changes on
// it and what does not; the sealed file; what the card needs and what is asked; what a stop leaves; what it writes; what it leaves out; the files; and
// last the plan digest. The words are Proposed.
func (p *PlanOut) rootCardWords() []string {
	a, esc := p.CardAdoption, jsonset.EscapeExact
	card, serial := esc(a.Card), esc(a.Serial)
	slots := make([]string, len(a.Needs.EmptySlots))
	for i, name := range a.Needs.EmptySlots {
		slots[i] = esc(name)
	}
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
	}
	if f := a.Finishes; f == nil {
		lines = append(lines, fmt.Sprintf("adopts the root card %s, serial %s: generation %d of its secrets, row %d for this bundle", card, serial, a.Generation, a.Row))
	} else {
		lines = append(lines, fmt.Sprintf("finishes the stopped adoption of the root card %s, serial %s: generation %d, row %d", card, serial, a.Generation, a.Row))
	}
	lines = append(lines,
		"changes on the card: a new random PUK and a new random management key, which needs a touch",
		"switches the one-time password application (OTP) off",
		"does not change the PIN, the attestation key in slot f9, FIDO or the key slots",
		"no key is made or changed, and nothing is signed")
	if f := a.Finishes; f == nil {
		lines = append(lines,
			"you type a new passphrase twice, at the terminal; give this file a passphrase of its own",
			"the sealed file is written and opened with that passphrase before the card is changed",
			"the new file is the only copy of the PUK and of the management key")
	} else {
		lines = append(lines,
			fmt.Sprintf("the secrets are in the sealed file %s, digest %s", esc(f.Path), esc(prefixOf(f.SHA256))),
			"that file opens with the passphrase that you typed for it in the stopped run",
			"the stopped run may have changed the card; each new secret is tried first, then the old one, once each")
	}
	if len(a.GivesUp) > 0 {
		for _, f := range a.GivesUp {
			lines = append(lines, fmt.Sprintf("gives up the sealed file %s of a stopped adoption, digest %s", esc(f.Path), esc(prefixOf(f.SHA256))))
		}
		lines = append(lines,
			"a file that is given up stays in the bundle and in the history, and is never used again",
			"use this only when that file or its passphrase is lost",
			"the card must have no key of a ceremony: the run needs the slots empty",
			"you must know the PUK and the management key that the card has now",
			"if you know neither, only a reset of the PIV application with the maker's tool helps",
			"that reset erases the PIV application only",
			"a stop before the new sealed file gives nothing up",
			"once the new sealed file stands, the old file is given up for good, also when the card was not changed yet",
			"so keep the PUK and the management key that the card has now until the run says that it is done")
	}
	lines = append(lines,
		"if the file or its passphrase is lost, the keys on the card still sign with the PIN",
		"the PUK and the management key are then gone",
		fmt.Sprintf("the card needs %d tries left of its PUK and a PIN that you set, not the factory PIN", a.Needs.PUKTries),
		fmt.Sprintf("it needs firmware %s or later, and the slots %s empty", esc(a.Needs.Firmware), strings.Join(slots, ", ")),
		"you are asked for the PUK and the management key that the card has now",
		"press Enter alone for a factory value; a wrong answer can spend a try",
		"you touch the card once, to check the new management key",
		"a stop before the sealed file leaves the card as it was",
		"after a later stop, unplug the card and run ritueel close; then ritueel apply finishes with the same file")
	if a.Finishes == nil {
		lines = append(lines, "writes sealed/cards/"+card+"-*.age", "after it, commit the bundle and back it up")
	} else {
		lines = append(lines, "writes no new sealed file", "after it, commit the bundle and back it up")
	}
	return append(lines, p.leftAndWanted()...)
}
