package ceremony

import (
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/wanted"
)

// renewalWords returns the plan of a renewal in words, one string a line, printable ASCII: the ceremony; the key and the
// card; each thing with its old and new end; the signatures and touches; what a stop leaves; the files; the limit; and
// last the plan digest. Every text that is not fixed words is escaped.
func (p *PlanOut) renewalWords() []string {
	r, root, esc := p.Plan.Renewal, p.Plan.Root, jsonset.EscapeExact
	card := ""
	for _, w := range p.Wanted {
		if name, ok := strings.CutPrefix(w.Path, wanted.CardsDir+"/"); ok {
			card = " (card file " + esc(strings.TrimSuffix(name, ".yaml")) + ")"
		}
	}
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("renews what ends soon under your published key %s, fingerprint %s; no new key is made", esc(root.Label), groupedFingerprint(root.OpenPGP)),
		fmt.Sprintf("you need: the root card of key %s%s and its PIN. No day-to-day card is needed, and no backup is opened", esc(root.Label), card),
	}
	if root.Test {
		lines = slices.Insert(lines, 1, TestKeyWords)
	}
	for _, i := range r.Items {
		what := "the encryption subkey " + groupedFingerprint(i.Key)
		if name, ok := strings.CutPrefix(i.Object, leftOutDelegationPrefix); ok {
			what = "the subkey of the delegation " + esc(name) + ", " + groupedFingerprint(i.Key)
		} else if label, ok := strings.CutPrefix(i.Object, "roots/"); ok {
			what = "your key " + esc(label) + " itself, because a new subkey end would be after its end"
			if i.EndsBefore <= timeText(p.Time) {
				what = "your key " + esc(label) + " itself, which has ended"
			}
		} else if strings.HasPrefix(i.Object, "vouches/") {
			what = "your certification of the standby key " + groupedFingerprint(i.Key)
		}
		verb := "ends"
		if i.EndsBefore <= timeText(p.Time) { // two times of one form
			verb = "ended"
		}
		lines = append(lines, fmt.Sprintf("renews %s: %s %s, then ends %s", what, verb, esc(i.EndsBefore), esc(i.Ends)))
	}
	lines = append(lines, fmt.Sprintf("signatures: %d, each fixed now; the key will sign exactly the bytes whose digest is shown", len(p.BindSignatures)))
	lines = append(lines, signatureWords(p.BindSignatures)...)
	lines = append(lines,
		fmt.Sprintf("touches: %d on the root card, one for each signature", len(p.BindSignatures)),
		"if a run stops: no key is made and nothing on a card changes. Close the stopped run with ritueel close, then run ritueel apply again: it makes a new plan and asks for every touch again",
		"this version of ritueel cannot run a renewal yet",
		fmt.Sprintf("follows trust set %s and writes trust set number %d", esc(r.PreviousSet), *p.Plan.TrustSequence),
		"every packet of a certificate stays as it is, and the new signatures are added; nothing is published")
	for _, w := range r.Writes {
		lines = append(lines, "writes "+esc(w))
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
	return append(lines, "limit: "+AcceptedRootCardLimit, "plan digest "+esc(p.SHA256))
}
