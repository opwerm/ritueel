package ceremony

import (
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/wanted"
)

// otherProgramWords are said when a key file signs the key itself again.
const otherProgramWords = "ritueel does not know changes that you made to this key in another program since you brought it in, " +
	"such as a later end or a revoked name. This signature is newer and replaces them."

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
	visit := p.renewsStandby()
	if visit {
		lines[1] = fmt.Sprintf("extends your standby key %s, fingerprint %s, on its own card (record 0008, rule 39); the same key, no new key is made", esc(root.Label), groupedFingerprint(root.OpenPGP))
		lines[2] = fmt.Sprintf("you need: the root card of the standby key %s%s and its PIN. The card of your published key is not needed, and no backup is opened", esc(root.Label), card)
	}
	byFile := p.renewsByFile()
	if byFile {
		lines[1] = fmt.Sprintf("renews what ends soon under your adopted key %s, fingerprint %s; no new key is made", esc(root.Label), groupedFingerprint(root.OpenPGP))
		lines[2] = fmt.Sprintf("you need: the key directory with the key file of key %s, and the passphrase of that file. No card is needed, and no backup is opened", esc(root.Label))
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
			if !slices.ContainsFunc(r.Items, func(o files.RenewalItem) bool {
				return !strings.HasPrefix(o.Object, renewalRootPrefix) && !strings.HasPrefix(o.Object, renewalVouchPrefix)
			}) {
				what = "your key " + esc(label) + " itself, because its new certification of the standby would end after it"
				if len(r.Items) == 1 {
					what = "your key " + esc(label) + " itself, because its end is near"
				}
			}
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
		if visit {
			what = "your standby key " + esc(root.Label) + " itself"
			if verb == "ended" {
				what += ", which has ended and is made valid again"
			}
		}
		lines = append(lines, fmt.Sprintf("renews %s: %s %s, then ends %s", what, verb, esc(i.EndsBefore), esc(i.Ends)))
	}
	if byFile && slices.ContainsFunc(r.Items, func(i files.RenewalItem) bool { return strings.HasPrefix(i.Object, renewalRootPrefix) }) {
		lines = append(lines, otherProgramWords)
	}
	lines = append(lines, fmt.Sprintf("signatures: %d, each fixed now; the key will sign exactly the bytes whose digest is shown", len(p.BindSignatures)))
	lines = append(lines, signatureWords(p.BindSignatures)...)
	again := "ritueel apply"
	if visit {
		again += " --with " + esc(cardFileName(p.Wanted))
	}
	touches := fmt.Sprintf("touches: %d on the root card, one for each signature", len(p.BindSignatures))
	all, limit := "and asks for every touch again", AcceptedRootCardLimit
	if byFile {
		touches = "the key file signs: no touch is asked for"
		again += " with the same key directory"
		all, limit = "and signs again", p.changeLimit(nil)
	}
	lines = append(lines, touches,
		"if a run stops: no key is made and nothing on a card changes. Close the stopped run with ritueel close, then run "+again+" again: it makes a new plan "+all,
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
	return append(lines, "limit: "+limit, "plan digest "+esc(p.SHA256))
}
