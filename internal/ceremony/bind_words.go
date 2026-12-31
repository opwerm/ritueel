package ceremony

import (
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/jsonset"
)

// AcceptedChangeLimit is the limit of a key that can be copied, printed in the words of the plan of a change of the adopted key before the confirmation
// (record 0005, rules 22 and 27). The words are Proposed.
const AcceptedChangeLimit = "The adopted key is a file. Anyone who copies the key file and learns its passphrase can sign as you, and nothing records it. Run this only on the offline system, booted from a read-only system made for the purpose: ritueel cannot check which machine this is, and keeping the rule is yours."

// bindingWords returns the plan of a ceremony that binds subkeys in words, one string a line, printable ASCII: the ceremony; the key, and its extension; the trust set that
// it follows and the one that it writes; each subkey; what is said of a key in a file; the signatures; what the ceremony does not do; what it leaves out; the files; the limit; and last the plan digest. Every text that is not fixed words is escaped.
func (p *PlanOut) bindingWords() []string {
	b, esc := p.Bindings, jsonset.EscapeExact
	which := "the adopted key " + esc(b.Label)
	if b.RootCard != nil {
		which = "the published key " + esc(b.Label)
	}
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("adds %s to %s of the bundle: %s, fingerprint %s", plural(int64(len(b.Subkeys)), "subkey", "subkeys"), which, jsonset.Escape(b.Algorithm), groupedFingerprint(b.Fingerprint)),
	}
	if p.testKey() {
		lines = slices.Insert(lines, 1, TestKeyWords)
	}
	if s := b.RootCard; s != nil {
		lines = append(lines, rootCardSignsWords(b.Label, s))
	}
	if x := b.Extension; x != nil {
		verb := "ends"
		if b.End <= timeText(p.Time) { // two times of one form
			verb = "ended"
		}
		lines = append(lines, fmt.Sprintf("the key %s %s, which is before its new subkeys end: this ceremony extends the key first, and it then ends %s", verb, esc(b.End), esc(x.End)))
		lines = append(lines, x.userIDWords()...)
		if b.RootCard != nil {
			lines = append(lines, extensionTouchesWords(p.BindSignatures))
		}
	} else {
		lines = append(lines, "the key ends "+esc(b.End)+", and this ceremony does not change that")
	}
	if p.Plan != nil && p.Plan.TrustSequence != nil {
		lines = append(lines, fmt.Sprintf("follows trust set number %d, whose certificate has the digest %s, and writes trust set number %d", p.Plan.BaseSequence, esc(prefixOf(b.CertificateSHA256)), *p.Plan.TrustSequence))
	}
	births := p.CardBirths
	for i, s := range b.Subkeys {
		if s.Store == files.StoreAWSKMS {
			lines = append(lines, p.cloudKeyWords(s)...)
			continue
		}
		if s.Fingerprint == "" && len(births) > 0 {
			lines = append(lines, p.birthWords(i+1, s, births[0])...)
			births = births[1:]
			continue
		}
		lines = append(lines,
			fmt.Sprintf("subkey %d: %s, for the delegation %s and the card %s, capability %s, made %s, ends %s", i+1, groupedFingerprint(s.Fingerprint), esc(s.Delegation), esc(s.Card), esc(s.Capability), esc(s.Created), esc(s.Ends)),
			fmt.Sprintf("subkey %d: compare this fingerprint with the one that the maker of the request shows, before you confirm", i+1))
		if s.Store == string(handoff.StoreOpenPGPCard) {
			touch := "it is shown only, because the delegation asks for none"
			if s.TouchWanted != "" {
				touch = fmt.Sprintf("it was held to the delegation, which asks for %q", jsonset.Escape(s.TouchWanted))
			}
			lines = append(lines, fmt.Sprintf("subkey %d: the attestation of the maker shows that the card %s made the key itself; the serial number is that of its card file, the firmware is %s, and the touch setting was %q when the key was attested (%s)", i+1, esc(s.Card), esc(s.Firmware), jsonset.Escape(s.Touch), touch))
			if s.UnreadExtensions != "" {
				lines = append(lines, fmt.Sprintf("subkey %d: the attestation also holds extensions that ritueel does not know and did not read: %s", i+1, esc(s.UnreadExtensions)))
			}
		}
		if s.Store == string(handoff.StoreSoftware) {
			lines = append(lines, fmt.Sprintf("subkey %d: its request says that the private key is in a file; nothing proves that it is on the card %s, and whoever has the file can use it", i+1, esc(s.Card)))
		}
	}
	derived := 0
	for _, s := range p.BindSignatures {
		if s.Derived {
			derived++
		}
	}
	if derived == 0 {
		lines = append(lines, fmt.Sprintf("signatures: %d, each fixed now; the key will sign exactly the bytes whose digest is shown", len(p.BindSignatures)))
	} else {
		who := "a card"
		if p.CloudKey() != nil {
			who = "the cloud key service"
		}
		lines = append(lines, fmt.Sprintf("signatures: %d; %d of them cover a key that %s makes, so they are derived and have no digest yet; the others are fixed now", len(p.BindSignatures), derived, who))
	}
	for _, line := range signatureWords(p.BindSignatures) {
		if p.CloudKey() != nil {
			line = strings.Replace(line, newKeyOnCard, "by the new key itself, in the cloud key service", 1)
		}
		lines = append(lines, line)
	}
	stays := "every packet of the certificate stays as it is, and the new ones follow it; no user ID, no end and no revocation is changed"
	if b.Extension != nil {
		stays = "every packet of the certificate stays as it is, and the new ones are added to it; no user ID is added or retired, and no revocation is changed"
	}
	touches := "touches: 0"
	if p.MakesKeys() {
		touches = fmt.Sprintf("touches: %d, one for the back signature of each new key whose touch is on or cached", touchesOf(p.CardBirths))
	}
	if b.RootCard != nil {
		signs := rootTouchWords(b.RootCard.Card, p.BindSignatures)
		if !p.MakesKeys() {
			touches = "touches: " + signs
		} else {
			touches += "; and " + signs
		}
	}
	lines = append(lines, touches, stays+", no private key of a subkey is seen, and nothing is published")
	for _, w := range b.Writes {
		lines = append(lines, "writes "+esc(w))
	}
	if b.RootCard != nil {
		lines = append(lines, otherSetFilesWords)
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
	if p.Plan != nil {
		for _, w := range p.Plan.Inputs {
			lines = append(lines, fmt.Sprintf("request file %s, digest %s", esc(w.Path), esc(prefixOf(w.SHA256))))
		}
	}
	limit := p.changeLimit(b.RootCard)
	if p.CloudKey() != nil {
		limit += " " + AcceptedCloudKeyLimit
	}
	return append(lines, "limit: "+limit, "plan digest "+esc(p.SHA256))
}

// changeLimit is the limit of a change: of a key in a file, or of the published key on a root card.
func (p *PlanOut) changeLimit(signer *files.RootSigner) string {
	if signer != nil {
		return AcceptedRootCardLimit
	}
	return p.limit(AcceptedChangeLimit, AcceptedTestChangeLimit)
}

// AcceptedRootCardLimit is the limit of a change that the published key on a root card signs.
const AcceptedRootCardLimit = "The published key is on a root card and cannot be copied. Whoever has that card and its PIN can sign as you, with a touch for each signature. ritueel cannot check what else runs on this machine."

// otherSetFilesWords is said of the files of a trust set with several keys that a change copies.
const otherSetFilesWords = "every other file of the trust set is copied unchanged"

// rootCardSignsWords names the signer of a plan under the published key.
func rootCardSignsWords(label string, s *files.RootSigner) string {
	esc := jsonset.EscapeExact
	return fmt.Sprintf("root card %s signs with the published key %s: serial %s, PIV slot %s; the key cannot be copied", esc(s.Card), esc(label), esc(s.Serial), esc(s.Slot))
}

// rootTouchWords says how many touches the signatures of the published key ask for. A back signature is made by the new key on the day-to-day card.
func rootTouchWords(card string, sigs []BindSignature) string {
	n := 0
	for _, s := range sigs {
		if s.Kind != files.KindSubkeyBackSignature {
			n++
		}
	}
	return fmt.Sprintf("%s on root card %s, one for each of its signatures", plural(int64(n), "touch", "touches"), jsonset.EscapeExact(card))
}

// extensionTouchesWords says which touches of a ceremony on a root card extend the key.
func extensionTouchesWords(sigs []BindSignature) string {
	n := 0
	for _, s := range sigs {
		if s.Kind == files.KindPrimarySelfSignature {
			n++
		}
	}
	first := "the first touch on the root card signs"
	if n > 1 {
		first = fmt.Sprintf("the first %d touches on the root card sign", n)
	}
	return "a published key is extended when a new subkey would outlive it: " + first + " the key itself again, and the rest sign for the new subkeys"
}

// userIDWords are the lines of an extension that say which user IDs the key signs again.
func (x *KeyExtension) userIDWords() []string {
	var lines []string
	for i, u := range x.UserIDs {
		text := `"` + u.Text + `"`
		if u.Escaped != "" {
			text = jsonset.EscapeExact(u.Escaped) + " (shown escaped)"
		}
		if u.Primary {
			text += ", the primary user ID"
		}
		lines = append(lines, fmt.Sprintf("the key signs its user ID %d again, with the new end: %s", i+1, text))
	}
	return lines
}

// newKeyOnCard says who makes a back signature.
const newKeyOnCard = "by the new key on the card"

// signatureWords are the lines of the signatures of a plan that changes a key, in their order.
func signatureWords(sigs []BindSignature) []string {
	esc := jsonset.EscapeExact
	var lines []string
	for _, s := range sigs {
		switch {
		case s.Derived && s.Kind == files.KindSubkeyBackSignature:
			lines = append(lines, fmt.Sprintf("signature %d: %s of %s, "+newKeyOnCard+", dated %s, derived", s.N, esc(s.Kind), esc(s.Subject), esc(s.NotBefore)))
		case s.Derived:
			lines = append(lines, fmt.Sprintf("signature %d: %s of %s, valid from %s to %s, derived", s.N, esc(s.Kind), esc(s.Subject), esc(s.NotBefore), esc(s.NotAfter)))
		default:
			lines = append(lines, fmt.Sprintf("signature %d: %s of %s, valid from %s to %s, signs the bytes with the digest %s", s.N, esc(s.Kind), esc(s.Subject), esc(s.NotBefore), esc(s.NotAfter), esc(s.TBSSHA256)))
		}
		if s.Content != nil {
			lines = append(lines, fmt.Sprintf("signature %d says: %s", s.N, contentWords(s.Content)))
		}
	}
	return lines
}
