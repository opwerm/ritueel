package ceremony

import (
	"fmt"

	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/jsonset"
)

// AcceptedChangeLimit is the limit of a key that can be copied, printed in the words of the plan of a change of the adopted key before the confirmation
// (record 0005, rules 22 and 27). The words are Proposed.
const AcceptedChangeLimit = "The adopted key is a file. Anyone who copies the key file and learns its passphrase can sign as you, and nothing records it. Run this only on the offline system, booted from a read-only system made for the purpose: ritueel cannot check which machine this is, and keeping the rule is yours."

// bindingWords returns the plan of a ceremony that binds subkeys in words, one string a line, printable ASCII: the ceremony; the key; the trust set that
// it follows and the one that it writes; each subkey; what is said of a key in a file and of a subkey that outlives the key; the signatures; what the
// ceremony does not do; what it leaves out; the files; the limit; and last the plan digest. Every text that is not fixed words is escaped.
func (p *PlanOut) bindingWords() []string {
	b, esc := p.Bindings, jsonset.EscapeExact
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("adds %s to the adopted key %s of the bundle: %s, fingerprint %s", plural(int64(len(b.Subkeys)), "subkey", "subkeys"), esc(b.Label), jsonset.Escape(b.Algorithm), groupedFingerprint(b.Fingerprint)),
		"the key ends " + esc(b.End) + ", and this ceremony does not change that",
	}
	if p.Plan != nil && p.Plan.TrustSequence != nil {
		lines = append(lines, fmt.Sprintf("follows trust set number %d, whose certificate has the digest %s, and writes trust set number %d", p.Plan.BaseSequence, esc(prefixOf(b.CertificateSHA256)), *p.Plan.TrustSequence))
	}
	for i, s := range b.Subkeys {
		lines = append(lines,
			fmt.Sprintf("subkey %d: %s, for the delegation %s and the card %s, capability %s, made %s, ends %s", i+1, groupedFingerprint(s.Fingerprint), esc(s.Delegation), esc(s.Card), esc(s.Capability), esc(s.Created), esc(s.Ends)),
			fmt.Sprintf("subkey %d: compare this fingerprint with the one that the maker of the request shows, before you confirm", i+1))
		if s.Store == string(handoff.StoreSoftware) {
			lines = append(lines, fmt.Sprintf("subkey %d: its request says that the private key is in a file; nothing proves that it is on the card %s, and whoever has the file can use it", i+1, esc(s.Card)))
		}
		// the two texts are times of one form, so their order is the order of the times
		if b.End != endNever && s.Ends > b.End {
			lines = append(lines, fmt.Sprintf("subkey %d: it ends after the key, and no program uses it after %s unless the end of the key is moved first", i+1, esc(b.End)))
		}
	}
	lines = append(lines, fmt.Sprintf("signatures: %d, each fixed now; the key will sign exactly the bytes whose digest is shown", len(p.BindSignatures)))
	for _, s := range p.BindSignatures {
		lines = append(lines, fmt.Sprintf("signature %d: %s of %s, valid from %s to %s, signs the bytes with the digest %s", s.N, esc(s.Kind), esc(s.Subject), esc(s.NotBefore), esc(s.NotAfter), esc(s.TBSSHA256)))
	}
	lines = append(lines,
		"touches: 0",
		"every packet of the certificate stays as it is, and the new ones follow it; no user ID, no end and no revocation is changed, no private key of a subkey is seen, and nothing is published")
	for _, w := range b.Writes {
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
	if p.Plan != nil {
		for _, w := range p.Plan.Inputs {
			lines = append(lines, fmt.Sprintf("request file %s, digest %s", esc(w.Path), esc(prefixOf(w.SHA256))))
		}
	}
	return append(lines, "limit: "+AcceptedChangeLimit, "plan digest "+esc(p.SHA256))
}
