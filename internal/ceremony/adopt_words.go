package ceremony

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/jsonset"
)

// AcceptedAdoptionLimit is the limit of a key that can be copied, printed in the words of the plan of an
// adoption before the confirmation (record 0005, rules 22 and 27). The words are Proposed.
const AcceptedAdoptionLimit = "A key that is a file can be copied. Anyone who copies the key file can sign as you, and nothing records it. Run this only on the offline system, booted from a read-only system made for the purpose: ritueel cannot check which machine this is, and keeping the rule is yours."

// adoptionWords returns the plan of an adoption in words, one string a line, printable ASCII: the ceremony; the
// key; how it ends today and the new end; each user ID with what happens to it and a line of its own for each
// binding that only SHA-1 holds; the primary user ID and the template of the new ones; every signature with the
// digest of the bytes it signs; the revocations that are made and stored; the subkeys; what is left out of the
// certificate; what the adoption does NOT do; the limit; the files a run writes; what the plan leaves out; the
// wanted files; and last the plan digest. Every text that is not fixed words goes through jsonset.EscapeExact,
// the digests too, except a plain user ID (see [isPlainUserID]), which is shown as it is between quotation marks.
// Any other user ID is shown in its escape and the line says so, so that no user ID can close the quotation marks
// or write words of the program's own.
func (p *PlanOut) adoptionWords() []string {
	a, esc, plain := p.Adoption, jsonset.EscapeExact, jsonset.Escape
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("adopts the OpenPGP key that you already have, as the key %s of the bundle: %s, fingerprint %s, made %s", plain(a.Label), plain(a.Algorithm), groupedFingerprint(a.Fingerprint), plain(a.Created)),
		"the secret in the exported file is " + map[bool]string{true: "protected by a passphrase", false: "not protected by a passphrase"}[a.SecretProtected] + "; making this plan opened no secret and asked for no passphrase; " + runWords(a.SecretProtected),
		fmt.Sprintf("the exported file has the digest %s (the plan holds all of it); its name and its place are recorded nowhere", esc(prefixOf(a.ExportSHA256))),
		fmt.Sprintf("the public certificate that ritueel read from it has the digest %s", esc(prefixOf(a.CertificateSHA256))),
	}
	if p.testKey() {
		lines = slices.Insert(lines, 1, TestKeyWords)
	}
	lines = append(lines, endWords(a, timeText(p.Time))...)
	for k, u := range a.UserIDs {
		lines = append(lines, userIDLine(k+1, u))
	}
	for k, u := range a.UserIDs {
		if u.Uncounted > 0 {
			lines = append(lines, fmt.Sprintf("user ID %d: %s that %s to be made by this key %s not counted (%s), and %s older than the signature that was counted for it; %s out", k+1, plural(u.Uncounted, "signature", "signatures"), agree(u.Uncounted, "claims", "claim"), wasWere(u.Uncounted), uncountedCauses, everyOne(u.Uncounted), agree(u.Uncounted, "it stays", "they stay")))
		}
		if u.WasPrimary && !u.Primary {
			lines = append(lines, fmt.Sprintf("user ID %d carried the primary mark before; it does not carry it after this plan, because the person of ritueel.yaml is the primary user ID", k+1))
		}
		if u.Weak {
			lines = append(lines, fmt.Sprintf("user ID %d: its newest signature is made with SHA-1 only, a weak hash; its key flags, its primary mark, its end and its preferences are taken over from that signature into a new one, and your confirmation of this plan is your confirmation of that", k+1))
		}
		if u.Tied {
			lines = append(lines, fmt.Sprintf("user ID %d: two of its signatures are equal in time and differ in what a new signature takes over, so the bytes of the packets decided which one counts, and that choice is arbitrary", k+1))
		}
	}
	for k, u := range a.UserIDs {
		if u.Primary {
			lines = append(lines, fmt.Sprintf("the primary user ID is user ID %d, the person of ritueel.yaml; no other user ID gets the primary mark", k+1))
		}
	}
	if k := p.templateOf(); k > 0 {
		lines = append(lines, fmt.Sprintf("a new user ID takes its key flags and its preferences from user ID %d, which is kept", k))
	}
	if a.DirectKey {
		lines = append(lines, "the key has a direct-key signature, which is made again with its own flags and preferences and the new end")
		if a.DirectUncounted > 0 {
			lines = append(lines, fmt.Sprintf("the direct-key signature: %s that %s to be made by this key %s not counted (%s), and %s older than the one that was counted; %s out", plural(a.DirectUncounted, "signature", "signatures"), agree(a.DirectUncounted, "claims", "claim"), wasWere(a.DirectUncounted), uncountedCauses, everyOne(a.DirectUncounted), agree(a.DirectUncounted, "it stays", "they stay")))
		}
		if s, ok := p.directSignature(); ok && s.Content != nil && s.Content.SourceWeak {
			lines = append(lines, "the direct-key signature: the one that the key has is made with SHA-1 only, a weak hash, and what it says is taken over into the new one; your confirmation of this plan is your confirmation of that")
		}
		if s, ok := p.directSignature(); ok && s.Content != nil && s.Content.SourceTied {
			lines = append(lines, "the direct-key signature: two of its signatures are equal in time and differ in what a new signature takes over, so the bytes of the packets decided which one counts, and that choice is arbitrary")
		}
	} else {
		lines = append(lines, "the key has no direct-key signature, and none is made")
	}
	lines = append(lines, fmt.Sprintf("signatures: %d, each fixed now; the key will sign exactly the bytes whose digest is shown", len(p.AdoptSignatures)))
	for _, s := range p.AdoptSignatures {
		lines = append(lines, signatureLine(s))
		lines = append(lines, lossLines(s)...)
	}
	if p.dropsIssuerKeyID() {
		lines = append(lines, "every signature names its issuer twice, by the fingerprint inside the signed part and by the key ID outside it; the old key ID subpacket is written again, and that is no loss")
	}
	lines = append(lines, fmt.Sprintf("revocations of the whole key, made now and stored by ritueel in the key directory, never published: %s; keep them apart from the key, in at least two places", strings.Join(a.Reasons, ", ")))
	lines = append(lines, subkeyWords(a)...)
	lines = append(lines, countWords(a)...)
	lines = append(lines,
		"not done: no subkey is made, changed or signed for, and no encryption subkey is made",
		"not done: nothing is published and nothing is sent to a key server",
		"not done: the exported file and your own OpenPGP keyring are not changed; keep the original there until you have tried a restore of the copy that ritueel makes",
		"the secret of an encryption subkey stays only where it is now: ritueel never opens or keeps the secret of a subkey, so mail that was encrypted to the old subkey is read from your own OpenPGP program",
		"the key file that ritueel keeps is encrypted, and it can be copied",
		"limit: "+p.limit(AcceptedAdoptionLimit, AcceptedTestAdoptionLimit),
		"a run writes: "+strings.Join(a.Writes, ", "),
	)
	if len(p.LeavesOut) == 0 {
		lines = append(lines, "leaves out: nothing")
	}
	for _, l := range p.LeavesOut {
		lines = append(lines, fmt.Sprintf("leaves out %s: %s", esc(l.Object), jsonset.Escape(l.Reason)))
	}
	for _, w := range p.Wanted {
		lines = append(lines, fmt.Sprintf("wanted file %s, digest %s", esc(w.Path), esc(prefixOf(w.SHA256))))
	}
	lines = append(lines,
		"running this plan signs with your key and writes the files listed above",
		"if a run stops after its attempt was opened and before its record was written, this bundle keeps an open attempt until you close it with ritueel close and its name, and you then run apply again in this bundle with a fresh key directory, which makes a new plan; the same plan is never run again; the key directory of the stopped run may hold an encrypted copy of the key under the passphrase chosen then and revocation files that no record lists, and is not to be used as the copy for the restore check; if a root file or a trust set stands from the stopped run, closing that case is not built yet, ritueel close refuses it, and you then start again with a new bundle and a fresh key directory",
		"the exported file is never touched",
		"to stop here, do not confirm: a run writes nothing before the confirmation",
		"plan digest "+esc(p.SHA256))
	return lines
}

// runWords says what running the plan does with the secret of the exported file: for a protected export it asks for the passphrase and
// opens the secret to try it and again to keep the key; for one that is not protected it asks nothing for it and reads the secret as it
// stands. The new passphrase is given (typed twice at a terminal).
func runWords(protected bool) string {
	const keep = "keeps the key in a new encrypted key file under a new passphrase that you give (typed twice at a terminal)"
	if protected {
		return "running it asks for that passphrase, opens the secret to try it and again to keep the key, and " + keep
	}
	return "running it asks for no passphrase of the file, reads the secret as it stands, and " + keep
}

// endWords says how the key ends today and what its new end is. now is the ceremony time. When the sources of
// the end do not agree it says what each source says.
func endWords(a *Adoption, now string) []string {
	var out []string
	switch {
	case a.EndBefore == endNever:
		out = append(out, "the key has no end today")
	case a.EndBefore <= now:
		out = append(out, fmt.Sprintf("the key ended on %s, so it is expired today; this plan gives it a new end", jsonset.Escape(a.EndBefore)))
	default:
		out = append(out, fmt.Sprintf("the key ends on %s today", jsonset.Escape(a.EndBefore)))
	}
	if !a.EndSourcesAgree {
		out = append(out, "the signatures of the key do not agree on when it ends (programs read the end from different places); the earliest end is shown, and every signature of this plan carries the one new end")
		for k, u := range a.UserIDs {
			if u.End != "" {
				out = append(out, fmt.Sprintf("user ID %d: its newest signature says that the key ends %s", k+1, endPhrase(u.End)))
			}
		}
		if a.DirectKey {
			out = append(out, "the direct-key signature says that the key ends "+endPhrase(a.DirectEnd))
		}
	}
	return append(out, fmt.Sprintf("the new end of the key is %s, set by every signature that this plan makes for the key, at most 36 months after the ceremony time", jsonset.Escape(a.ValidUntil)))
}

// endPhrase is "on T" for a time and "never" for the key that has no end.
func endPhrase(end string) string {
	if end == endNever {
		return "never"
	}
	return "on " + jsonset.Escape(end)
}

// userIDLine is the line of the k-th user ID: its text (or its escape, which is said), the first eight
// characters of the digest of its bytes and what happens to it.
func userIDLine(k int, u AdoptUserID) string {
	shown := `"` + u.Text + `"`
	if u.Text == "" {
		shown = u.Escaped + " (shown escaped: it is not plain text)"
	}
	what := ""
	switch u.Action {
	case actionKeep:
		what = "kept and signed again"
		if !u.Named {
			what = "not in the wanted files, kept and signed again"
		}
	case actionAdd:
		what = "new: added to the key and signed"
	case actionRetire:
		what = "retired: a revocation says that it is no longer valid, and it gets no new signature"
	}
	if u.Primary {
		what += "; it is the primary user ID"
	}
	return fmt.Sprintf("user ID %d: %s, digest %s: %s", k, shown, jsonset.EscapeExact(prefixOf(u.SHA256)), what)
}

// signatureLine is the line of one signature: what it is for, what it says, and the digest of the bytes it signs.
func signatureLine(s AdoptSignature) string {
	var what string
	switch {
	case s.Kind == kindUserIDRevocation:
		what = fmt.Sprintf("revokes %s, reason %s", subjectWords(s.Subject), jsonset.Escape(s.Reason))
	case s.Kind == kindPrimaryRevocation:
		what = fmt.Sprintf("revokes the whole key, reason %s", jsonset.Escape(s.Reason))
	case s.SigType == sigTypeDirectKey:
		what = "the direct-key signature, " + contentWords(s.Content)
	default:
		what = fmt.Sprintf("certifies %s, %s", subjectWords(s.Subject), contentWords(s.Content))
	}
	return fmt.Sprintf("signature %d: %s; it signs bytes with the digest %s", s.N, what, jsonset.EscapeExact(prefixOf(s.TBSSHA256)))
}

// subjectWords is the words of the subject of a signature: user ID k, or the key.
func subjectWords(subject string) string {
	if _, k, ok := strings.Cut(subject, "/user-id-"); ok {
		return "user ID " + jsonset.EscapeExact(k)
	}
	return "the key"
}

// subpacketNames are the names of the types of signature subpackets of RFC 9580, section 5.2.3.7 ("Notes on
// Self-Signatures" lists the ones that a self-signature holds, and the table of section 5.2.3.1 names every
// type), by their numbers. A type that is not in the table is shown as its number.
var subpacketNames = map[int64]string{
	2: "signature creation time", 3: "signature expiration time", 4: "exportable certification", 5: "trust signature",
	6: "regular expression", 7: "revocable", 9: "key expiration time", 11: "preferred symmetric ciphers",
	12: "revocation key (a designated revoker)", 16: "issuer key ID", 20: "notation data", 21: "preferred hash algorithms",
	22: "preferred compression algorithms", 23: "key server preferences", 24: "preferred key server", 25: "primary user ID",
	26: "policy URI", 27: "key flags", 28: "signer's user ID", 29: "reason for revocation", 30: "features",
	31: "signature target", 32: "embedded signature", 33: "issuer fingerprint", 35: "intended recipient fingerprint",
	39: "preferred AEAD ciphersuites",
}

// subpacketWord is the name of a type with its number in brackets, or the number alone.
func subpacketWord(t int64) string {
	if n, ok := subpacketNames[t]; ok {
		return fmt.Sprintf("%s (%d)", n, t)
	}
	return strconv.FormatInt(t, 10)
}

// lostClauses say, for a dropped type that matters to the person, what the old signature said and the new one
// does not. The old signature stays in the certificate.
var lostClauses = map[int64]string{
	3:  "had an end of its own (a signature expiration time)",
	7:  "said that it cannot be revoked",
	12: "named a designated revoker, who may revoke the key",
	20: "carried a notation",
	24: "named a preferred key server",
	26: "carried a policy URI",
}

// lossLines are the lines about what a self-signature of the plan does not carry from its source: one for each
// dropped type that matters. The signature that is dropped is the old one only in the sense of the new one: the old
// signature stays in the certificate.
func lossLines(s AdoptSignature) []string {
	if s.Content == nil {
		return nil
	}
	var out []string
	for _, t := range s.Content.Dropped {
		if clause, ok := lostClauses[t]; ok {
			out = append(out, fmt.Sprintf("signature %d: the old signature %s; the new one does not; the old signature stays in the certificate", s.N, clause))
		}
	}
	return out
}

// dropsIssuerKeyID reports whether a signature of the plan drops the issuer key ID subpacket of its source,
// which is written again outside the signed part and is no loss.
func (p *PlanOut) dropsIssuerKeyID() bool {
	for _, s := range p.AdoptSignatures {
		if s.Content != nil && slices.Contains(s.Content.Dropped, 16) {
			return true
		}
	}
	return false
}

// flagWords are the key flags of an octet in words: the bits of RFC 9580, section 5.2.3.29.
func flagWords(f int64) string {
	names := []struct {
		bit  int64
		name string
	}{{0x01, "certify"}, {0x02, "sign"}, {0x04, "encrypt communications"}, {0x08, "encrypt storage"}, {0x10, "split key"}, {0x20, "authenticate"}, {0x80, "group key"}}
	var out []string
	for _, n := range names {
		if f&n.bit != 0 {
			out = append(out, n.name)
			f &^= n.bit
		}
	}
	if f != 0 {
		out = append(out, fmt.Sprintf("bits 0x%02x that this program does not name", f))
	}
	if len(out) == 0 {
		return "no use"
	}
	return strings.Join(out, ", ")
}

// contentWords is what a self-signature or a direct-key signature says: the end, the key flags in words, the
// preferences that it carries with their bytes, the subpackets that it does not carry and the marks.
func contentWords(c *AdoptContent) string {
	if c == nil {
		return "with no content"
	}
	parts := []string{"end " + jsonset.Escape(c.End)}
	switch {
	case !c.FlagsWritten:
		parts = append(parts, "no key flags are written")
	case c.FlagsTruncated:
		parts = append(parts, fmt.Sprintf("key flags 0x%02x (%s) written (the source had more than one octet, and the others are lost)", c.KeyFlags, flagWords(c.KeyFlags)))
	default:
		parts = append(parts, fmt.Sprintf("key flags 0x%02x (%s) written", c.KeyFlags, flagWords(c.KeyFlags)))
	}
	if len(c.Prefs) == 0 {
		parts = append(parts, "no preferences carried")
	} else {
		carried := make([]string, len(c.Prefs))
		for i, p := range c.Prefs {
			carried[i] = subpacketWord(p.Type) + " " + jsonset.Escape(p.Data)
		}
		parts = append(parts, "carries "+strings.Join(carried, ", ")+" (without a critical mark)")
	}
	var dropped []string
	for _, t := range c.Dropped {
		if t != 16 { // the issuer key ID is written again outside the signed part: it is said once
			dropped = append(dropped, subpacketWord(t))
		}
	}
	if len(dropped) > 0 {
		parts = append(parts, "does not carry "+strings.Join(dropped, ", "))
	}
	if c.Primary {
		parts = append(parts, "with the primary mark")
	}
	if c.Template > 0 {
		parts = append(parts, fmt.Sprintf("taken from user ID %d", c.Template))
	}
	if c.SourceWeak {
		parts = append(parts, "from a source made with SHA-1")
	}
	if c.SourceTied {
		parts = append(parts, "the source was chosen by the bytes of the packets")
	}
	return strings.Join(parts, ", ")
}

// subkeyWords says which subkeys the key has and that they are not touched.
func subkeyWords(a *Adoption) []string {
	if len(a.Subkeys) == 0 {
		return []string{"the key has no subkey in its certificate"}
	}
	out := []string{fmt.Sprintf("the key has %s in its certificate; they are shown and not changed, no signature is made for them, and ritueel never opens or keeps the secret of a subkey", plural(int64(len(a.Subkeys)), "subkey", "subkeys"))}
	if len(a.Subkeys) == 1 {
		out[0] = "the key has 1 subkey in its certificate; it is shown and not changed, no signature is made for it, and ritueel never opens or keeps its secret"
	}
	for i, s := range a.Subkeys {
		line := fmt.Sprintf("subkey %d: %s, %s, made %s, the exported file holds it %s", i+1, groupedFingerprint(s.Fingerprint), jsonset.Escape(s.Algorithm), jsonset.Escape(s.Created), jsonset.Escape(s.Form))
		if s.Revoked {
			line += ", revoked"
		}
		if s.Weak {
			line += ", its binding is signed with SHA-1 only and stays as it is"
		}
		out = append(out, line)
	}
	return out
}

// countWords says what stays as it is and what is left out of the certificate, for each count that is not zero.
func countWords(a *Adoption) []string {
	c := a.Counts
	var out []string
	add := func(n int64, one, many, rest string) {
		if n > 0 {
			out = append(out, plural(n, one, many)+" "+rest)
		}
	}
	verb := func(n int64, one, many string) string {
		if n == 1 {
			return one
		}
		return many
	}
	add(c.UserAttributes, "photograph", "photographs", verb(c.UserAttributes, "stays", "stay")+" in the certificate as "+verb(c.UserAttributes, "it is", "they are")+" and "+verb(c.UserAttributes, "is", "are")+" not signed again")
	add(c.AttributesLeftOut, "photograph", "photographs", verb(c.AttributesLeftOut, "is", "are")+" left out of the certificate (no signature of the key confirms "+verb(c.AttributesLeftOut, "it", "them")+", or "+verb(c.AttributesLeftOut, "it is", "they are")+" not well formed)")
	add(c.UserIDsRevoked, "user ID of the key is", "user IDs of the key are", "revoked already and "+verb(c.UserIDsRevoked, "stays", "stay")+" so")
	add(c.CertificationsByOthers, "certification", "certifications", "that other people made on your user IDs "+verb(c.CertificationsByOthers, "is", "are")+" left out of the certificate that ritueel keeps; "+verb(c.CertificationsByOthers, "it stays", "they stay")+" where "+verb(c.CertificationsByOthers, "it is", "they are")+", in your own keyring and on the key servers")
	add(c.DuplicatesDropped, "duplicate in the exported file is", "duplicates in the exported file are", "merged")
	add(c.SubkeysLeftOut, "subkey of the exported file is", "subkeys of the exported file are", "left out of the certificate (no binding of the key confirms "+verb(c.SubkeysLeftOut, "it", "them")+", or the binding is not complete)")
	add(c.UncountedClaims, "signature", "signatures", "that "+agree(c.UncountedClaims, "claims", "claim")+" to be made by this key "+wasWere(c.UncountedClaims)+" not counted ("+uncountedCauses+"), and "+everyOne(c.UncountedClaims)+" older than the newest signature that counted; "+verb(c.UncountedClaims, "it stays", "they stay")+" out")
	return out
}

// wasWere is "was" for one and "were" for more.
func wasWere(n int64) string {
	if n == 1 {
		return "was"
	}
	return "were"
}

// everyOne is "it is" for one and "every one of them is" for more.
func everyOne(n int64) string {
	if n == 1 {
		return "it is"
	}
	return "every one of them is"
}

// templateOf is the place of the user ID that the new user IDs take their flags and preferences from, or 0 when
// no user ID is added.
func (p *PlanOut) templateOf() int {
	for _, s := range p.AdoptSignatures {
		if s.Content != nil && s.Content.Template > 0 {
			return int(s.Content.Template)
		}
	}
	return 0
}

// directSignature is the direct-key signature of the plan, when it has one.
func (p *PlanOut) directSignature() (AdoptSignature, bool) {
	for _, s := range p.AdoptSignatures {
		if s.SigType == sigTypeDirectKey {
			return s, true
		}
	}
	return AdoptSignature{}, false
}
