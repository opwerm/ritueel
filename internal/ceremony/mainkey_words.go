package ceremony

import (
	"fmt"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
)

// mainKeyWords returns the plan of the birth of the new main keys in words, one string a line, printable ASCII: the ceremony; what it does; what to
// have ready; each key and its card; what is asked; the signatures; the touches; what a stop leaves; what stays and what comes later; what it writes;
// what it leaves out; the files; and last the plan digest. The words are Proposed.
func (p *PlanOut) mainKeyWords() []string {
	b, esc := p.MainKeyBirth, jsonset.EscapeExact
	if len(b.Keys) != 2 {
		return p.standbyWords()
	}
	published, standby := b.Keys[0], b.Keys[1]
	// a person who had no key before has no adopted one (record 0027)
	adopted := ""
	if b.Adopted != nil {
		adopted = esc(b.Adopted.Label)
	}
	// c is the published key that a new pair replaces, on its root card
	c := b.Certifier
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
	}
	software := softwareBirth(b)
	switch {
	case software:
		lines = append(lines,
			fmt.Sprintf("makes the two main keys of a key for software on two root cards: %s to publish and %s as its standby", esc(published.Label), esc(standby.Label)),
			fmt.Sprintf("each key names the release address and no person; %s certifies %s; the trust set gets the keyring file of both public keys", esc(published.Label), esc(standby.Label)),
			"apply runs it at a terminal, with --revocation-dir")
	case c != nil:
		lines = append(lines,
			fmt.Sprintf("makes two new main keys on two root cards: %s to publish and %s as its standby", esc(published.Label), esc(standby.Label)),
			fmt.Sprintf("they replace your published key %s (%s), which certifies both on its root card %s, serial %s, row %d, slot %s",
				esc(c.Label), esc(c.Fingerprint), esc(c.Card), esc(c.Serial), c.Row, esc(c.Slot)),
			fmt.Sprintf("%s certifies %s; both the key %s and the key %s are valid until the overlap ends", esc(published.Label), esc(standby.Label), esc(c.Label), esc(published.Label)),
			"apply runs it at a terminal, with --revocation-dir; the three root cards are plugged in at the same time")
	case adopted != "":
		lines = append(lines,
			fmt.Sprintf("makes two new main keys on two root cards: %s to publish and %s as its standby", esc(published.Label), esc(standby.Label)),
			fmt.Sprintf("your main key of today, %s (%s), certifies both, and %s certifies %s", adopted, esc(b.Adopted.Fingerprint), esc(published.Label), esc(standby.Label)),
			"apply runs it at a terminal, with --key-dir and --revocation-dir")
	default:
		lines = append(lines,
			fmt.Sprintf("makes your first two main keys on two root cards: %s to publish and %s as its standby", esc(published.Label), esc(standby.Label)),
			fmt.Sprintf("your root file says that you had no key before: no other key certifies %s, and %s certifies %s", esc(published.Label), esc(published.Label), esc(standby.Label)),
			"apply runs it at a terminal, with --revocation-dir")
	}
	lines = append(lines, "have ready:")
	for _, k := range b.Keys {
		lines = append(lines, fmt.Sprintf("  the root card %s, serial %s, and its sealed file %s", esc(k.Card), esc(k.Serial), esc(k.SealedFile.Path)))
	}
	if c != nil {
		lines = append(lines, fmt.Sprintf("  the root card %s, serial %s, and its PIN", esc(c.Card), esc(c.Serial)))
	}
	if adopted != "" {
		lines = append(lines, fmt.Sprintf("  the key file of %s and its passphrase", adopted))
	}
	for _, k := range b.Keys {
		lines = append(lines, newKeyWords(k)...)
	}
	lines = append(lines, "you are asked for:")
	if adopted != "" {
		lines = append(lines, fmt.Sprintf("  the passphrase of the key file of %s", adopted))
	}
	if c != nil {
		lines = append(lines,
			"  the passphrase of the sealed file of each new root card",
			fmt.Sprintf("  the PIN of the root card %s, once", esc(c.Card)),
			"  the PIN of each new root card, once; the factory PIN is never sent")
	} else {
		lines = append(lines,
			"  the passphrase of the sealed file of each root card",
			"  the PIN of each root card, once; the factory PIN is never sent")
	}
	lines = append(lines,
		fmt.Sprintf("signatures: %d; none can be fixed before the keys are born, so each is derived from a key made in this ceremony", len(p.MainKeySignatures)))
	lines = append(lines, p.mainSignatureWords()...)
	lines = append(lines, fmt.Sprintf("the certifications (%s) end after %d months", kindOpenPGPVouch, certificationLives),
		fmt.Sprintf("touches: %d; a card blinks while it waits for your touch", p.Touches))
	for _, k := range b.Keys {
		steps, signatures := cardTouches(k, p.MainKeySignatures)
		lines = append(lines, fmt.Sprintf("  card %s: %d, of them %d to set up the key (%s) and %d for signatures",
			esc(k.Card), steps+signatures, steps, jsonset.Escape(strings.Join(k.CardSteps, ", ")), signatures))
	}
	if c != nil {
		_, certifies := cardTouches(files.MainKeyPlan{Label: c.Label}, p.MainKeySignatures)
		lines = append(lines, fmt.Sprintf("  card %s: %d, for signatures only; nothing on it is changed", esc(c.Card), certifies))
	}
	if adopted != "" {
		lines = append(lines, fmt.Sprintf("  the key %s is in a key file and needs no touch", adopted))
	}
	two := "two"
	if c != nil {
		two = "two new"
	}
	lines = append(lines,
		"  touches 1 and 2 prove the management keys of the "+two+" cards before an attempt is opened: one that is missed ends the run, changes no card and leaves nothing to close",
		"  a touch that is missed after them stops the birth",
		"a birth that stopped is never resumed: close it, and the next plan of a birth deletes its keys first")
	lines = append(lines, halfBornWords(b)...)
	lines = append(lines, leftBehindWords(b)...)
	switch {
	case software:
		lines = append(lines, "these keys sign no release by themselves: a signing key on a day-to-day card is bound below the published key in a ceremony of its own, after this one")
	case adopted != "" || c != nil:
		lines = append(lines, p.overlapWords()...)
		lines = append(lines, "a new encryption key and new daily keys under the new published key come later, each in a ceremony of its own")
	default:
		lines = append(lines, "your daily keys and your encryption key come later, each in a ceremony of its own")
	}
	lines = append(lines, "writes into the bundle:")
	for _, w := range b.Writes {
		lines = append(lines, "  "+jsonset.Escape(w))
	}
	if c != nil {
		lines = append(lines,
			"copies unchanged into the new trust set every other file of the present one: the .pgp and .asc of each other main key, revoked ones too, and each vouch file")
	}
	lines = append(lines, "writes these revocation files to a folder apart from the bundle and the cards:")
	for _, f := range b.RevocationFiles {
		lines = append(lines, "  "+jsonset.Escape(f))
	}
	return append(lines, p.leftAndWanted()...)
}

// standbyWords are [PlanOut.mainKeyWords] for the birth of one new standby. The words are Proposed.
func (p *PlanOut) standbyWords() []string {
	b, esc := p.MainKeyBirth, jsonset.EscapeExact
	k, c := b.Keys[0], b.Certifier
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("makes one new standby main key, %s, on the root card %s, serial %s", esc(k.Label), esc(k.Card), esc(k.Serial)),
		fmt.Sprintf("your published key %s (%s) certifies it on its root card %s, serial %s, row %d, slot %s",
			esc(c.Label), esc(c.Fingerprint), esc(c.Card), esc(c.Serial), c.Row, esc(c.Slot)),
	}
	if a := b.Adopted; a != nil {
		lines = append(lines, fmt.Sprintf("your adopted key %s (%s) certifies it too, from its key file", esc(a.Label), esc(a.Fingerprint)))
		if a.Ends != "" {
			lines = append(lines, fmt.Sprintf("the key %s itself ends at %s", esc(a.Label), esc(a.Ends)))
		}
	} else if b.NoEarlierKey {
		lines = append(lines, "no other key certifies it: you had no key before your first two main keys")
	} else {
		lines = append(lines, "your adopted key does not certify it, because it is revoked")
	}
	lines = append(lines,
		"have ready:",
		fmt.Sprintf("  the root card %s, serial %s, its PIN and its sealed file %s", esc(k.Card), esc(k.Serial), esc(k.SealedFile.Path)),
		fmt.Sprintf("  the root card %s, serial %s, and its PIN", esc(c.Card), esc(c.Serial)))
	if a := b.Adopted; a != nil {
		lines = append(lines, fmt.Sprintf("  the key file of %s and its passphrase", esc(a.Label)))
	}
	lines = append(lines, "  a folder for the revocation files (--revocation-dir), and a second place for a copy of them")
	lines = append(lines, newKeyWords(k)...)
	lines = append(lines, "you are asked for, in this order:",
		fmt.Sprintf("  the passphrase of the sealed file of the root card %s", esc(k.Card)),
		fmt.Sprintf("  the PIN of the root card %s, once", esc(c.Card)),
		fmt.Sprintf("  the PIN of the root card %s, once; the factory PIN is never sent", esc(k.Card)))
	if a := b.Adopted; a != nil {
		lines = append(lines, fmt.Sprintf("  the passphrase of the key file of %s", esc(a.Label)))
	}
	lines = append(lines,
		fmt.Sprintf("signatures: %d; each covers the new key, so none can be fixed before it is born", len(p.MainKeySignatures)))
	lines = append(lines, p.mainSignatureWords()...)
	steps, signatures := cardTouches(k, p.MainKeySignatures)
	_, certifies := cardTouches(files.MainKeyPlan{Label: c.Label}, p.MainKeySignatures)
	lines = append(lines,
		fmt.Sprintf("the certifications (%s) end after %d months", kindOpenPGPVouch, certificationLives),
		fmt.Sprintf("touches: %d; a card blinks while it waits for your touch", p.Touches),
		fmt.Sprintf("  card %s: %d, of them %d to set up the key (%s) and %d for signatures",
			esc(k.Card), steps+signatures, steps, jsonset.Escape(strings.Join(k.CardSteps, ", ")), signatures),
		"  one touch fewer when the slot holds the placeholder already",
		fmt.Sprintf("  card %s: %d, for signatures only; nothing on it is changed", esc(c.Card), certifies))
	if a := b.Adopted; a != nil {
		lines = append(lines, fmt.Sprintf("  the key %s is in a key file and needs no touch", esc(a.Label)))
	}
	lines = append(lines,
		fmt.Sprintf("  touch 1 proves the management key of the root card %s before an attempt is opened: when it is missed, the run ends, changes no card and leaves nothing to close",
			esc(k.Card)),
		"  a touch that is missed after it stops the birth",
		"a birth that stopped is never resumed: close it, and the next plan of a birth deletes its keys first")
	lines = append(lines, halfBornWords(b)...)
	lines = append(lines, leftBehindWords(b)...)
	lines = append(lines,
		"the published key, the day of the overlap and the daily keys stay as they are",
		"writes into the bundle:")
	for _, w := range b.Writes {
		lines = append(lines, "  "+jsonset.Escape(w))
	}
	lines = append(lines,
		"copies unchanged into the new trust set every other file of the present one: the .pgp and .asc of each other main key, revoked ones too, and each vouch file",
		fmt.Sprintf("writes the plan and the record of the ceremony into history/%s/", esc(p.Name)),
		"writes these revocation files to the folder of --revocation-dir, apart from the bundle and the cards; keep them in two places:")
	for _, f := range b.RevocationFiles {
		lines = append(lines, "  "+jsonset.Escape(f))
	}
	return append(lines, p.leftAndWanted()...)
}

// newKeyWords say of one key that is to be born where it goes, its end, its user IDs and what its card needs.
func newKeyWords(k files.MainKeyPlan) []string {
	esc := jsonset.EscapeExact
	lines := []string{
		fmt.Sprintf("key %s, %s: card %s, row %d, slot %s, %s, PIN %s, touch %s", esc(k.Label), esc(k.Role), esc(k.Card), k.Row, esc(k.Slot),
			jsonset.Escape(k.Algorithm), esc(k.PINPolicy), esc(k.TouchPolicy)),
		fmt.Sprintf("  made at %s, which fixes its fingerprint; ends %s", esc(k.Created), esc(k.Expires)),
	}
	for i, id := range k.UserIDs {
		mark := ""
		if i == 0 {
			mark = " (primary)"
		}
		lines = append(lines, fmt.Sprintf("  user ID %d: %s%s", i+1, jsonset.Escape(id), mark))
	}
	return append(lines, fmt.Sprintf("  the card needs %d tries left of its PIN, a PIN that you set, the slot %s, its sealed management key and firmware %s or later",
		k.Needs.PINTries, esc(k.Needs.Slot), esc(k.Needs.Firmware)))
}

// mainSignatureWords are the signatures of the plan, one line each, in the order of the run.
func (p *PlanOut) mainSignatureWords() []string {
	esc := jsonset.EscapeExact
	var lines []string
	for _, s := range p.MainKeySignatures {
		reason := ""
		if s.Reason != "" {
			reason = " (" + esc(s.Reason) + ")"
		}
		ends := ""
		if s.NotAfter != "" {
			ends = ", ends " + esc(s.NotAfter)
		}
		lines = append(lines, fmt.Sprintf("  %d: %s of %s%s by key %s%s", s.N, esc(s.Kind), esc(s.Subject), reason, esc(s.Key), ends))
	}
	return lines
}

// halfBornWords say of each key that the run deletes first.
func halfBornWords(b *files.MainKeyBirthPlan) []string {
	esc := jsonset.EscapeExact
	var lines []string
	for _, k := range b.Keys {
		h := k.HalfBorn
		if h == nil {
			continue
		}
		public := "public key not read, so only the card can say which key it is"
		if h.PublicKeySHA256 != "" {
			public = "public key SHA-256 " + esc(h.PublicKeySHA256)
		}
		before := "before the new keys"
		if len(b.Keys) == 1 {
			before = "before the new key"
		}
		lines = append(lines, fmt.Sprintf("%s: deletes the key %s that the stopped birth history/%s may have left on the card %s, serial %s, slot %s, %s",
			before, esc(h.Label), esc(h.Ceremony), esc(k.Card), esc(k.Serial), esc(k.Slot), public),
			"  that key is lost for good; the run asks for a confirmation of its own before it deletes")
		if h.PublicKeySHA256 == "" {
			lines = append(lines, "  ritueel cannot tell it from a finished key of another bundle, or of a newer copy of this bundle",
				"  if any birth ended well on this card after "+sinceOf(h.Ceremony)+", stop here")
		}
	}
	return lines
}

// leftBehindWords says of each key that the run does not delete, in the plan and at the end of the run.
func leftBehindWords(b *files.MainKeyBirthPlan) []string {
	esc := jsonset.EscapeExact
	var lines []string
	for _, l := range b.LeftBehind {
		public := "public key not read"
		if l.PublicKeySHA256 != "" {
			public = "public key SHA-256 " + esc(l.PublicKeySHA256)
		}
		lines = append(lines, fmt.Sprintf("not deleted: the key %s that the stopped birth history/%s may have left on the card %s, serial %s, slot %s, %s",
			esc(l.Label), esc(l.Ceremony), esc(l.Card), esc(l.Serial), esc(l.Slot), public),
			"  the root file names that card no more, so this key was not deleted and stays on that card",
			"  it is not a key of this bundle and nothing of it is published",
			"  when the card turns up, do not reset it: it may hold other root keys. Delete only this slot, and only when you know that no birth ended well there")
	}
	return lines
}

// overlapWords says when the overlap ends, how many days after the day of the ceremony that is, when the replaced key may be retired, and when that key
// ends by itself: the adopted key, or the published key that a new pair replaces. The reader of the plan held both times to their forms.
func (p *PlanOut) overlapWords() []string {
	b, esc := p.MainKeyBirth, jsonset.EscapeExact
	until := esc(b.OverlapUntil)
	day, _ := time.Parse(time.DateOnly, b.OverlapUntil)
	born := p.Time.UTC().Truncate(24 * time.Hour)
	ends := fmt.Sprintf("the overlap ends on %s, %d days after this ceremony", until, int(day.Sub(born)/(24*time.Hour)))
	if c := b.Certifier; c != nil {
		// the plan is refused when this key ends before the overlap does, so its own end needs no line
		return []string{
			ends,
			fmt.Sprintf("the key %s is ended only after that day, and only when signing, sign-in and encryption work under the new key", esc(c.Label)),
			fmt.Sprintf("keep the root card %s until then: with it you revoke the daily keys of the key %s when their card is lost", esc(c.Card), esc(c.Label)),
		}
	}
	adopted := esc(b.Adopted.Label)
	lines := []string{
		ends,
		fmt.Sprintf("the key %s is retired only after that day, and only when signing, sign-in and encryption work under the new key", adopted),
	}
	if b.Adopted.Ends == "" {
		return lines
	}
	lines = append(lines, fmt.Sprintf("the key %s itself ends at %s", adopted, esc(b.Adopted.Ends)))
	if end, err := planTime(b.Adopted.Ends); err == nil && end.Before(day) {
		lines = append(lines, fmt.Sprintf("the key %s ends BEFORE the overlap ends on %s: extend it, or it stops working early", adopted, until))
	}
	return lines
}
