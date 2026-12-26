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
		return []string{files.OneKeyBirthNotBuilt, "plan digest " + esc(p.SHA256)}
	}
	published, standby := b.Keys[0], b.Keys[1]
	adopted := esc(b.Adopted.Label)
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("makes two new main keys on two root cards: %s to publish and %s as its standby", esc(published.Label), esc(standby.Label)),
		fmt.Sprintf("your main key of today, %s (%s), certifies both, and %s certifies %s", adopted, esc(b.Adopted.Fingerprint), esc(published.Label), esc(standby.Label)),
		"apply runs it at a terminal, with --key-dir and --revocation-dir",
		"have ready:",
	}
	for _, k := range b.Keys {
		lines = append(lines, fmt.Sprintf("  the root card %s, serial %s, and its sealed file %s", esc(k.Card), esc(k.Serial), esc(k.SealedFile.Path)))
	}
	lines = append(lines, fmt.Sprintf("  the key file of %s and its passphrase", adopted))
	for _, k := range b.Keys {
		lines = append(lines,
			fmt.Sprintf("key %s, %s: card %s, row %d, slot %s, %s, PIN %s, touch %s", esc(k.Label), esc(k.Role), esc(k.Card), k.Row, esc(k.Slot),
				jsonset.Escape(k.Algorithm), esc(k.PINPolicy), esc(k.TouchPolicy)),
			fmt.Sprintf("  made at %s, which fixes its fingerprint; ends %s", esc(k.Created), esc(k.Expires)))
		for i, id := range k.UserIDs {
			mark := ""
			if i == 0 {
				mark = " (primary)"
			}
			lines = append(lines, fmt.Sprintf("  user ID %d: %s%s", i+1, jsonset.Escape(id), mark))
		}
		lines = append(lines, fmt.Sprintf("  the card needs %d tries left of its PIN, a PIN that you set, the slot %s, its sealed management key and firmware %s or later",
			k.Needs.PINTries, esc(k.Needs.Slot), esc(k.Needs.Firmware)))
	}
	lines = append(lines,
		"you are asked for:",
		fmt.Sprintf("  the passphrase of the key file of %s", adopted),
		"  the passphrase of the sealed file of each root card",
		"  the PIN of each root card, once; the factory PIN is never sent",
		fmt.Sprintf("signatures: %d; none can be fixed before the keys are born, so each is derived from a key made in this ceremony", len(p.MainKeySignatures)))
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
	lines = append(lines, fmt.Sprintf("the certifications (%s) end after %d months", kindOpenPGPVouch, certificationLives),
		fmt.Sprintf("touches: %d; a card blinks while it waits for your touch", p.Touches))
	for _, k := range b.Keys {
		steps, signatures := cardTouches(k, p.MainKeySignatures)
		lines = append(lines, fmt.Sprintf("  card %s: %d, of them %d to set up the key (%s) and %d for signatures",
			esc(k.Card), steps+signatures, steps, jsonset.Escape(strings.Join(k.CardSteps, ", ")), signatures))
	}
	lines = append(lines,
		fmt.Sprintf("  the key %s is in a key file and needs no touch", adopted),
		"a birth that stopped is never resumed: close it, and the next plan of a birth deletes its keys first")
	for _, k := range b.Keys {
		h := k.HalfBorn
		if h == nil {
			continue
		}
		public := "public key not read, so only the card can say which key it is"
		if h.PublicKeySHA256 != "" {
			public = "public key SHA-256 " + esc(h.PublicKeySHA256)
		}
		lines = append(lines, fmt.Sprintf("before the new keys: deletes the key %s that the stopped birth history/%s may have left on the card %s, serial %s, slot %s, %s",
			esc(h.Label), esc(h.Ceremony), esc(k.Card), esc(k.Serial), esc(k.Slot), public),
			"  that key is lost for good; the run asks for a confirmation of its own before it deletes")
		if h.PublicKeySHA256 == "" {
			lines = append(lines, "  ritueel cannot tell it from a finished key of another bundle, or of a newer copy of this bundle",
				"  if any birth ended well on this card after "+sinceOf(h.Ceremony)+", stop here")
		}
	}
	lines = append(lines, leftBehindWords(b)...)
	lines = append(lines, p.overlapWords()...)
	lines = append(lines,
		"a new encryption key and new daily keys under the new published key come later, each in a ceremony of its own",
		"writes into the bundle:")
	for _, w := range b.Writes {
		lines = append(lines, "  "+jsonset.Escape(w))
	}
	lines = append(lines, "writes these revocation files to a folder apart from the bundle and the cards:")
	for _, f := range b.RevocationFiles {
		lines = append(lines, "  "+jsonset.Escape(f))
	}
	return append(lines, p.leftAndWanted()...)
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

// overlapWords says when the overlap ends, how many days after the day of the ceremony that is, when the adopted key may be retired, and when that key
// ends by itself. The reader of the plan held both times to their forms.
func (p *PlanOut) overlapWords() []string {
	b, esc := p.MainKeyBirth, jsonset.EscapeExact
	adopted, until := esc(b.Adopted.Label), esc(b.OverlapUntil)
	day, _ := time.Parse(time.DateOnly, b.OverlapUntil)
	born := p.Time.UTC().Truncate(24 * time.Hour)
	lines := []string{
		fmt.Sprintf("the overlap ends on %s, %d days after this ceremony", until, int(day.Sub(born)/(24*time.Hour))),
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
