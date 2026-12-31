package ceremony

import (
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
)

// What status warns about of what ends under the published key. It is read from what [Find] read for a renewal, so that
// status and apply have one rule of what is renewed.

// RenewalEnd is one signed thing of the published key that has an end and that its holder wants to stay alive: the
// binding of a subkey or the certification of the standby.
type RenewalEnd struct {
	// Object is the object of the change as the plan of a renewal names it: delegations/NAME, ROOT/encryption or
	// vouches/NAME. Key is the fingerprint of what is signed.
	Object, Key string
	// End is the end that the binding or the certification states now.
	End time.Time
	// Encryption and Certification say which of the three it is; neither is set for a subkey that signs or
	// authenticates.
	Encryption, Certification bool
	// NotRenewed is "" when a renewal signs it again, and else the code of why it does not: [ReasonRenewalRequestNeeded]
	// or [ReasonRenewalNotRecorded].
	NotRenewed string
}

// StandbyVisit returns the card file of the live standby's root card and the end of the standby key, which only that
// card extends (record 0008, rule 39). ok is false without such a key and such a file.
func (f *Found) StandbyVisit() (card string, end time.Time, ok bool) {
	if f == nil {
		return "", time.Time{}, false
	}
	return f.standbyCard, f.standbyEnd, f.standbyCard != ""
}

// KeyFileAdvice says, when what is next is a renewal that the key file signs, what a person can do who cannot run it
// now, since it goes before the other steps: bring the key file, or take out the wanted file of what ends and is not
// wanted any more. It is "" for every other case.
func (f *Found) KeyFileAdvice() string {
	if f == nil || !f.renewalNow || f.renewal == nil || !f.renewal.byFile {
		return ""
	}
	words := "a renewal is due and goes first, and only your key file signs it: bring the key directory"
	due, _, err := f.renewal.at4(f.renewal.at)
	if err != nil {
		return words
	}
	var out []string
	for _, t := range due {
		verb := " ends "
		if !t.end.After(f.renewal.at) {
			verb = " ended "
		}
		switch {
		case t.file != nil:
			out = append(out, jsonset.EscapeExact(t.file.Path)+" (its subkey"+verb+timeText(t.end)+")")
		case f.Root != nil && t.object == f.Root.Name+files.EncryptionObjectSuffix:
			out = append(out, "the line encryption: true of "+jsonset.EscapeExact(f.Root.File.Path)+" (your encryption key"+verb+timeText(t.end)+")")
		}
	}
	if len(out) > 0 {
		words += ". If you do not want what ends any more, take it out of your wanted files and run ritueel apply again: " + strings.Join(out, "; ")
		if slices.ContainsFunc(due, func(t renewalThing) bool { return t.self }) {
			words += ". Your key itself is due too, by its own end: taking files out does not end that, and only the key file renews it"
		}
	}
	return words
}

// KeyEnd returns the object of the active main key itself, roots/LABEL, and its end, which a renewal extends like
// what stands under the key. ok is false for a key with no end and where no renewal is judged.
func (f *Found) KeyEnd() (object string, end time.Time, ok bool) {
	if f == nil || f.renewal == nil {
		return "", time.Time{}, false
	}
	for _, t := range f.renewal.things {
		if t.self {
			return t.object, t.end.UTC(), true
		}
	}
	return "", time.Time{}, false
}

// RenewalEnds returns what of the published key has an end. A binding of a lost card, one that the wanted files ask for
// no more and the certification of a standby that has ended are not among them: nothing is to be done for them. It is
// empty when the published key is not the active main key.
func (f *Found) RenewalEnds() []RenewalEnd {
	if f == nil || f.renewal == nil {
		return nil
	}
	var out []RenewalEnd
	for _, t := range f.renewal.things {
		if t.self {
			continue // [Found.KeyEnd] says it: status has a finding of the key itself
		}
		switch t.code {
		case "", ReasonRenewalRequestNeeded, ReasonRenewalNotRecorded:
		default:
			continue
		}
		if s := t.standby; s != nil && !s.keyEnd.IsZero() && !s.keyEnd.After(f.renewal.at) {
			continue
		}
		e := RenewalEnd{Object: t.object, Key: t.key, End: t.end.UTC(), Certification: t.standby != nil, NotRenewed: t.code}
		e.Encryption = f.Root != nil && t.object == f.Root.Name+files.EncryptionObjectSuffix
		out = append(out, e)
	}
	return out
}
