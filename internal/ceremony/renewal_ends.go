package ceremony

import (
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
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

// RenewalEnds returns what of the published key has an end. A binding of a lost card, one that the wanted files ask for
// no more and the certification of a standby that has ended are not among them: nothing is to be done for them. It is
// empty when the published key is not the active main key.
func (f *Found) RenewalEnds() []RenewalEnd {
	if f == nil || f.renewal == nil {
		return nil
	}
	var out []RenewalEnd
	for _, t := range f.renewal.things {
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
