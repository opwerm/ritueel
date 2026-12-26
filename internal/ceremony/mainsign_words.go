package ceremony

// The words of the root card signer of a run (mainsign.go).

// rootNoKey says what every stop of the signer leaves as it was, and rootNothing ends a refusal before the PIN is
// proven, which comes before anything is written.
const (
	rootNoKey   = "no key was changed on the root card"
	rootNothing = rootNoKey + " and nothing was written"
)

// RootStopPoint says where the work with the root card stopped.
type RootStopPoint string

// The points of a stop.
const (
	// RootStopPIN is a PIN that the card was given and did not take, or may not have taken.
	RootStopPIN RootStopPoint = "pin"
	// RootStopOpen is a card that did not open again for its signatures.
	RootStopOpen RootStopPoint = "open"
	// RootStopNotAsked is a signature that the card was not asked for.
	RootStopNotAsked RootStopPoint = "not-asked"
	// RootStopTouch is a card that gave no signature after ten seconds or more.
	RootStopTouch RootStopPoint = "missed-touch"
	// RootStopRefused is a card that refused to sign.
	RootStopRefused RootStopPoint = "refused"
	// RootStopBadSignature is a signature that the published key does not verify.
	RootStopBadSignature RootStopPoint = "bad-signature"
	// RootStopUnknown is a signature without an answer: it may have been made.
	RootStopUnknown RootStopPoint = "unknown"
)

// rootStopWords says what a stop at the point means.
func rootStopWords(at RootStopPoint) string {
	switch at {
	case RootStopPIN:
		return "the PIN is not sent again"
	case RootStopOpen:
		return "nothing was signed after it, and the PIN is not sent again"
	case RootStopNotAsked:
		return "the root card was not asked to sign: it was pulled out, the PIN was lost or the run was interrupted, and nothing was signed"
	case RootStopTouch:
		return "the root card gave no signature: nobody touched it in time, or it no longer held the PIN; no signature was made, and it is not asked for again"
	case RootStopRefused:
		return "the root card refused to sign; no signature was made, and it is not asked for again"
	case RootStopBadSignature:
		return "the signature of the root card does not verify with the published key, so it is not used, and no other one is made"
	}
	return "it is not known whether the root card signed: its answer did not come, and the card may have been pulled out; no signature is made again"
}
