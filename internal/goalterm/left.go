package goalterm

import (
	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/cloudkms"
)

// signingKeyLeft is the line of "Left to do" about a key in AWS KMS that a run left or may have left. ritueel does not ask
// AWS for it, so the line says how the key is known, which keys it is not, and when nothing is left.
func signingKeyLeft(l app.Left) string {
	place := "the account " + l.Account + ", Region " + l.Region
	remove := "The role " + l.Role + " schedules its deletion, with a waiting period of 30 days."
	if l.Key == "" {
		out := "a run may have left a key in AWS KMS, in " + place + ". Its name did not come back. It has the description “a signing key of ritueel: " +
			l.Name + "” and the tag " + cloudkms.TagOpenPGPCreated + " with the value " + l.Created + "."
		if l.Not != "" {
			out += " It is not " + l.Not + ", which a main key signed for."
		}
		return out + " When you find a key with both, ritueel does not use it, and it costs money until it is deleted. " + remove +
			" When no key has both, nothing is left. ritueel does not look into your account, so this line stays also then."
	}
	way := "ritueel does not use it."
	switch l.Why {
	case "stands":
		way = "ritueel keys make software goes on with it. When you do not want it, delete it."
	case "apply":
		way = "Another signing key signs already, so only ritueel apply goes on with this one. When you do not want it, delete it."
	case "entry":
		way = "The entry " + l.Name + " of this key in ritueel.yaml is gone or was changed. Put it back as it was, and ritueel keys make software goes on " +
			"with this key. When you do not want it, delete it."
	}
	return "a run left a key in AWS KMS, in " + place + ": " + l.Key + ". It costs money until it is deleted. " + way + " " + remove +
		" ritueel does not look into your account, so this line stays after that."
}
