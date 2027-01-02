package stophelp

import "slices"

// Entry is one help code. What, Kept and Do are what happened, what is unchanged and what to do, for a
// person who stands there with a card in the hand. Reasons are the reason codes of the engine that lead
// here; Stops are the points where the work with a root card stops, which carry no reason code. An entry
// with neither is a stop that the engine tells in words only, or that the person finds.
type Entry struct {
	Code, What, Kept, Do string
	Reasons, Stops       []string
}

// Entries returns the table, in the order of docs/help.md. The caller gets a copy.
func Entries() []Entry {
	out := slices.Clone(table)
	for i := range out {
		out[i].Reasons = slices.Clone(out[i].Reasons)
		out[i].Stops = slices.Clone(out[i].Stops)
	}
	return out
}

// ForReason returns the entry of a reason code. There is none for a code of [NotMet].
func ForReason(reason string) (Entry, bool) {
	return find(func(e Entry) bool { return slices.Contains(e.Reasons, reason) })
}

// ForStop returns the entry of a stop point of the work with a root card.
func ForStop(point string) (Entry, bool) {
	return find(func(e Entry) bool { return slices.Contains(e.Stops, point) })
}

func find(is func(Entry) bool) (Entry, bool) {
	all := Entries()
	if i := slices.IndexFunc(all, is); i >= 0 {
		return all[i], true
	}
	return Entry{}, false
}

// NotMet returns the reason codes that no person meets as a stop, each with why.
func NotMet() map[string]string {
	const (
		leftOut = "a line of a plan that says what it leaves out; the plan goes on"
		revokes = "why a key is revoked, which is chosen or written; it is not a stop"
		signs   = "a stop of sign release, which runs in a release workflow with no person there"
	)
	return map[string]string{
		"declined":              "the person said no at the confirmation, so they know why nothing happened",
		"unexpected-file":       "a notice of the history check, which ends well",
		"renewal-due":           leftOut,
		"encryption-not-wanted": leftOut,
		"delegation-not-wanted": leftOut,
		"subkey-not-recorded":   leftOut,
		"standby-ended":         leftOut,
		"request-needed":        leftOut,
		"no-longer-valid":       "words of a plan about a name on a key; it is not a stop",
		"compromised":           revokes,
		"superseded":            revokes,
		"retired":               revokes,
		"cessation":             revokes,
		"no-reason":             revokes,
		"root-removal":          "the kind of a file that takes a root key off a list; it is not a stop",
		"signing-key-missing":   signs,
		"signing-key-unbound":   signs,
		"signing-key-revoked":   signs,
		"signing-key-ended":     signs,
		"main-key":              signs,
		"main-key-revoked":      signs,
		"main-key-ended":        signs,
		"public-key-file":       signs,
		"release-file":          signs,
		"output-file":           signs,
		"kms-access-denied":     signs,
		"kms-multi-region":      signs,
		"kms-signature":         signs,
	}
}

var table = []Entry{
	{
		Code: "touch-late",
		What: "The touch came too late. A card waits about 15 seconds for a touch.",
		Kept: "Nothing that you use is lost, and nothing is published. The plans that are done stay done.",
		Do: "Go on with the same step if ritueel offers it: it starts again from its first touch. " +
			"If ritueel says that a plan is open, end that plan as the message says, and make it again. " +
			"Touch the card that blinks, on its gold contact.",
		Stops: []string{"missed-touch"},
	},
	{
		Code: "card-unplugged",
		What: "A card was unplugged, or did not answer, while ritueel needed it.",
		Kept: "Nothing that you use is lost, and nothing is published. The card may have signed once " +
			"before it went away. ritueel does not ask it for that signature again.",
		Do: "Plug the same card in again. Go on with the same step if ritueel offers it. " +
			"If ritueel says that a plan is open, end that plan as the message says, and make it again.",
		Stops: []string{"not-asked", "open", "unknown"},
	},
	{
		Code: "fingerprint-differs",
		What: "The fingerprints differ. The request file is not from the key that the service showed you.",
		Kept: "Your root signed nothing, and nothing is published.",
		Do: "Do not use this file. End this plan. Make a new request on the service, bring it here yourself " +
			"and compare the fingerprints again. If they differ again, find out who can change the file on " +
			"its way to you, before you sign anything.",
	},
	{
		Code:  "card-refused",
		What:  "A root card refused to sign.",
		Kept:  "That signature was not made. Nothing is published.",
		Do:    "Read the message. Do not reset the card: a reset erases its keys.",
		Stops: []string{"refused"},
	},
	{
		Code: "pin-wrong",
		What: "A card did not take a PIN or a PUK.",
		Kept: "Your keys are still there. One try of that PIN or PUK may be used. A card blocks it after a " +
			"few wrong tries.",
		Do: "Do not guess. Read the message before you run the step again: it can send the same PIN and use " +
			"another try. The message names the card and the PIN. It is not the PIN that you use for websites.",
		Reasons: []string{"wrong-pin"},
		Stops:   []string{"pin"},
	},
	{
		Code: "pin-few-tries",
		What: "A PIN or a PUK of this card has too few tries left, so ritueel did not send it.",
		Kept: "This stop used no try. The keys on the card are still there.",
		Do: "One try left? Stop and look up the PIN before you type again. " +
			"Use the PIN or the PUK once, correctly, with the tool of the card maker: that gives the tries " +
			"back. For the PIN of a root card with two tries left, ritueel cards check-pin does the same. If you are not sure of it, do " +
			"not try. Do not reset the card: a reset erases its keys.",
		Reasons: []string{"pin-tries-low"},
	},
	{
		Code: "pin-locked",
		What: "A root card is locked. Its PIN was wrong too often, and the card takes no PIN now.",
		Kept: "Your keys are still on the card. The lock signed nothing and changed no key.",
		Do: "Unlock the card with `ritueel cards unlock CARD`: you type the passphrase of its locked file and choose a new PIN, and the keys stay. " +
			"If the message says that the card cannot be unlocked, or the locked file or its passphrase is gone, the card counts as lost: " +
			"use your other root card and follow the guide for a lost root card. Do not reset the card: a reset erases its keys.",
		Reasons: []string{"pin-locked", "puk-locked"},
	},
	{
		Code: "pin-factory",
		What: "The card, or what was typed, still has a value from the factory.",
		Kept: "ritueel did not send it, and no try is used.",
		Do: "Set your own PIN, PUK and management key as the message says. Then run the step again. " +
			"Keep them where you will find them.",
		Reasons: []string{"pin-default"},
	},
	{
		Code: "pin-not-sent",
		What: "ritueel did not send a PIN or a PUK to the card.",
		Kept: "This stop used no try. Your keys are still there.",
		Do: "Read the message: it says why, such as two new values that differ, a value that the card does not take, or a value " +
			"that ritueel keeps in a locked file and you never type.",
		Reasons: []string{"pin-not-sent"},
	},
	{
		Code:    "card-missing",
		What:    "ritueel did not find the card that it needs.",
		Kept:    "Your keys are still there. Another card is only asked which card it is, and gets no PIN.",
		Do:      "Plug in the card that the message names, with its serial number. Then run the step again.",
		Reasons: []string{"card-unknown"},
	},
	{
		Code: "card-busy",
		What: "Another program is using the card.",
		Kept: "The card and its keys are as they were.",
		Do: "Close that program. For GnuPG run `gpgconf --kill scdaemon`, or end the smart card service of " +
			"the computer. Then run the step again.",
		Reasons: []string{"card-held"},
	},
	{
		Code:    "card-not-usable",
		What:    "This card cannot do what the plan needs: it is too old, or a touch setting is fixed.",
		Kept:    "No key was made or loaded on it. Its keys are still there.",
		Do:      "Use another card. Do not reset this one to force it: a reset erases its keys.",
		Reasons: []string{"firmware-old", "touch-fixed"},
	},
	{
		Code: "card-not-empty",
		What: "A place on the card that ritueel needs is not empty.",
		Kept: "What is on the card stays there. ritueel does not write over it.",
		Do: "Use an empty card. Do not reset this one before you know what is on it: a reset erases its " +
			"keys. ritueel takes a card for root keys only when all its places for keys are empty.",
		Reasons: []string{"slot-occupied"},
	},
	{
		Code: "card-not-for-this",
		What: "ritueel does not use this card, or this name, for this step.",
		Kept: "Nothing is written to the card.",
		Do: "The message says why: the card was lost before, it belongs to an older key, it is a root card, " +
			"it was set up with other keys, it holds other keys than your records name, " +
			"or the name was used before. Take the card or write the new name that it asks for.",
		Reasons: []string{"card-keys-differ", "card-of-other-keys", "lost-card", "old-card", "root-card", "root-card-as-day-card", "name-bound-under-an-earlier-key"},
	},
	{
		Code: "card-file",
		What: "A card file in your bundle, or the card name that you gave, does not fit.",
		Kept: "Your cards are not touched.",
		Do: "Read the message. It names the file, or the serial numbers. Correct the card file or give the " +
			"serial number.",
		Reasons: []string{"card-file-invalid", "card-serial-twice", "card-name-of-two-cards", "no-such-card"},
	},
	{
		Code: "passphrase-wrong",
		What: "A passphrase did not open a file, or the file is damaged.",
		Kept: "No key file is changed.",
		Do: "Type it again with care, and check the keyboard layout. ritueel cannot find or reset a " +
			"passphrase. Try another copy of the file too. Keep every copy.",
		Reasons: []string{"wrong-passphrase", "passphrase-wrong"},
	},
	{
		Code:    "passphrase-not-accepted",
		What:    "The new passphrase is not accepted.",
		Kept:    "No key file that you had is changed.",
		Do:      "The message says why. Choose another passphrase that fits, and start the step again.",
		Reasons: []string{"passphrase-refused", "pair-passphrase"},
	},
	{
		Code: "old-backup",
		What: "The backup of an older encryption key did not open.",
		Kept: "Nothing was sent to the card. It keeps the old key, which still reads your old mail.",
		Do: "Keep this card as it is. Check the passphrase. Take the backup from an earlier commit or " +
			"another copy of the bundle, or load another card.",
		Reasons: []string{"old-backup-unopened"},
	},
	{
		Code: "key-folder",
		What: "The key folder is not the one that this step needs, or a file in it cannot be used.",
		Kept: "No key in the folder is written over.",
		Do: "Give an empty folder for new keys. For a key that you have, give its own folder or a copy that " +
			"passed the check.",
		Reasons: []string{"key-dir", "key-exists", "key-file"},
	},
	{
		Code:    "output-folder",
		What:    "ritueel cannot write to the folder that you gave for new files.",
		Kept:    "Nothing in that folder is written over.",
		Do:      "Give an empty folder that you can write to, outside the bundle. The message says what is wrong.",
		Reasons: []string{"out-dir", "pair-exists", "revocation-dir", "revocation-exists"},
	},
	{
		Code:    "recovery-pair",
		What:    "A file of a recovery pair is damaged, or belongs to another pair.",
		Kept:    "The files of the pair are not changed.",
		Do:      "Take the right file, or another copy of it. Keep every copy that you have.",
		Reasons: []string{"pair-file", "pair-other", "pair-public"},
	},
	{
		Code: "revocation-file",
		What: "A revocation file is not the one that is needed, or cannot be read.",
		Kept: "This stop revoked no key.",
		Do: "Take the file that was made at the birth of this key, for the reason that you chose. If you " +
			"were checking a copy, keep the original and make the copy again.",
		Reasons: []string{
			"revocation-file", "revocation-other-key", "revocation-reason", "revocation-not-of-birth",
			"revocation-mismatch", "revocation-invalid",
		},
	},
	{
		Code: "other-root-card",
		What: "The other root card of the company must sign, and ritueel cannot use it.",
		Kept: "This stop revoked no key and added none.",
		Do: "If you have the other root card, plug it in and run the same command again. If you were adding a " +
			"root key and the other card is lost, revoke the key of that card first with `ritueel revoke`. If you " +
			"have no root card left, no command can take the root away from its users. The message says what you " +
			"do by hand.",
		Reasons: []string{"last-root", "root-absent"},
	},
	{
		Code: "revoke-finds-nothing",
		What: "ritueel found nothing on that card that it can revoke.",
		Kept: "Nothing is revoked.",
		Do: "If the card is lost or stolen, do not stop here. Check the name or serial number of the card, " +
			"read the message, and see what `ritueel status` says.",
		Reasons: []string{"nothing-to-revoke"},
	},
	{
		Code: "key-not-to-end",
		What: "A day-to-day key that you named cannot be ended or added in this run.",
		Kept: "Nothing is ended, and nothing is added.",
		Do: "Compare the fingerprint with what `ritueel keys publish --find-older` shows. The message says whether " +
			"the key has ended already, belongs to another main key, or is not where ritueel looked for it.",
		Reasons: []string{"already-ended", "no-such-key", "two-main-keys"},
	},
	{
		Code: "key-not-to-add",
		What: "A key that a server has cannot be added to your public key.",
		Kept: "Nothing is added. Your public key is as it was.",
		Do: "Read the message. Is the key in your own copy already? Then leave it out. Can the file not be read? " +
			"Then make it again with `ritueel keys publish --find-older` and `--save`. A key with an old, weak " +
			"signature is added only by a run that ends it too.",
		Reasons: []string{"certificate-full", "found-file", "key-in-your-copy", "weak-binding"},
	},
	{
		Code: "export-file",
		What: "The exported key file cannot be used.",
		Kept: "Your own OpenPGP program and your key are as they were. Keep the key there.",
		Do: "Export the secret key of the one right key again. Save it outside the bundle and outside its " +
			"repository.",
		Reasons: []string{"import-refused", "import-key-differs", "import-in-bundle", "primary-no-secret"},
	},
	{
		Code: "old-key-needs-change",
		What: "Something on your existing key stops ritueel from signing it.",
		Kept: "Your key is as it was. Keep it in your own OpenPGP program.",
		Do: "Change what the message names in your own OpenPGP program, export the key again and make the " +
			"plan again. If the message says that the key may be revoked, check that first.",
		Reasons: []string{
			"adoption-limit", "adoption-refused", "extension-refused", "no-live-user-id", "revocation-unread",
			"template-ambiguous", "uncounted-newer", "user-id-existing", "user-id-local",
		},
	},
	{
		Code: "written-file",
		What: "Something that is written in your bundle does not fit.",
		Kept: "Nothing is signed for it.",
		Do:   "The message names the file and the line or the value. Correct it and make the plan again.",
		Reasons: []string{
			"binding-refused", "birth-not-due", "expiry-bound", "test-mark-changed", "test-mark-user-id",
			"user-id-not-live", "user-id-text",
		},
	},
	{
		Code: "key-ended",
		What: "A key has ended, ends soon, is revoked, or is not in your public key.",
		Kept: "An old encryption key still reads what was sent to it. Do not delete it or reset its card.",
		Do: "Read the message. It says whether a new key is needed and what to write for one. Keep the old " +
			"card.",
		Reasons: []string{"key-ending", "key-expired", "key-not-in-certificate", "key-revoked"},
	},
	{
		Code: "half-made-key",
		What: "An earlier run stopped while it made a key, and a half made key may be left.",
		Kept: "The keys that you used before are not touched. ritueel does not go on with the half made key.",
		Do: "Read the message. It names the card or the label, and what to write in the root file. Do not " +
			"reset a card that holds a key you use.",
		Reasons: []string{"birth-stopped"},
	},
	{
		Code: "root-key-returns",
		What: "A root key that left the root, or the label of one, came back.",
		Kept: "The root keys that you have are not touched. A key that left never comes back.",
		Do: "If you are adding a root key, give it a label that no root key had before, and let a card make it. " +
			"If `ritueel check history` says this, do not edit or delete anything in the bundle, and compare it " +
			"with another copy.",
		Reasons: []string{"root-returns"},
	},
	{
		Code: "root-key-stays",
		What: "The day of an old root key is over, and ritueel does not end the key.",
		Kept: "Every root key counts as before, the old one too. Your yearly renewal goes on.",
		Do: "Run `ritueel status`. It names each service that still depends on the old key alone. Bring a new " +
			"request of that service over the same key and run `ritueel apply`. Another root key must sign it: " +
			"when the plan names the old one, name the other card with `--with CARD` and a reason. Take out " +
			"the wanted file of a service that is gone. Then run `ritueel apply` with the card of every root " +
			"key at hand, the old one too. When its card is lost, revoke the key instead.",
	},
	{
		Code: "plan-out-of-date",
		What: "The plan no longer fits: something changed, or too much time passed.",
		Kept: "This stop made no signature. Your keys are as they were.",
		Do: "Make the plan again and read it. If ritueel says that a plan is open, end that one first, as " +
			"the message says.",
		Reasons: []string{
			"bundle-changed", "expiry-passed", "export-changed", "plan-differs", "plan-stale", "plan-too-old",
			"plan-used", "wanted-changed",
		},
	},
	{
		Code:    "other-version",
		What:    "A file or a plan is from another version of ritueel.",
		Kept:    "The file is not changed, and your keys are as they were.",
		Do:      "Use the copy of ritueel that made it, or a newer one. Do not edit the file.",
		Reasons: []string{"pair-version", "plan-version", "record-version-unknown", "version-unsupported"},
	},
	{
		Code:    "clock-wrong",
		What:    "The clock of this computer does not fit the plan or the key.",
		Kept:    "This stop made no signature.",
		Do:      "Set the date and time right. Then make the plan again.",
		Reasons: []string{"clock-behind", "time-before-key"},
	},
	{
		Code: "bundle-busy",
		What: "Another ritueel works in this bundle at this moment.",
		Kept: "Nothing is changed. The other one goes on.",
		Do: "Wait until the other ritueel has ended, or end it, and start the step again. If you have two " +
			"windows open, close one of them.",
		Reasons: []string{"bundle-in-use"},
	},
	{
		Code: "plan-open",
		What: "An earlier plan stopped and is still open.",
		Kept: "The plans that are done stay done. What the open plan made may still be in the bundle and " +
			"the key folder.",
		Do: "End the open plan first: `ritueel close`, with the name that the message gives. Then make a " +
			"new plan. If it cannot be ended, keep everything as it is and ask the project for help, " +
			"with no secret in your question.",
		Reasons: []string{"attempt-open", "unfinished-ceremony"},
	},
	{
		Code: "plan-stopped",
		What: "A plan stopped in the middle.",
		Kept: "The plans that are done stay done, and nothing is published. What this plan made so far " +
			"stays where it is.",
		Do: "Read the message. It says what is there now and how to end the plan. Do not delete files " +
			"unless it says that you may.",
		Reasons: []string{"answer-stands"},
	},
	{
		Code: "request-missing",
		What: "A service has not brought its new request, and its certificate is due for renewal.",
		Kept: "This stop made no signature. The certificate of the service stays valid until its own end.",
		Do: "Ask each service that the message names for a new request for the same key, and put it into a " +
			"new folder under requests/. To go on without one, run `ritueel apply` with `--allow-missing` " +
			"and the name, as the message says.",
		Reasons: []string{"request-missing"},
	},
	{
		Code: "bundle-damaged",
		What: "A file of your bundle is missing, changed, or does not fit the others.",
		Kept: "This stop does not touch the keys on your cards. Whether a file is lost shows when you " +
			"compare with another copy.",
		Do: "Do not edit or delete anything in the bundle. Run `ritueel check history`, and compare with an " +
			"earlier commit or another copy.",
		Reasons: []string{
			"anchor-unknown", "attempt-damaged", "backup-missing", "backup-wrong", "chain-broken",
			"closing-name-taken", "file-digest", "file-missing", "file-unlisted", "files-stand", "fork",
			"history", "key-state", "personal-set-continuity", "personal-set-invalid", "record-invalid",
			"record-not-canonical", "record-off-chain", "sealed-secret-missing", "sealed-secret-wrong",
			"sealed-unlisted", "set-stands", "transcript-digest", "trust-sequence", "trust-set",
			"trust-set-unlisted", "unexpected-name",
		},
	},
	{
		Code: "not-your-bundle",
		What: "The bundle does not end with the record that you noted.",
		Kept: "Nothing is changed.",
		Do: "Check what you typed, and take the newest copy of the bundle. If both are right, do not trust " +
			"this bundle until you know why.",
		Reasons: []string{"last-digest"},
	},
	{
		Code:    "check-incomplete",
		What:    "A part of the check of your copy did not run.",
		Kept:    "Your key and your copy are as they were.",
		Do:      "Read the lines of the check, and do what they ask. Keep the original key until a copy passes.",
		Reasons: []string{"not-run"},
	},
	{
		Code:    "nothing-to-do",
		What:    "There is nothing here for this step to do.",
		Kept:    "Nothing is changed.",
		Do:      "Check the name and the bundle that you gave. The message says what ritueel found.",
		Reasons: []string{"already-resolved", "no-adoption", "no-attempt", "pin-not-locked"},
	},
	{
		Code: "not-built",
		What: "ritueel cannot do this for this bundle, this key or this part of a card.",
		Kept: "Nothing is changed.",
		Do: "Read the message. If a key or a card is lost or stolen, this stop does not protect you: end that " +
			"key another way, with your own tools and the revocation files that you keep.",
		Reasons: []string{
			"adopted-key", "ceremony-kind", "no-born-key", "not-personal", "part-not-built", "record-not-judged",
			"renewal-refused",
		},
	},
	{
		Code: "cloud-session",
		What: "The sign-in to AWS is missing, has ended, or is of another role than ritueel needs.",
		Kept: "This stop made no key and no signature. What was published before stays as it is.",
		Do: "Take a new session of the role that the message names, and check the name of the AWS profile. Then start " +
			"the step again. If ritueel says that a plan is open, end that plan first, as the message says.",
		Reasons: []string{"kms-session"},
	},
	{
		Code: "cloud-address",
		What: "A setting on this computer sends the calls for AWS to another address.",
		Kept: "ritueel asked that address nothing.",
		Do: "Take the setting away that the message names, and find out who made it. Whoever answers at another " +
			"address could show you a false key. Then start the step again.",
		Reasons: []string{"kms-address"},
	},
	{
		Code: "cloud-policy",
		What: "The rules of a key in AWS KMS let somebody do more than they may, or do not let the ceremony role sign.",
		Kept: "ritueel does not sign with a key that did not pass. It does not change its rules.",
		Do: "Read the message: it says which rule. Look in the audit trail who changed the rules and what the key " +
			"signed, before you change anything. Put the rules right with the admin role. Then start the step again. " +
			"If ritueel says that a plan is open, end that plan first, as the message says.",
		Reasons: []string{"extra-sign-principal", "kms-grants", "kms-policy-admin", "kms-policy-replica", "kms-policy-sign"},
	},
	{
		Code: "cloud-key",
		What: "A key in AWS KMS, or its replica, is not the one that ritueel expects, or cannot be used now.",
		Kept: "ritueel does not sign with a key that did not pass. It does not change or delete the key.",
		Do: "Read the message: it says what is different. Check the account and the two Regions in ritueel.yaml. If " +
			"somebody disabled the key or scheduled its deletion, stop that with the admin role and find out why. " +
			"If the key is another one, do not use it.",
		Reasons: []string{"kms-account", "kms-key-mismatch", "kms-key-spec", "kms-replica", "kms-state", "kms-tags"},
	},
	{
		Code: "limit-reached",
		What: "Your bundle or your key is larger than ritueel can take.",
		Kept: "Your keys and your bundle are as they were.",
		Do:   "Do not delete or shorten anything in the bundle. Tell the project which message you got.",
		Reasons: []string{
			"backup-too-large", "card-loads-full", "encryption-keys-full", "history-too-long",
			"renewal-too-large",
		},
	},
	{
		Code: "file-refused",
		What: "A request, an answer or a list of root keys did not pass a check.",
		Kept: "Nothing is signed from it, and a computer that checks a list keeps the list that it has.",
		Do: "Do not use it. The message says which check failed. Get a new one from whoever made it. If it " +
			"fails again, find out who can change it on its way to you.",
		Reasons: []string{
			"algorithm-unsupported", "ca-bundle-mismatch", "expired", "insufficient-signers", "issuer",
			"key-mismatch", "malformed", "policy", "possession-invalid", "profile", "proof-invalid",
			"removal-invalid", "request-mismatch", "request-refused", "rollback", "sequence-conflict",
			"signature-invalid", "store-not-allowed", "unknown-primary", "unknown-signer", "validity",
		},
	},
	{
		Code: "not-published",
		What: "`ritueel keys publish` stopped before it did what you asked.",
		Kept: "This stop sent no public key to a key server. Your keys are as they were.",
		Do: "Read the message. It says what stands in the way. Set that right and run `ritueel keys publish` " +
			"again.",
		Reasons: []string{
			"bundle-settings", "bundle-state", "file-exists", "in-bundle", "no-key-server", "no-public-key",
			"server-list", "server-silent", "test-key",
		},
	},
	{
		Code: "card-holds-key-in-use",
		What: "This card holds a key in use, so no part of it is reset.",
		Kept: "Nothing was deleted. The keys on the card are still there.",
		Do: "Replace or end the key first. To end a real key today, use ritueel revoke and then ritueel apply. " +
			"If it is ended on another computer, copy the newer folder here. A lost report does not end an " +
			"encryption key: it stays in use until a new one replaces it. If no root card works any more, publish " +
			"the stored revocation by hand and take the folder off the list.",
		Reasons: []string{"card-holds-key-in-use"},
	},
	{
		Code: "card-key-gone",
		What: "Your records name this card for a key in use, but ritueel does not see that key on it.",
		Kept: "Nothing was deleted.",
		Do: "Check that this is the card that your records mean. If the key is really gone from it, report the card " +
			"as lost. Then look at this page again. A lost report does not end an encryption key: it stays in use " +
			"until a new one replaces it.",
		Reasons: []string{"card-key-gone"},
	},
	{
		Code:    "card-in-plan",
		What:    "A stopped plan or an open ceremony names this card, or a card that ritueel cannot tell apart from it.",
		Kept:    "Nothing was deleted. The plan stays as it is.",
		Do:      "Go on with it, or end it. Then look at this page again.",
		Reasons: []string{"card-in-plan"},
	},
	{
		Code:    "card-folder-missing",
		What:    "A folder on your list cannot be read, and this card may belong to it.",
		Kept:    "Nothing was deleted.",
		Do:      "Bring the folder back from your backup, or take it off the list on purpose. Then look at this page again.",
		Reasons: []string{"card-folder-missing"},
	},
	{
		Code: "card-not-readable",
		What: "ritueel could not read all that it needs about this card.",
		Kept: "Nothing was deleted.",
		Do: "Close other programs that use the card, then look at this page again. A card that never says it can only " +
			"be handled with the tool of the card maker, and that tool does not know which keys are in use.",
		Reasons: []string{"card-not-readable"},
	},
	{
		Code: "card-records-not-read",
		What: "ritueel could not read your list, a folder or a plan, or a record in it. So it cannot say whether a key on " +
			"this card is in use.",
		Kept: "Nothing was deleted.",
		Do: "Repair or bring back what cannot be read: the list, the folder or the plan. Then look at this page again. " +
			"Do not reset this card in another way before that.",
		Reasons: []string{"card-records-not-read"},
	},
	{
		Code:    "card-part-off",
		What:    "The passkey part of this card is switched off.",
		Kept:    "Nothing was deleted.",
		Do:      "Switch the passkey part on, then look at this page again.",
		Reasons: []string{"card-part-off"},
	},
	{
		Code:    "reset-blocked",
		What:    "This card does not allow a reset of this part by ritueel.",
		Kept:    "Nothing was deleted.",
		Do:      "Use the tool of the card maker. It does not know which keys are in use, so check your records first.",
		Reasons: []string{"reset-blocked"},
	},
	{
		Code:    "card-not-reset",
		What:    "ritueel does not empty a server card.",
		Kept:    "Nothing was deleted.",
		Do:      "Take the card file out of the folder when the service is gone. Then look at this page again.",
		Reasons: []string{"card-not-reset"},
	},
	{
		Code:    "card-opens-old-mail",
		What:    "This card still opens old mail.",
		Kept:    "Nothing was deleted.",
		Do:      "Keep this card. It opens your old mail.",
		Reasons: []string{"card-opens-old-mail"},
	},
	{
		Code:    "card-without-name",
		What:    "This card has no name in your list.",
		Kept:    "Nothing was deleted.",
		Do:      "Give the card a name first. You type that name to say yes. Then look at this page again.",
		Reasons: []string{"card-without-name"},
	},
	{
		Code:    "card-never-empty",
		What:    "This card is marked as one that is never emptied.",
		Kept:    "Nothing was deleted.",
		Do:      "Use another card. If the mark is wrong, take it away on the page of this card: type its name there, or its role when it has no name. Then look at this page again.",
		Reasons: []string{"card-never-empty"},
	},
	{
		Code:    "card-changed",
		What:    "The card, your list or a folder is not as it was when you said yes.",
		Kept:    "Nothing was deleted.",
		Do:      "Check that this is the card that you mean. Then look at this page again, and decide anew.",
		Reasons: []string{"card-changed"},
	},
	{
		Code: "reset-unfinished",
		What: "ritueel began to empty a part of this card and did not see the end.",
		Kept: "The other parts of the card are as they were. The card itself says what is left of this part.",
		Do: "Take the card out, put it back in and look at this page again. It says where the card stands. Then finish " +
			"with a new yes, or leave the card as it is.",
		Reasons: []string{"reset-unfinished"},
	},
	{
		Code:    "maker-key-changed",
		What:    "The part was emptied, and the card then showed another certificate of its maker than before.",
		Kept:    "The other parts of the card are as they were.",
		Do:      "Put no key on this card. Keep it, and tell the project which message you got.",
		Reasons: []string{"maker-key-changed"},
	},
}
