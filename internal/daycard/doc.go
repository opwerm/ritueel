// Package daycard is what a ceremony does at a person's day-to-day card: it checks the card, unlocks it, makes a
// signing key and an authentication key on it (record 0008, rules 9 and 13), and signs with the keys that it just
// made. It works on one open session of package openpgpapp, through the interface [Session], so that a ceremony is
// tested with the model card of package openpgpcardtest. It opens no device, asks no person and writes no file: the
// caller does.
//
// # The order
//
//	c := daycard.New(session)
//	defer c.Done()
//	state, err := c.Check(serial)        // reads only
//	err = c.Unlock(userPIN, adminPIN)    // spends no last try
//	key, err := c.Bear(daycard.Birth{…}) // once for each key
//	signer, err := c.Signer(key)         // sends nothing
//	back, err := signer.Sign(digest)     // once for each primary key
//
// A call out of this order is [ErrOrder]. An error of [Card.Unlock], of [Card.Bear] or of [Signer.Sign] ends the
// card: every later call but [Card.Done] is [ErrEnded] and sends nothing. Nothing is ever sent a second time to
// repair a failure (record 0003, rule 20; record 0005, rule 10). A second run opens the card again, reads with Check
// what it holds, and the caller decides.
//
// # The Admin PIN
//
// A set-up is its own work, [Setup]: check the card, then either set a new Admin PIN from the current one
// ([Setup.Change]) or finish a set-up that stopped ([Setup.Finish]). After a change, both verify the new PIN once.
// Before a change, [Setup.CheckOld] verifies the current PIN alone, and [Setup.CheckFinish] judges the two PINs of a
// Finish without the card.
// A set-up asks only for the Admin PIN, and it makes no key. The factory Admin PIN is sent only for [EmptyAnswer],
// never for a PIN that was typed.
//
// # The GPG PIN of a new card
//
// The card calls it the user PIN. Its set-up is its own work too, [PINSetup]: check the card, then either replace the
// factory PIN with the one that the person chose ([PINSetup.Set]) or finish a set-up that stopped ([PINSetup.Finish]).
// Both verify the new PIN once after a change. The factory user PIN is sent only when the person called this card new
// ([CalledNew]), and once in a work.
//
// The new PIN alone guards nothing yet. Until the Admin PIN is set, the card also has the factory Admin PIN, and
// whoever holds the card can set another user PIN with it. So both are set before a key is made.
//
// # A test and a change by hand
//
// A person tests or changes one PIN of one card with [PINAct]: check the card, then one call, which also ends the work
// and closes the session. A test verifies once. A change sends the card's own command with the old and the new PIN and
// then verifies the new one once. Neither spends a last try: the card needs [MinTries] tries. A typed PIN is noted in a
// [PINMemory] before it is sent and stays there when the card did not accept it, so it is not sent to that card again
// in this run. So is a new PIN that the card took and then refused at its check. One exception: a new PIN whose change,
// or whose check, was not answered is not kept, because the person has to be able to find out what the card has. An
// Admin PIN is changed only with the word that no sealed file keeps it ([NotKeptByRitueel]); it may always be tested.
//
// A change of the GPG PIN sends the old PIN as the person typed it, the factory one too. A factory Admin PIN is sent
// only for [EmptyAnswer], as in a set-up. A test never sends a factory PIN: that would spend a try to learn what the
// card has. What a touched YubiKey typed ([TypedByAYubiKey]) is never sent. Nothing here opens a blocked PIN.
//
// A session that lost an answer is dead: closing it does not take the power from the card, which may hold a PIN as
// verified until another program selects it or it is taken out. [PINReport.TakeOut] says so. A reader that panics
// leaves the session dead too, and then there is no report.
//
// Known limit: the memory is asked and filled by [PINAct] only. [Card], [Setup], [PINSetup] and [Loader] do not share
// it, so a PIN that was refused here can be sent once more by a ceremony of the same run, and a PIN that a ceremony has
// since made right stays refused here until the program is started again. After a reset the caller drops what belongs to
// the card ([PINMemory.ForgetCard]); package cardreset does so.
//
// # The encryption key
//
// A load is its own work, [Loader]: check the card, verify the Admin PIN once, then write the touch setting, the key,
// the fingerprint and the creation time, and read them back. It is the only work that touches the decryption slot.
// The public key in the slot decides what is done, never the fingerprint: an empty slot is loaded, the wanted key is
// completed, a key that the caller names is overwritten, and any other key is left as it is. A load writes only what
// differs, so a second run completes a load that stopped.
//
// The transport of the session must hold the card exclusively from [Loader.Check] to the end of [Loader.Load]. The
// slot is judged by what was read, and the guard of package openpgpapp against an overwrite compares the fingerprint
// only.
//
// # The journal
//
// [Birth.Born] is called with the new public key before anything else is sent to the card, so that a card that is
// pulled out after the birth leaves a key that the journal knows. Its line therefore means "born, not yet
// confirmed". Bear then reads the slot again, and writes the fingerprint only when the slot shows the key that was
// just made.
//
// # What a slot holds after a stop
//
// The error of Bear is a [*StopError], and [StopError.Left] says what the slot may hold now. Three states need care:
//
//   - [LeftUnsure]: a key may be there that the caller was never told of, so it is in no journal.
//   - [LeftUnfinished]: a new key is there, and the slot may still show the fingerprint and the time of the key that
//     it replaced. The fingerprint that a slot shows is therefore no proof of which key is in it, and Check says so
//     in [Slot.FingerprintMismatch].
//   - [LeftAnotherKey]: the slot does not show the key that is in the journal.
//
// So a key is replaced only when the caller names both the fingerprint and the public key ([Replaced]), and the
// public key comes from the journal or the bundle, never from Check. For the key that is in no journal there is a
// member of its own, [Replaced.DestroyKeyInNoJournal].
//
// # The reset
//
// Emptying the GPG part of a card is its own work, [Reset], on a session of its own kind ([ResetSession]), which no
// other work of this package has: read the part ([Reset.Look]), ask whether such a card is refused ([Reset.Judge]), show
// it to the person, then hand the same reading back to [Reset.Empty], which judges the card again, holds it to the
// reading, blocks both PINs, and switches the part off and on again. It deletes the keys for ever. [PartState] lists
// what a cut leaves, which of it still lets the person use the keys, and how a later run goes on, and [Part.Words] says
// it of one card. After a panic, [Reset.Result] says what was done. Whether the card may be emptied is the caller's
// decision, never this package's: a nil of Judge only says that no rule of this package is against it.
//
// # What it does not do
//
// It imports no key but the decryption key of a load. It makes no touch setting that cannot be undone, it changes a
// user PIN other than the factory one only by hand ([PINAct]), and it never signs with a key that the card held
// before. It does not judge the attestation: that a key was born on this card is known only after package
// internal/handoff/evidence has verified it. The serial number that Check compares is the device's own claim.
//
// # The PINs
//
// A PIN comes as an [apdu.Secret] and belongs to the card from Unlock on. The Admin PIN is wiped when Unlock ends.
// The user PIN stays in memory until Done or the first failure, because a card can be set to want it again after a
// signature, and the attestation of a second key and each signature need it. So the caller defers Done, which also
// covers a panic. The memory is not locked: the system may write it to swap or to a core file, and a wipe does not
// reach a copy that was made that way. No error and no text of this package holds a PIN or its length.
package daycard
