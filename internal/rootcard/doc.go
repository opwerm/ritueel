// Package rootcard is what a ceremony does at a root card (record 0003): it opens one card by its serial number,
// reads its state, sets the PUK and the management key at an adoption, makes one key of one row, and signs with it.
// The key is the X.509 root, the OpenPGP primary or the backup recovery key, which agrees: ritueel never signs
// with it. It agrees once, at its birth, to prove that it can ([Card.ProveAgreement]); no other agreement is
// offered. The card is reached through the driver of atoom for the PIV application (record 0012). The package asks
// no person and writes no file: the caller does.
//
// # One card, one job
//
// [Open] gives one [Card] for one card, one key of one row and one [Job]. The driver is told of that one key, so it
// serves no other. It asks the rule of the job before every call that sets up the card, so an adoption can never
// make or delete a key, and a birth can never change the PUK or the management key, or make, write or delete in
// another slot. Only [JobSetPIN] and [JobChangePIN] change the PIN, and only [JobUnblockPIN] unblocks it, and none of
// them changes anything else. No job sends a PIN or a PUK on its last try. The caller defers [Card.Close].
//
// No job replaces or removes a certificate: the rule refuses such a write, so a placeholder is written only where
// nothing is. The one removal is the delete of a half-born key ([Card.DeleteHalfBorn]).
//
// The later ceremonies test against a simulated card with package rootcardtest.
//
// # A mistyped PIN
//
// Every job above that sends a PIN needs three tries. [Card.CheckPIN] of [JobCheckPIN] is the way back: the PIN that
// the person typed goes to a card with two tries or more, once, and a right one gives all tries again. It is not a
// retry by the program (record 0002, rule 3).
//
// # A blocked PIN
//
// A PIN with no try left is blocked, and the card takes no PIN, the right one too. [Card.UnblockPIN] of [JobUnblockPIN]
// sends the PUK and a new PIN, once, and only to such a card. The PUK is the one that the adoption sealed: the caller
// opens the sealed file. It needs three tries of the PUK, so a wrong PUK is sent once and no later run sends another.
//
// # The PIN and the PUK by hand
//
// The person who holds a card tests and changes its PIN and its PUK, also of a card that ritueel did not set up: [Card.TestPINByHand], [Card.ChangePINByHand], [Card.TestPUKByHand], [Card.ChangePUKByHand], each with
// a job of its own and one open card. The value that the card judges is sent once, never on a last try, and a value that
// the card refused is not sent again in the run ([PINMemory]). A PUK that ritueel keeps in a sealed file is not changed
// by hand ([NotKept]). The management key and the keys are not touched.
//
// The text of a touched YubiKey has 44 characters, and no PIN or PUK of a card has more than 8, so the length refuses
// it. A field of a caller must not cut a longer entry down to 8: the first 8 would then be sent.
//
// On a Bio Multi-protocol key the PIV PIN is the PIN for websites too, and a FIPS key is not supported yet. The driver
// says neither, so every act needs the word of the caller from the management application of the card ([PINAloneOf]),
// read before the card is opened here.
//
// When a change is not answered, its outcome is unknown whatever the tries say, and both typed values are doubtful from
// then on: each is sent again only after the yes of the person ([PINMemory.PersonSaysSendAgain]).
//
// # Outcomes
//
// Every call that can change the card returns an [Outcome]: changed, unchanged or unknown. Its error is an
// [*Error], which also says whether a try may be spent and how many are left.
//
// # Secrets
//
// A PIN, a PUK and a management key are byte slices of the caller. The package reads them, keeps no reference to
// them and never writes them: the caller wipes them. No error and no text holds one. A [Card] is one run: it
// remembers a salted digest of each PIN and PUK that it sent to be checked and of each management key that the card
// refused, and does not send that value again. A new PUK is sent with a change, and once more with a proof.
//
// Not all copies can be wiped. The package wipes the buffer that it digests, but not the working words of the hash on
// the stack. The driver wipes the copies that it can; its page names under "Secrets" what it cannot. No wipe reaches
// a copy that the system wrote to swap or to a core file.
//
// # The PIN of a new card
//
// A new card has a PIN that everybody knows. [Card.SetPIN] replaces it with the one that the person chose, and
// [Card.ResumePIN] finishes that after a stop. Both need the word of the person that this card is new ([CalledNew]).
// The card says whether it has the factory PIN, so that PIN is sent only where it is right, and a stop costs no try.
//
// The new PIN alone guards nothing yet. Until the adoption the card also has the factory PUK, and whoever holds the
// card can block the PIN, unblock it with that PUK and choose another one. No key is born before the adoption.
//
// # The proof of a PUK
//
// A card has no command that only checks a PUK. The driver proves one by a change of the value to itself
// ([Card.ProvePUK]), and [Card.ResumePUK] proves the new value this way before it sends the old one, except when the
// card says that it still has the factory PUK.
//
// Measured on a real card with firmware 5.8.0: the right PUK is accepted and nothing else changes. One wrong proof
// leaves two of three tries, and the right one after it brings back three. An unblock of the PIN with the right PUK
// brings back three too.
//
// Not measured: a PUK that was already changed to a value of one's own, and any other firmware.
//
// A Card is not for several goroutines.
package rootcard
