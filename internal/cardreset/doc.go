// Package cardreset empties a part of one card, after a person read what is lost and typed a yes (record 0037). It stands
// between that yes and the end of keys for ever. It prints nothing and asks nothing by itself: the window and the command
// line show the question and hand over what was typed.
//
// # How it is used
//
//	q, err := cardreset.Look(ctx, options)    // reads the card and the folders; an error is a refusal with its way out
//	page := q.Page()                          // what the person reads: show every line of page.Text()
//	named, err := q.Name(first)               // the first thing that the person typed; only then is the second one asked for
//	yes, err := named.Yes(page, second)       // the page that was shown, and the second thing, "" when none is asked for
//	result, err := yes.Do(ctx)                // reads everything again, compares, does the act, and reads what is left
//
// There is no other way in. A [Yes] comes from [Named.Yes] only. It is for one card, one part, one act and one reading, and
// it is used once.
//
// # What Do does, in this order
//
//  1. Lock every folder that the question was read from, those of the practice too. A folder that is missing, or that
//     somebody works in, stops here. The card was not touched yet.
//  2. Read the PIV part (package pivread). Then claim the card alone and read its GPG part, and keep the claim to the end.
//  3. Read the list with its mark "never empty this card", the folders and the plans again.
//  4. Judge again, and compare all of it with the question. One difference stops here: card-changed.
//  5. Raise admin_pin_generation in each card file whose folder holds a locked Admin PIN of this card.
//  6. Read the list, the mark, the folders and the plans once more, and compare them with step 3. The lists have no lock, and
//     the steps before took time. One difference stops here: card-changed.
//  7. Empty the part (package daycard, file reset.go), and read it again.
//
// Until the end of step 6 nothing was sent that changes the card. A stop until then, and a card that is refused before its
// first command, writes the old number back into the card files. From the first command on the end of the context is not
// heeded, because a stop between two tries of a PIN leaves the worst card.
//
// # Why the generation goes up first
//
// After the reset the Admin PIN in the locked file is wrong, and the next ceremony would send it and lose a try. With a
// higher number in the card file that ceremony asks the person which PIN the card has (record 0003, rule 23).
//
// When the reset then does not happen, the higher number is wrong: a locked file of a set-up that stopped is found by the old
// number only. So the old number is written back. When that fails, [Result.Words] names the file and the old number. After a
// crash between the two nobody wrote it back: the next [Look] finds a file whose number is above every locked Admin PIN, and a
// note of its page names the file and the number, as long as the card still has tries of its Admin PIN. The same is seen after
// an emptying that came to its end, until the next set-up, so the note names every cause and advises to leave the number. A
// later run does not raise the number a second time.
//
// # After a cut
//
// Nothing is noted down. The card itself says where it stands, and [Look] shows it ([Page.State]). A later run is asked
// for in the same way, with the same refusals and a new yes, and it does only the steps that are left.
//
//	the card says                 what the person is told
//	no PIN is blocked             the keys work, and nothing was deleted
//	the Admin PIN is blocked      the keys still work with the user PIN, and nobody can change them any more
//	both PINs are blocked         the keys can never be used again, unless a reset code is set
//	the part is switched off      its keys are gone; only the switching on is left
//	no key, and both PINs work    the part is empty
//
// # A part that only answers as if it is switched off
//
// A card can refuse the selection or the first read of its GPG part, and not say that the part is switched off. Older cards
// do so after a cut. Nobody then knows whether keys are there, so there is no yes to their deletion. It gets another act,
// "Switch the GPG part on again", which deletes nothing:
//
//   - The typed name is enough, no card file changes, and every refusal stays: a card on which a record places a key in use
//     is refused.
//   - It goes by a method of its own down to the card ([daycard.Reset.SwitchOn]), which has one command.
//   - The outcome is [OutcomeSwitchedOn], and the words say what the part holds now. To empty it is a new question.
//
// That the command changes nothing on a part in operation is what the specification says. It is not proven on a YubiKey.
//
// # What the caller does
//
// The types hold the rest. This is left:
//
//   - Show every line of [Page.Text]. No type proves that a person read them.
//   - Hold no lock on a folder, and no claim on the card, while it calls [Look] or [Yes.Do].
//   - Show no stop button after the yes, and let the program live until [Yes.Do] returns.
//   - Give the [daycard.PINMemory] of the run. What it holds of the card is dropped after the part was read as empty.
//   - Write no [Result], [Page] or [Error.NotRead] to a log: they hold names of owners and paths.
//
// # What is not seen
//
//   - The PIV part is read just before the card is claimed for its GPG part, because both readings need the card alone. What
//     another program does to PIV in between is not seen. This package deletes nothing there.
//   - A change to a list or a stopped plan between step 6 and the first command, and any after that.
//
// # Words
//
// No error, text or printed value of this package holds a serial number. The cause of a failure is not in the error,
// because the texts of the layers below can hold one.
package cardreset
