// Package cardreset empties a part of one card, after a person read what is lost and typed a yes (record 0037). It stands
// between that yes and the end of keys for ever. It prints nothing and asks nothing by itself: the window and the command
// line show the question and hand over what was typed.
//
// # How it is used
//
//	q, err := cardreset.Look(ctx, options)    // reads the card and the folders; an error is a refusal with its way out
//	page := q.Page()                          // what the person reads: every key, the unknown ones first
//	yes, err := q.Yes(name, second)           // what the person typed; an error says which answer does not fit
//	result, err := yes.Empty(ctx)             // reads everything again, compares, empties, and reads what is left
//
// There is no other way in. A [Yes] comes from [Question.Yes] only. It is for one card, one part and one reading, and it
// is used once.
//
// # What Empty does, in this order
//
//  1. Lock every folder that the question was read from, those of the practice too. A folder that is missing, or that
//     somebody works in, stops here. The card was not touched yet.
//  2. Read the PIV part. Then claim the card alone and read its GPG part, and keep the claim to the end.
//  3. Read the list, the folders and the plans again, and ask again for the mark "never empty this card".
//  4. Judge again, and compare all of it with the question. One difference stops here: card-changed.
//  5. Raise admin_pin_generation in each card file whose folder holds a locked Admin PIN of this card.
//  6. Empty the part (package daycard, file reset.go), and read it again.
//
// Until the end of step 5 nothing was sent that changes the card.
//
// # Why the generation goes up first
//
// After the reset the Admin PIN in the locked file is wrong, and the next ceremony would send it and lose a try. With a
// higher number in the card file that ceremony asks the person which PIN the card has (record 0003, rule 23). When the reset
// then does not happen, that question is all that the person meets: the PIN of before is still the right answer.
// [Result.Words] says so. A later run does not raise the number a second time.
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
// A card can answer as if it is switched off and not say so itself. Its three places then count as three unknown keys, so
// the longer yes is asked. Only the command that switches on is sent to it, and that deletes nothing on a part in operation.
//
// # What the caller does
//
//   - Fill [Options.NeverEmpty] from the list of the person. A nil function, and the answer "unknown", refuse every card.
//   - Fill [Options.ReadPIV] with a read of the card itself. This package may not open the PIV part, and it believes the
//     answer. A reading that is kept from before, or a place that is called free and is not, hides a key in use. A place that
//     the card does not speak of is given as one that was not seen, and never left out.
//   - Show the whole [Page]. Ask for the second line only after the first one fitted ([Question.IsName]).
//   - Hold no lock on a folder, and no claim on the card, while it calls [Look] or [Yes.Empty].
//   - Show no stop button after the yes. A context that ends is heeded until the last try of the PINs.
//   - Give the [daycard.PINMemory] of the run. What it holds of the card is dropped after the part was read as empty.
//
// # What is not seen
//
//   - The PIV part is read just before the card is claimed for its GPG part, because both readings need the card alone. What
//     another program does to PIV in between is not seen. This package deletes nothing there.
//   - list.json and the stopped plans have no lock. They are read under the locks of the folders, and a change after that
//     is not seen.
//
// # Words
//
// No error, text or printed value of this package holds a serial number. The cause of a failure is not in the error,
// because the texts of the layers below can hold one.
package cardreset
