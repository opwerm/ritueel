// Package cardview joins what was read from one YubiKey with what the folders on this computer say, and answers for
// each part (PIV, OpenPGP, passkeys) which lines to show and which yes a reset needs (record 0037). It opens no card,
// reads no file, writes nothing and prints nothing: the caller reads, and fills [Input].
//
// # A wrong "allowed" is far worse than a wrong "refused"
//
// [Of] refuses when it does not know. The zero value of a [Verdict] is a refusal. A value of the input that this
// package does not know, a fact that the caller did not fill, and a record of a key in use that cannot be compared
// with the card refuse every part. The answer "could not see" of a key place is never read as "no key". A key in use
// refuses every part, because the card is not reset (record 0037, rule 8).
//
// A key is known only by its public key. The serial number alone never makes a key known; it only adds a refusal,
// and so does the OpenPGP fingerprint.
//
// # Rules for the caller
//
// This package cannot see a wrong fact. The caller holds each of these.
//
// About the card:
//
//   - [Card.Whole] is true only after the last read of the last part, with no error. An error at one public key gives
//     false, not a key without a public key.
//   - The facts of the device information are read from the card. None has a default of [No].
//   - [PIVPlaces] and [OpenPGPPlaces] make the places from the reads of packages rootcard and openpgpapp.
//
// About the list and the folders:
//
//   - [Input.ListRead] is true only when the list was read with no error and every folder of it is given. A missing
//     list is not an empty list.
//   - A folder that cannot be read whole has [Folder.Readable] false, also when one file, record or certificate in it
//     fails. It is given with what could be read.
//   - Every key of a folder is given: root, main, signing, encryption, authentication and backup recovery, and the
//     keys of earlier main keys.
//   - Every key in use has its public key itself, as DER. A digest alone is a last resort, a fingerprint alone never
//     enough for a PIV key.
//   - [Key.Homes] are the cards that hold this very key. The other card of a root is [Key.Partner], not a home.
//   - [Key.HomesTold] is [Yes] only when the records prove every home, and [No] when nobody knows them. A key in use
//     with [Yes] and no home is refused. [NoCard] is only for a key that the record itself says lives on no card (a
//     cloud account, a locked file): it has no home. It is never filled in for homes that are missing.
//   - A home has the serial number from the record of the birth or the loading, not from a card file that may have
//     changed.
//   - [Key.Part] of a main key is [PartPIV]. When not sure: 0.
//   - [KeyEnded] comes from a completed record, never from a date, a wanted file or an open ceremony. An expired key
//     that was not revoked or replaced is in use.
//   - [KeyNeverUsed] comes only from a closed attempt whose key no completed record names. It counts as an unknown key:
//     a copy of the folder that was taken while the ceremony ran, and closed there, can say it of a key in use.
//   - [Key.RecordTest] and [Key.WantedTest] come from two different files, never from one value. So do the two marks of a
//     [CardRecord], which are those of its folder.
//   - [CardRecord.OldMail] is worked out by record 0008, rule 26, and is never a fixed [No]. Every card file of every
//     folder is given, server and rehearsal cards too. [No] frees no card from an ended encryption key.
//   - An ended subkey whose record does not say what it is for is given as [RoleEncryption]. A main key or a subkey that
//     any of its signatures, also an old one, lets decrypt mail has [Key.OpensMail] true, and so has one whose signatures
//     do not say what it is for or cannot be read.
//   - [Input.CardName] is looked up by the serial number without leading zeros. Two entries for one card are a fault.
//
// About the plans:
//
//   - [Input.PlansRead] is true only when the plan of every owner and the open attempts of every folder were read.
//     A plan holds no serial number. Each name that it holds goes into [Stop.Names], also a name that cannot be
//     resolved, with [Stop.CardsTold] [Yes]. [No] is only for a plan that could not say all its names.
//
// About the yes:
//
//   - A reset goes on only for [NormalYes] and [StrongerYes], of the right part, taken with [View.Part].
//   - [StrongerYes] always asks two lines: the name of the card, and [Verdict.SecondLine].
//   - After the lock of the folders, read the list, the folders, the plans and the card again, and call [Of] again.
//     Go on only when the digest, the kind, [Verdict.Unknown], [Verdict.OldBackups] and [Verdict.SecondLine] are the
//     same as at the yes.
//   - The digest and a whole [View] are never printed, logged or stored.
//   - [PartView.Empty] is never a yes, and is never shown without the refusals.
//
// # The serial number
//
// No text of this package holds a whole serial number that the input holds. The serial of the card is part of
// [View.Digest] only.
package cardview
