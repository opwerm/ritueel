// Package openpgpapp speaks the OpenPGP application of a smart card (OpenPGP smart card application,
// version 3.4.1). It is the code that speaks to a card, in internal/smartcard; package internal/cards
// is a different thing, the reader of the card files of a bundle, and the two share nothing.
//
// The foundation of the package is the [Transport] that the layer needs from a reader, the [Session] that
// owns one, and the one function through which every command goes, send. On it stand [Open], which selects the
// application and holds the card to the serial number that the caller names, and the reads of a session:
// [Session.Identity], [Session.Firmware], [Session.KeySlots], [Session.PINTries], [Session.TouchSettings]
// and [Session.PublicKey]. The methods that spend a PIN try, write or use a key are [Session.VerifyPIN],
// [Session.ChangeUserPIN], [Session.ChangeAdminPIN], [Session.GenerateKey], [Session.LoadDecryptionKey],
// [Session.WriteKeyMetadata], [Session.SetTouch], [Session.Sign], [Session.Authenticate], [Session.Decipher] and [Session.Attest]. A
// read-only session refuses each of them before anything reaches the transport. What none of them can get
// around:
//
//   - A list of the commands that this layer may ever send (the table in allowlist.go), as data. A command that is
//     not in the list is refused before anything reaches the transport ([ErrNotAllowed]); a command
//     that is in the list but changes the card, or needs a PIN, is refused in a read-only session
//     ([ErrReadOnly]). A command that must never be sent (terminate, activate, reset retry counter,
//     setting the number of PIN retries, key import other than an X25519 key into the decryption slot, any
//     write to the attestation key, a write to a data object outside the list, an empty verification) is
//     simply not in the list. A setting that cannot be
//     undone (a fixed touch setting) has a row of its own that only [Session.SetTouch] sends, and only
//     when its caller names it in [TouchOptions].
//   - Encoding in the short form or, when both the reader and the card allow it, the extended form
//     (section 7.1 and clause 6.1 of the card specification); command chaining for data that one
//     command cannot carry (section 7.4: the class byte's chaining bit on every block but the last,
//     blocks of at most 255 bytes, each intermediate block answered by 9000); and response
//     continuation, GET RESPONSE after a 61xx word (section 7.2.9), up to [MaxResponse] bytes.
//   - One rule for every other status word: it is final, and is returned as a [*StatusError] that
//     names the operation, never a command byte. The layer never retries, and a 6Cxx word is an error
//     like the rest, because no source gives a resend for this application.
//   - Nothing but the selection of the application is sent before it succeeded ([ErrNotSelected]); a
//     failed selection takes the state back, so a write never goes to whatever else the card has selected.
//   - One rule for a failed exchange: an error from the transport, a panic of the transport, a
//     response that cannot be read or that is longer than its form carries, a block of a chain that
//     the card refuses, and any ending but success once the card has begun to answer with 61xx, all
//     leave the state of the card unknown, so the session is dead. Every later call returns
//     [ErrSessionDead] without touching the transport, and the error of the failing call is a
//     [*LostError] that says whether the command was one that changes the card.
//   - A PIN is held in an [apdu.Secret], and a command carries it as one (as two for a change of a
//     PIN), never in plain Data: the rows of the PIN commands refuse a PIN in Data, so no way of
//     printing a command can show it. A private key that is loaded travels the same way. The encoded bytes of such a command are overwritten as soon as
//     the transport has returned, and every response buffer that is not handed to the caller is
//     overwritten.
//
// In a [Session] a PIN is never sent twice by itself, the last try of a PIN is spent only when the caller allows it, and a
// card that wants a derived or formatted PIN is not sent a plain one. A key that is there is destroyed by a
// generation only when the caller names the fingerprint that the slot holds, and a fingerprint is written over
// another one only when the caller names that one. A generation returns the public key at once and does not read
// it again: the caller writes it down first and then confirms it. A method of several commands that fails after
// its first write says in its error what the card may look like now; the caller reads the card again and decides.
//
// For the piece that reads the algorithm information object (FA): the vendor's library shows that some
// firmware sends it with an outer length that is two bytes longer than its data, and the strict reader
// of package tlv refuses that. That piece needs a tolerant reading of that one object, and of no other.
//
// A real YubiKey of firmware 5.8.0 has answered the reads, the verification of the PINs, the birth of a key of
// each kind, its fingerprint and time, the touch setting off, each use of a key and the attestation (the test of
// package usbreader that writes, build tag realcard, run by hand). It has also answered a change of the PINs, the
// load of an X25519 key, and uses with the touch setting on and cached (the research notes of this repository).
// A wrong PIN spent one try there. Not tried on a real card: a missed touch on an authentication, a fixed touch
// setting and an exchange that is lost. The model card of package openpgpcardtest stands in for a card in tests,
// and its package comment lists what a real card must confirm.
//
// # The reset
//
// A reset deletes every key of the application for ever. It has a session of its own kind, [ResetSession], with a type,
// an opening ([OpenReset]) and a list of commands of its own. A [Session] has no row for a termination or an activation
// and no method that sends one, and a ResetSession has no row that uses a key or sends a person's PIN. File reset.go says
// where the sequence comes from. No real card has answered it.
//
// The package imports no transport and opens no device; the reader is given as a [Transport]. Package
// usbreader is the one over USB.
package openpgpapp
