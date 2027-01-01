// Package cardview joins what was read from one YubiKey with what the folders on this computer say, and answers for
// each part (PIV, OpenPGP, passkeys) which lines to show and which yes a reset needs (record 0037). It opens no card,
// reads no file, writes nothing and prints nothing: the caller reads, and fills [Input].
//
// # A wrong "allowed" is far worse than a wrong "refused"
//
// [Of] refuses when it does not know. The zero value of a [Verdict] is a refusal. A value of the input that this
// package does not know, and a fact that the caller did not fill, refuses every part. The answer "could not see" of a
// key place is never read as "no key".
//
// # What the caller fills
//
//   - [Input.Card]: one read of the card. [PIVPlaces] and [OpenPGPPlaces] make the places from the reads of
//     package rootcard and package openpgpapp. A place that is not given is not seen. Whole is true only when the
//     read of the whole card ran to its end. A failure to read one public key because the card did not answer is a
//     read that is not whole, and not a key without a public key.
//   - [Input.ListRead], [Input.CardName] and [Input.Folders]: the list of owners and cards, and every folder of it.
//     A folder that cannot be read is given too, with Readable false, and with whatever could be read of it.
//   - [Input.PlansRead] and [Input.Stops]: every stopped plan and open ceremony.
//
// A key is known only by its public key. The serial number alone never makes a key known; it only adds a refusal,
// and so does the OpenPGP fingerprint.
//
// # The serial number
//
// No text of this package holds a serial number or digits of it. The serial is part of [View.Digest] only.
package cardview
