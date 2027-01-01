// Package openpgpcardtest is TEST-ONLY support: a model, in software, of the OpenPGP application of a
// YubiKey 5 (OpenPGP smart card application, version 3.4.1), for the tests of the code that speaks to a
// card. No program imports it, and a program that links it panics at its start (guard.go). It opens no
// device, and its keys, PINs and serial number are made up.
//
// A [Card] is used in two ways:
//
//   - Directly: [Card.Transport] gives a transport with the methods that package openpgpapp asks of a reader.
//   - Behind the simulated USB reader of the module atoom.id/key/usbccid (package usbccidtest): a Card has
//     the methods of the Card of that package, so the real CCID reader runs over it.
//
// # What it models
//
// The commands that the allowlist of package openpgpapp holds, and nothing else: SELECT, GET DATA, SELECT
// DATA, GET RESPONSE, the vendor's firmware version, VERIFY and its end, CHANGE REFERENCE DATA, PUT DATA of
// the listed objects, reading and generating a key, the load of an X25519 key into the decryption slot, the signature, the authentication, the ECDH decipher and
// the vendor's attestation. A command outside of it is refused and counted ([Card.OffList]), so that a test
// can hold a layer to the list. The keys are ECDSA on P-384 or Ed25519 for signature and authentication, and
// ECDH on P-384 or X25519 for decryption; a slot with other attributes holds none and makes none.
//
// With [Options.Resettable] it also holds the reset: TERMINATE DF and ACTIVATE FILE. Without it both are commands
// outside of the model, so that a layer that sends one by mistake is still counted. With [Options.Beside] a second
// application sits on the same card, and [Card.Occupy] lets another program hold the card.
//
// It does not model any other key import, an RSA or AES decipher, what a key
// derivation function does to a PIN (the object F9 is only given), the algorithm information, command chaining, a cached touch that counts for a later command, or two
// programs that speak to the card at once.
//
// # Where its behaviour comes from
//
// Three sources. The card specification gives the commands, the objects and the access rules. The research
// notes of this repository give what was measured on real cards:
//
//   - firmware 5.8.0 with application version 3.4;
//   - a missed touch comes back after about 15 seconds; for a signature and a decipher the word is 6600, and
//     after a decipher the session still answers (M25);
//   - a load into the decryption slot is taken in the short form, with the private key alone and no
//     import-format byte in the attributes (M20);
//   - a loaded X25519 key is taken clamped and not clamped, and the card gives its public key (M23);
//   - about four signatures a second, so that one takes 250 ms;
//   - the attestation command 80 FB 01 00 works after the user PIN was verified;
//   - on firmware 5.2.6, a read of the algorithm attributes, the fingerprints or the generation times alone
//     is 6B00, and the combined object gives them.
//
// The rest is assumed.
//
// # What is assumed
//
// Each line is something that only a real card can confirm; where a line says "measured", that part is
// confirmed. The code names the line where it uses it.
//
//	M1   The answer to reset: the 23 bytes of a YubiKey 5 over USB.
//	M2   The application identifier holds the serial number that the maker prints on the card, as eight
//	     decimal digits, two in each byte (BCD), and the manufacturer 0006.
//	M3   The combined object 6E comes with its own tag and length; so do 7A and 7F66. The simple objects,
//	     7F21 and FC come as their value alone.
//	M4   What 6E holds: 4F, 5F52, 7F66, 7F74 and 73, and in 73 the key information DE and a fourth entry, for
//	     the attestation key, in the lists C5, C6 and CD.
//	M5   The historical bytes 00 73 00 00 E0 05 90 00, which announce chaining and extended lengths, and a
//	     largest command and answer of 3070 bytes.
//	M6   An answer longer than a short command can take is cut and announced with 61xx.
//	M7   A wrong PIN is 6982 and spends a try, a blocked one is 6983, and a right one puts the counter back.
//	M8   A power cycle, and a new selection of the application, end every verification and the selection.
//	     (Measured through PC/SC only: the user PIN does not survive a new opening of the card.)
//	M9   Before the selection of the application every other command is 6D00.
//	M10  A slot with no key: 6A88 for reading, signing, authenticating and attesting.
//	M11  A generation writes no fingerprint and no generation time and leaves those that were there; it puts the
//	     signature counter back to zero for the signature key.
//	M12  A signature or an authentication without the PIN is refused at once, with no wait for a touch. (In
//	     PIV the card waits first; the OpenPGP application was not measured.)
//	M13  The attestation needs the verification 81, answers with no data and writes the certificate into the
//	     object 7F21 of the key; a key that was loaded is not attested (6985).
//	M14  The occurrences of 7F21 are 0 authentication, 1 decryption, 2 signature.
//	M15  A touch setting that is fixed cannot be written: 6985.
//	M16  The factory state: PIN 123456, Admin PIN 12345678, three tries each, no reset code, the user PIN good
//	     for several signatures, RSA-2048 attributes in every slot, touch off.
//	M17  A generation takes 500 ms, and every other command no time.
//	M18  A write of the attributes of a slot that holds a key deletes the key, its fingerprint and its time.
//	M19  A GET RESPONSE with nothing left to give is 6985.
//	M20  A load is taken with the extended header list in the short form B8 00 and the private key alone,
//	     into a slot whose attributes name X25519 with no import-format byte (measured). Assumed: it needs
//	     the Admin PIN, and another list, or other attributes, is 6A80.
//	M21  A load writes no fingerprint and no generation time and leaves those that were there, as the
//	     specification says of the fingerprint (section 4.4.3.12). The key information says "imported".
//	M22  A load takes the certificate of the slot away.
//	M23  The 32 bytes of a loaded X25519 key are big-endian, the reverse of RFC 7748 (yubikit does so). The
//	     card takes them as they are, clamped or not, and gives the public key that RFC 7748 computes
//	     (measured).
//	M24  With the option AddsFF only: a card adds the import-format byte FF to X25519 attributes at every
//	     write, and still takes the private key alone. No real card has shown whether one adds the byte.
//	M25  A signature or an authentication that nobody touches is 6600, as the card specification says
//	     (section 4.4.3.6). It is measured for a signature and a decipher, assumed for an authentication.
//	     [Options.MissedTouchAsSecurity] makes it 6982.
//	M26  A touch setting can be written to an empty decryption slot, and it stays across a write of the
//	     attributes and across a load. No real card has shown it. [Options.LoadLosesTouch] makes a card that
//	     puts it back to off, and with [Options.TouchStaysOff] one that then keeps it off.
//
// The reset was not seen on a real card. Each line names its source; the links are in the package comment of
// openpgpapp, file reset.go.
//
//	M27  TERMINATE DF is taken only when both PINs are blocked, and is 6985 before: so the maker's open applet of an
//	     older product does it, and the maker's library blocks both. The card specification asks for less: the Admin
//	     PIN blocked or verified. [Options.TerminateOnAdminAlone] makes such a card.
//	M28  A switched-off application answers its selection with 6285 (the specification), 6985 (which the maker's library
//	     takes for the same), or 9000 (the older applet, whose next answer is then 6985). [Options.OffAnswer] chooses.
//	     Every other command but ACTIVATE FILE is 6985 (the older applet). It stays switched off without power.
//	M29  The termination itself deletes nothing that can be seen: nothing can be read after it.
//	M30  ACTIVATE FILE is taken directly after the termination, and after a power cycle and a new selection. It puts
//	     back the PINs, the counters (to 3, whatever they were set to), the keys and every object (the specification).
//	     In operation it changes nothing and is 9000.
//	M31  The key that attests and its certificate stay (the maker's page on attestation).
//	M32  After ACTIVATE FILE the application is still selected, and no PIN is verified.
//	M33  A key of a kind that the model cannot use ([Card.SetOther], [Card.SetRSA]) gives its public key all the same: the
//	     object 7F49 with the modulus and the exponent (81, 82) or the point (86) inside (section 7.2.14).
//
// The attestation certificates are the model's own. They chain to no maker, and they hold the basic
// constraints only, because the encoding of the maker's extensions is not measured.
package openpgpcardtest
