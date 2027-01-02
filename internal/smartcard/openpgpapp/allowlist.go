package openpgpapp

import (
	"bytes"
	"slices"

	"ritueel.id/ritueel/internal/smartcard/apdu"
)

// commandSpec is one row of the allowlist: one kind of command that this layer may send, with everything
// that the layer needs to decide about it.
type commandSpec struct {
	// name is the name of the operation. It is what an error shows; a command byte never is.
	name string
	// cla and ins are the class and instruction bytes, exactly. The chaining bit of the class is
	// not part of a row: send sets it on the blocks of a chain, and a command that arrives with it
	// set matches no row.
	cla, ins byte
	// params are the P1 and P2 pairs that the row allows, as P1<<8|P2. For a command on a data
	// object they are the exact tags that may be touched: a tag that is not listed is refused.
	params []uint16
	// data says which command data the row allows.
	data dataRule
	// changes: the command changes the card, in what it stores, in a PIN counter, in the state of
	// a verification or in a counter of use. When the exchange of such a command is lost, its
	// outcome is unknown.
	changes bool
	// secret: the command body is a PIN or a private key. A command for this row must carry it as an
	// [apdu.Secret] (never in plain Data), in exactly secretParts of them, and the data rule of the row is
	// applied to each of them: a length, or a length and a fixed beginning. The encoded command is
	// overwritten after the call.
	secret      bool
	secretParts int
	// mayWait: the command may wait for a person to touch the key, or may take the card long (key
	// generation). It gets the longer budget.
	mayWait bool
	// readOnly: the command is allowed in a read-only session. Only a row that changes nothing and
	// uses no key and no PIN is.
	readOnly bool
	// internal: only send itself may send the command (the continuation of a response); a caller
	// that asks for it is refused.
	internal bool
	// permanent: what the command does cannot be taken back short of a reset of the application, or is a step
	// of that reset. send refuses it, as a command that is not on the list; only sendPermanent sends it. In this
	// table one method uses that, with an option that names it; the rows of the reset are in resetList.
	permanent bool
}

// dataRule allows command data of exact values, of lengths in a range, of listed lengths, or of a
// listed fixed beginning and a total length. The zero value allows no data.
type dataRule struct {
	exact    [][]byte
	sizes    []int
	shapes   []shape
	min, max int
}

// shape is data of a total length that begins with fixed bytes.
type shape struct {
	begins []byte
	length int
}

func noData() dataRule                  { return dataRule{} }
func lengths(min, max int) dataRule     { return dataRule{min: min, max: max} }
func exactly(values ...[]byte) dataRule { return dataRule{exact: values} }
func sizes(n ...int) dataRule           { return dataRule{sizes: n} }
func shaped(s ...shape) dataRule        { return dataRule{shapes: s} }
func (r dataRule) allows(d []byte) bool {
	switch {
	case r.exact != nil:
		return slices.ContainsFunc(r.exact, func(v []byte) bool { return bytes.Equal(v, d) })
	case r.sizes != nil:
		return slices.Contains(r.sizes, len(d))
	case r.shapes != nil:
		return slices.ContainsFunc(r.shapes, func(s shape) bool { return len(d) == s.length && bytes.HasPrefix(d, s.begins) })
	}
	return r.allowsLen(len(d))
}

// allowsPart applies the rule to one secret part of a command, of length n. There are no plain bytes to
// compare: a shape asks the command whether the part begins as it has to.
func (r dataRule) allowsPart(cmd apdu.Command, part, n int) bool {
	if r.shapes != nil {
		return slices.ContainsFunc(r.shapes, func(s shape) bool { return n == s.length && cmd.PartBegins(part, s.begins) })
	}
	return r.allowsLen(n)
}

// allowsLen applies a rule that is a range of lengths, and refuses under any other rule.
func (r dataRule) allowsLen(n int) bool {
	return r.exact == nil && r.sizes == nil && r.shapes == nil && n >= r.min && n <= r.max
}

// The allowlist.
//
// This table says which commands a [Session] may ever send. The reset of the application is not among them: it has a
// table of its own, resetList in reset.go, which only a [ResetSession] has. The two tables are all that the layer may
// send. A command that is not matched by a row is refused before it reaches the transport, so a command that
// must never be sent has no row: terminate (INS E6) and activate (44), reset retry counter (2C), setting
// the number of PIN retries (F2), key import into the signature or the authentication key or of another
// kind than X25519, the instruction 4D, get challenge (84), a verification with no
// PIN, anything that writes to the attestation key slot (its generation with the long template, its
// attributes DA, fingerprint DB, CA fingerprint DC, time DD, touch setting D9 and certificate FC), a
// write to the fingerprints of the CA (CA, CB, CC) or to the lists of times (CD). A data object that
// the card gives only inside the application related data (C0 to C3, C5, CD, 73) has no row for a
// read of its own.
//
// A later piece adds a row only for a command that its operation needs, with the reason in the
// change, and a test of this package states that every command that must never be sent is refused.
// A row is as narrow as the bytes allow: the tags of a data object are listed one by one, and the
// data of a command is exact where the card specification gives its bytes.
//
// The sources are named in each row. "Spec" is the OpenPGP smart card application, version 3.4.1
// (section 7.2 for each command, section 4.4 for the data objects and section 5 for the access
// conditions). "Attestation page" is Yubico's page "OpenPGP Attestation"
// (developers.yubico.com/PGP/Attestation.html). "yubikit" is Yubico's library, the file
// yubikit/openpgp of the repository Yubico/yubikey-manager. The rows, with what each says:
//
//	name                        changes  secret  may wait  read-only
//	select-application          no       no      no        yes
//	get-data                    no       no      no        yes
//	get-public-key              no       no      no        yes
//	get-firmware-version        no       no      no        yes
//	select-data                 no       no      no        yes
//	get-response                no       no      no        yes (internal)
//	verify-user                 yes      yes     no        no
//	verify-admin                yes      yes     no        no
//	deauthenticate              yes      no      no        no
//	change-user-pin             yes      yes     no        no
//	change-admin-pin            yes      yes     no        no
//	put-key-attributes          yes      no      no        no
//	put-decryption-attributes   yes      no      no        no
//	put-pw-status               yes      no      no        no
//	put-fingerprint             yes      no      no        no
//	put-creation-time           yes      no      no        no
//	put-touch-policy            yes      no      no        no
//	put-touch-policy-permanent  yes      no      no        no (permanent)
//	generate-key                yes      no      yes       no
//	load-decryption-key         yes      yes     no        no
//	compute-signature           yes      no      yes       no
//	authenticate                no       no      yes       no
//	decipher                    no       no      yes       no
//	generate-attestation        yes      no      yes       no
//
// Notes on single rows: verification changes the card because a wrong PIN spends a try and a right
// one sets the state of a verification. Computing a signature changes the card because the counter of
// signatures goes up (section 7.2.10). The vendor's attestation command is a write: it stores the
// attestation in the cardholder certificate of the key and overwrites what was there. Reading the
// card's own certificate is a read of a data object (FC), not a command of its own. The key
// certificate of a key is read with select-data and then get-data of 7F21.
var allowlist = []commandSpec{
	{
		// SELECT by application identifier: the six bytes D2 76 00 01 24 01 (section 7.2.1).
		name: "select-application", cla: 0x00, ins: 0xA4, params: []uint16{0x0400},
		data: exactly([]byte{0xD2, 0x76, 0x00, 0x01, 0x24, 0x01}), readOnly: true,
	},
	{
		// GET DATA (section 7.2.6): P1 and P2 are the tag. Only data objects that the card gives
		// alone: C5 and CD are not among them (section 4.4.1, they are read inside 6E).
		name: "get-data", cla: 0x00, ins: 0xCA, data: noData(), readOnly: true,
		params: []uint16{
			0x004F,                         // application identifier
			0x5F52,                         // historical bytes
			0x006E,                         // application related data
			0x00C4,                         // PW status bytes
			0x00DE,                         // key information
			0x00F9,                         // key derivation function
			0x00FA,                         // algorithm information
			0x00D6, 0x00D7, 0x00D8, 0x00D9, // touch settings (vendor)
			0x007A, // security support template, with the signature counter
			0x7F21, // cardholder certificate (the one selected by select-data)
			0x7F66, // extended length information
			0x7F74, // general feature management
			0x00FC, // the card's own attestation certificate (vendor)
		},
	},
	{
		// GENERATE ASYMMETRIC KEY PAIR with P1 81: read the public key that is there (section
		// 7.2.14). The data is the short control reference template of one of the three keys. It is
		// marked as a read on the strength of the vendor's library only (the card specification says
		// that reading a public key is always possible and describes no state change); that it
		// changes nothing is on the list of things to measure on a real card.
		name: "get-public-key", cla: 0x00, ins: 0x47, params: []uint16{0x8100},
		data: exactly(crtSignature, crtAuthentication, crtDecryption), readOnly: true,
	},
	{
		// The vendor's firmware version (INS F1).
		name: "get-firmware-version", cla: 0x00, ins: 0xF1, params: []uint16{0x0000},
		data: noData(), readOnly: true,
	},
	{
		// SELECT DATA (section 7.2.5): the occurrence of the cardholder certificate, 7F21. It
		// moves only the pointer of the current data object.
		name: "select-data", cla: 0x00, ins: 0xA5, params: []uint16{0x0004, 0x0104, 0x0204},
		data: exactly([]byte{0x60, 0x04, 0x5C, 0x02, 0x7F, 0x21}), readOnly: true,
	},
	{
		// GET RESPONSE (section 7.2.9): only the continuation of an answer sends it.
		name: "get-response", cla: 0x00, ins: 0xC0, params: []uint16{0x0000},
		data: noData(), readOnly: true, internal: true,
	},
	{
		// VERIFY with P2 81 (PW1 for signing) or 82 (PW1 for the other uses) (section 7.2.2): the
		// user PIN, at least 6 bytes. The upper bound is 127, what seven bits of the length in the PW
		// status bytes can state; the card's own maximum, read from the card, is enforced by
		// [Session.VerifyPIN], not here.
		name: "verify-user", cla: 0x00, ins: 0x20, params: []uint16{0x0081, 0x0082},
		data: lengths(6, 127), changes: true, secret: true, secretParts: 1,
	},
	{
		// VERIFY with P2 83 (PW3): the Admin PIN, at least 8 bytes, and at most 127 (see above).
		name: "verify-admin", cla: 0x00, ins: 0x20, params: []uint16{0x0083},
		data: lengths(8, 127), changes: true, secret: true, secretParts: 1,
	},
	{
		// VERIFY with P1 FF: end the verification of one reference (section 7.2.2).
		name: "deauthenticate", cla: 0x00, ins: 0x20, params: []uint16{0xFF81, 0xFF82, 0xFF83},
		data: noData(), changes: true,
	},
	{
		// CHANGE REFERENCE DATA (section 7.2.3) of the user PIN, P2 81: the old PIN followed by the new
		// one, as two secrets. Each is judged by itself: at least 6 bytes, at most 127 (the card's own
		// maximum is enforced by [Session.ChangeUserPIN]).
		name: "change-user-pin", cla: 0x00, ins: 0x24, params: []uint16{0x0081},
		data: lengths(6, 127), changes: true, secret: true, secretParts: 2,
	},
	{
		// CHANGE REFERENCE DATA of the Admin PIN, P2 83: each of the two secrets at least 8 bytes, at most 127.
		name: "change-admin-pin", cla: 0x00, ins: 0x24, params: []uint16{0x0083},
		data: lengths(8, 127), changes: true, secret: true, secretParts: 2,
	},
	{
		// PUT DATA (section 7.2.8) of the algorithm attributes (section 4.4.3.9) of the signature key
		// (C1) and the authentication key (C3): exactly ECDSA on P-384 or EdDSA on Ed25519, without the
		// optional import-format byte (a key that the card generates takes none). A write of other
		// attributes over a slot that holds a key deletes the key (section 4.4.3.9), so no other bytes
		// are on the list.
		name: "put-key-attributes", cla: 0x00, ins: 0xDA, params: []uint16{0x00C1, 0x00C3},
		data: exactly(attributesECDSAP384, attributesEd25519), changes: true,
	},
	{
		// The same of the decryption key (C2): exactly ECDH on P-384 or on X25519.
		name: "put-decryption-attributes", cla: 0x00, ins: 0xDA, params: []uint16{0x00C2},
		data: exactly(attributesECDHP384, attributesX25519), changes: true,
	},
	{
		// PUT DATA of the PW status byte, C4: one byte, 00 or 01 (section 4.4.3). The three
		// bytes after it are not written.
		name: "put-pw-status", cla: 0x00, ins: 0xDA, params: []uint16{0x00C4},
		data: exactly([]byte{0x00}, []byte{0x01}), changes: true,
	},
	{
		// PUT DATA of a fingerprint: C7 for the signature key, C8 for decryption, C9 for
		// authentication. 20 bytes.
		name: "put-fingerprint", cla: 0x00, ins: 0xDA, params: []uint16{0x00C7, 0x00C8, 0x00C9},
		data: lengths(20, 20), changes: true,
	},
	{
		// PUT DATA of a generation time: CE for signature, CF for decryption, D0 for
		// authentication. 4 bytes.
		name: "put-creation-time", cla: 0x00, ins: 0xDA, params: []uint16{0x00CE, 0x00CF, 0x00D0},
		data: lengths(4, 4), changes: true,
	},
	{
		// PUT DATA of the touch setting of one of the three keys, D6, D7 or D8 (spec 4.4.3.6, and
		// yubikit, class UIF): the value byte and the byte 20 of the button (the flag BUTTON of the
		// general feature management). Off (00), on (01) and cached (03).
		name: "put-touch-policy", cla: 0x00, ins: 0xDA, params: []uint16{0x00D6, 0x00D7, 0x00D8},
		data: exactly([]byte{0x00, 0x20}, []byte{0x01, 0x20}, []byte{0x03, 0x20}), changes: true,
	},
	{
		// The same with fixed (02) or cached and fixed (04), which cannot be taken back (yubikit, class
		// UIF; attestation page, the values of the extension 1.3.6.1.4.1.41482.5.8).
		name: "put-touch-policy-permanent", cla: 0x00, ins: 0xDA, params: []uint16{0x00D6, 0x00D7, 0x00D8},
		data: exactly([]byte{0x02, 0x20}, []byte{0x04, 0x20}), changes: true, permanent: true,
	},
	{
		// GENERATE ASYMMETRIC KEY PAIR with P1 80 (section 7.2.14): make a key on the card. The
		// data is the short control reference template of one of the three keys. A generation takes
		// the card seconds.
		name: "generate-key", cla: 0x00, ins: 0x47, params: []uint16{0x8000},
		data: exactly(crtSignature, crtAuthentication, crtDecryption), changes: true, mayWait: true,
	},
	{
		// PUT DATA with the odd instruction, P1 P2 3FFF (section 7.2.8): the import of a private key as an
		// extended header list (section 4.4.3.12; yubikit, put_key). The one body is the list for an X25519
		// key in the decryption slot, whose fixed beginning is compared (see loadX25519). So a key for
		// another slot, or of another kind, does not pass.
		name: "load-decryption-key", cla: 0x00, ins: 0xDB, params: []uint16{0x3FFF},
		data: shaped(shape{loadX25519, len(loadX25519) + x25519Len}), changes: true, secret: true, secretParts: 1,
	},
	{
		// PSO: COMPUTE DIGITAL SIGNATURE (section 7.2.10): for ECDSA the hash with no header, 48 bytes
		// of SHA-384 on P-384; for EdDSA the bytes to sign as they are (yubikit, sign), here a digest of
		// 32, 48 or 64 bytes. The key may need a touch.
		name: "compute-signature", cla: 0x00, ins: 0x2A, params: []uint16{0x9E9A},
		data: sizes(32, 48, 64), changes: true, mayWait: true,
	},
	{
		// INTERNAL AUTHENTICATE (section 7.2.13): the same lengths. It changes nothing in the
		// card. The key may need a touch.
		name: "authenticate", cla: 0x00, ins: 0x88, params: []uint16{0x0000},
		data: sizes(32, 48, 64), mayWait: true,
	},
	{
		// PSO: DECIPHER for ECDH (section 7.2.11): the cipher object A6 with the public key object
		// 7F49 and the other side's public key in 86, which is 32 bytes for X25519 (yubikit, decrypt)
		// and 04 || x || y for P-384. No other data: an RSA or an AES cryptogram has no form here.
		name: "decipher", cla: 0x00, ins: 0x2A, params: []uint16{0x8086},
		data:    shaped(shape{cipherX25519, len(cipherX25519) + x25519Len}, shape{cipherP384, len(cipherP384) - 1 + p384PointLen}),
		changes: false, mayWait: true,
	},
	{
		// The vendor's attestation, class 80, INS FB, P1 the key: signature 01, decryption 02,
		// authentication 03 (attestation page). No data. A write: see the notes above. The attestation
		// key has no value here.
		name: "generate-attestation", cla: 0x80, ins: 0xFB, params: []uint16{0x0100, 0x0200, 0x0300},
		data: noData(), changes: true, mayWait: true,
	},
}

// The algorithm attributes that the layer writes (section 4.4.3.9): the algorithm byte (12 ECDH, 13
// ECDSA, both of RFC 6637; 16 EdDSA, which yubikit writes for Ed25519) and the object identifier of the
// curve without its tag and length (yubikit, class OID: 1.3.132.0.34 is P-384, 1.3.6.1.4.1.11591.15.1
// is Ed25519, 1.3.6.1.4.1.3029.1.5.1 is X25519).
var (
	attributesECDSAP384 = []byte{0x13, 0x2B, 0x81, 0x04, 0x00, 0x22}
	attributesECDHP384  = []byte{0x12, 0x2B, 0x81, 0x04, 0x00, 0x22}
	attributesEd25519   = []byte{0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01}
	attributesX25519    = []byte{0x12, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01}
)

// The beginnings of the data of DECIPHER up to the public key (section 7.2.11), and the lengths of the
// public keys. The P-384 one ends with the 04 of the uncompressed point, which is part of the point.
var (
	cipherX25519 = []byte{0xA6, 0x25, 0x7F, 0x49, 0x22, 0x86, 0x20}
	cipherP384   = []byte{0xA6, 0x66, 0x7F, 0x49, 0x63, 0x86, 0x61, 0x04}
)

// loadX25519 is the data that loads an X25519 key into the decryption slot, up to the key (section 4.4.3.12,
// and yubikit at tag 5.5.1, PrivateKeyTemplate): the extended header list 4D; the control reference template B8 00 of
// the decryption key; 7F48, which names one member, the private key 92 of 32 bytes; and 5F48 with those
// bytes. The specification stores an EC private key big-endian, and yubikit reverses the 32 bytes of RFC
// 7748 for X25519 (_get_key_template, tag 5.5.1; later versions have this elsewhere). A load writes the
// attributes without the import-format byte, which is the format with the private key alone (section 4.4.3.9).
var loadX25519 = []byte{0x4D, 0x2A, 0xB8, 0x00, 0x7F, 0x48, 0x02, 0x92, 0x20, 0x5F, 0x48, 0x20}

const (
	x25519Len    = 32
	ed25519Len   = 32
	p384PointLen = 97
)

// The short control reference templates of the three keys (section 7.2.14).
var (
	crtSignature      = []byte{0xB6, 0x00}
	crtAuthentication = []byte{0xA4, 0x00}
	crtDecryption     = []byte{0xB8, 0x00}
)

// lookup finds the row that a command matches in table. A command whose body is in secrets matches only
// a row that holds a secret, and such a row matches only a command whose body is in secrets. It reports false for a command that no row
// matches, and for a row that only send itself may use when internal is false.
func lookup(table []commandSpec, cmd apdu.Command, internal bool) (*commandSpec, bool) {
	r, _, ok := judge(table, cmd, internal)
	return r, ok
}

// judge is lookup that also returns the length of the body as it judged it: for a PIN row the sum of the
// lengths of the secret parts that it read, once each, and for any other row the length of Data. send
// compares what it encodes with that length.
func judge(table []commandSpec, cmd apdu.Command, internal bool) (*commandSpec, int, bool) {
	for i := range table {
		r := &table[i]
		if r.cla != cmd.CLA || r.ins != cmd.INS {
			continue
		}
		if !slices.Contains(r.params, uint16(cmd.P1)<<8|uint16(cmd.P2)) {
			continue
		}
		judged := len(cmd.Data)
		if r.secret {
			// A secret row takes its body as secrets, never as plain data, and judges each part by
			// itself: every part, the old PIN of a change as much as the new one, is within the
			// rule of the row, so a part that is missing or short cannot hide behind the other.
			if len(cmd.Data) != 0 || cmd.SecretParts() != r.secretParts {
				continue
			}
			fits := true
			judged = 0
			for part := 0; part < r.secretParts; part++ {
				n := cmd.PartLen(part)
				judged += n
				fits = fits && r.data.allowsPart(cmd, part, n)
			}
			if !fits {
				continue
			}
		} else if cmd.HasSecret() || !r.data.allows(cmd.Data) {
			continue
		}
		if r.internal && !internal {
			return nil, 0, false
		}
		return r, judged, true
	}
	return nil, 0, false
}
