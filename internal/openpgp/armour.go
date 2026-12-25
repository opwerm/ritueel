package openpgp

import (
	"bytes"
	"encoding/base64"
)

const (
	// publicArmourType is the type of the armour block of a public key.
	publicArmourType = "PGP PUBLIC KEY BLOCK"
	// RevocationArmourType is the type of the armour block that a revocation file is written in: the one that
	// `gpg --import` reads and that gpg writes for its own revocation certificates. The block holds the one
	// signature packet. [ReadSignatureFile] also reads the earlier type PGP SIGNATURE.
	RevocationArmourType = publicArmourType
	// armourWidth is the width of the lines of the base64 text that this package writes (RFC 9580, section 6.2
	// allows up to 76; 64 is what the programs write).
	armourWidth = 64
)

// ArmourPublicKey writes the packets of a public certificate as one armour block of type PGP PUBLIC KEY
// BLOCK (RFC 9580, section 6): the head line, one blank line, the base64 text in lines of 64 characters, the
// CRC-24 line, and the end line, each line ending with a line feed. It writes no "Version" or "Comment" header:
// nothing but the key is in the block. The packets must be what [ForeignKey.Certificate] and [MergeAdoption]
// write: whole packets with the shortest header, starting with the Public-Key packet, and no packet of a
// secret key or of another kind that a certificate does not hold; any other bytes are an [ErrParams], and
// nothing is returned with it. The signatures are not checked here.
func ArmourPublicKey(packets []byte) ([]byte, error) {
	if len(packets) == 0 || len(packets) > MaxForeignKeyBytes {
		return nil, fail(ErrParams, "the packets are empty or longer than MaxForeignKeyBytes (%d bytes)", MaxForeignKeyBytes)
	}
	if err := checkCertificateFraming(packets); err != nil {
		return nil, fail(ErrParams, "the bytes are not the packets of a public certificate: %v", err)
	}
	text := base64.StdEncoding.EncodeToString(packets)
	var out bytes.Buffer
	out.WriteString(armourDashes + "BEGIN " + publicArmourType + armourDashes + "\n\n")
	for len(text) > 0 {
		n := min(armourWidth, len(text))
		out.WriteString(text[:n] + "\n")
		text = text[n:]
	}
	sum := crc24Of(packets)
	out.WriteString("=" + base64.StdEncoding.EncodeToString([]byte{byte(sum >> 16), byte(sum >> 8), byte(sum)}) + "\n")
	out.WriteString(armourDashes + "END " + publicArmourType + armourDashes + "\n")
	return out.Bytes(), nil
}
