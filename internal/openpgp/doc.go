// Package openpgp builds the OpenPGP packets of the bundle profiles: the public certificate of a
// root key's primary with its self-signature, a later self-signature that extends it, a key
// revocation signature, and the binding of a subkey that a requester asked for. It reads
// docs/reference/bundle.md ("The OpenPGP primary"), docs/reference/revocation-material.md
// ("What is made") and docs/reference/hand-off-contract.md ("OpenPGP subkey"), and record 0009,
// rules 1, 2, 4 and 8.
//
// The key is a [crypto.Signer], so a card or a cloud key plugs in where a software key does. The
// signer is given the SHA-384 digest of the signed data and nothing else (crypto.SHA384), and
// returns an ASN.1 ECDSA signature; the package puts it in the packet.
//
// The packets of a key and the reading back of a finished signature use
// github.com/ProtonMail/go-crypto (record 0010, rule 20). Its signing path is not used: it writes
// the hashed subpackets in its own order and marks the creation time and the key flags critical,
// and it cannot put the issuer key ID in the unhashed area, which the profile and the test vectors
// have (the hand-off contract, "Issuer key ID"). So this package writes each signature packet
// whole: it builds both subpacket areas, hashes the data as RFC 9580 section 5.2.4 says, has the
// signer sign the digest and writes the packet. Before it returns bytes it reads the packet back
// with go-crypto and verifies the signature with the public key, so no signature that does not
// verify, and no packet that another reader does not read as built, is ever returned.
//
// The package also makes a new primary of a person, certify only, with one to eight user IDs (person.go). It certifies
// the user IDs of one primary by another one, reads such a certification back, and puts it into the certificate or into
// a file of its own (certify.go, certify_read.go, certify_merge.go). Nothing calls these yet.
//
// The package also makes the encryption subkey of a person, X25519, binds it under an adopted primary and writes the
// secret block that GnuPG imports (record 0008, rule 10; encrypt.go).
//
// The package also reads a subkey request, the file `<stem>.subkey.pgp` of the hand-off: it splits
// the file into packets ([SplitSubkeyFile]), reads the Public-Subkey packet ([ReadSubkey]), makes
// the key of a primary ([NewPrimaryKey]) and checks one back-signature ([VerifyBackSignature]).
// BindSubkey uses the same functions, so a request that passes these checks is a request that the
// ceremony binds. The faults of a request are [ErrForm], [ErrAlgorithm] and [ErrBackSignature],
// each of them also an [ErrRequest]. The reader opens no file and starts no program.
//
// It writes the packets of such a request too, for a key that a card made: the subkey of a public key and
// a creation time ([NewSubkey]) and its back-signatures through a [DigestSigner] ([BackSign]), which is
// given a digest and answers with r and s. What it writes passes the readers above before it is returned.
//
// It reads an answer in the same way: it splits the file `<stem>.bound.pgp` into its two packets
// ([SplitBoundFile]), reads the issuer of the binding ([BindingIssuer]) and verifies the binding of
// a subkey by a primary ([VerifyBinding]), with the subpackets of the page and no other, so that
// a binding that BindSubkey returns is a binding that the requester accepts, and no other. The
// faults of an answer are [ErrBoundFile], [ErrBinding] and [ErrBindingShape], each of them also an
// [ErrAnswer].
//
// It reads the keyring file of a trust set in its first form ([ReadKeyring]): the public
// certificates of the primaries, in the order of the root list, each held to the fingerprint of its
// entry. A certification that [NewPrimary] or [ExtendPrimary] returns is checked by the same
// function that the reader uses, so the builder returns a certificate that the reader accepts, and
// no other. The faults of that file are [ErrKeyringForm] and [ErrKeyringPrimaries], each of them
// also an [ErrKeyring].
//
// It reads the material that a software root keeps apart from its bundle: it splits one public
// certificate into its packets ([SplitCertificate]), reads a stored file of one signature, binary or
// one armour block ([ReadSignatureFile]), names the issuer of a revocation signature
// ([RevocationIssuer]) and reads a revocation signature with the primary that made it
// ([ReadRevocation]), which accepts exactly what [RevocationSignature] writes and verifies it, with
// the reason, the creation time and the SHA-256 of the packet that the bundle keeps. The faults are
// [ErrCertificateForm], [ErrSignatureFile], [ErrRevocation] and [ErrRevocationReason] (also an
// ErrRevocation). The readers open no file, read no clock and start no program.
//
// It reads a key that ritueel did not make, for the adoption of a person's own primary (record 0008,
// rule 5): [ReadForeignKey] reads the file of one exported secret key, binary or one armour block, and
// tells what it holds without a passphrase: the primary, each user ID with its self-signatures, each
// subkey with its form (public, stub or with a secret) and its binding, the direct-key signatures and
// revocations, and the counts of what is left out. [ForeignKey.Certificate] is not the packets of the
// file: it is assembled by the reader from what the primary's own signatures verify, with every packet
// written by the reader and the unhashed area of every signature rebuilt, so that an edited file cannot
// make it carry a byte that the primary did not sign (except within a signature's own value). The
// certifications of other people, user IDs and subkeys that no signature of the primary confirms, and
// signatures that do not verify are left out and counted. [ForeignKey.OpenSecret] opens the secret of
// the primary only, with the passphrase of the file, and returns a standard-library private key behind a
// signer ([ForeignSecret]). The secret of a subkey is never decrypted or kept. Unlike [ParseSecretKey]
// and [ReadKeyring], which guard the keys that ritueel makes and stay narrow, this reader takes the
// shapes of a long-lived key (many user IDs, subkeys, signatures), each held to a named limit, and
// refuses a malformed file by name: the faults are an [ErrForeignKey] with narrower kinds, and a wrong
// passphrase is an [ErrWrongPassphrase]. It uses go-crypto to read public keys and to verify signatures;
// it reads the framing, the armour, the S2K and the secret numbers itself, so that every buffer that held
// the passphrase or the secret is one that it clears. The reader opens no file, reads no clock and
// starts no program.
//
// A key that is kept after its adoption is kept as a lone secret key packet. [ForeignKey.SecretPacket]
// writes the secret of the primary as one packet (tag 5, version 4, S2K usage 0 and its checksum, no
// user ID, no signature, no subkey) whose public part is the body of the first packet of the
// certificate, and [OpenSecretPacket] reads exactly that packet, at most [MaxAdoptedPacketBytes], with
// the checks of [ForeignKey.OpenSecret], and says what it holds in public ([AdoptedPublic]).
// [PrimaryPublicBody] gives the public part of the first packet of a certificate for the comparison.
//
// The certificate that [ForeignKey.Certificate] writes can be read again, with no secret, by
// [ReadForeignCertificate], which takes the SHA-256 of the certificate from the caller and reads the
// certificate only against it. In plain words: the digest carries completeness and freshness, and the
// reader cannot. The reader accepts the packets only when the certificate that it assembles from them is
// the input, byte for byte, so that every packet in it is one that the primary signed and that the reader
// would have written (an [ErrAdoptedCertificate] says that it would not). That proves "only what the
// primary signed"; it does not prove "all of it" or "the newest": someone who can write the file and
// cannot sign can delete the newest self-signature, a key revocation or the retirement of a user ID, and
// the rest is still such a certificate. The digest must come from a place that the writer of the file
// cannot change. Both readers fill an unexported snapshot of the key out of the signatures that counted,
// and the two give the same snapshot for the same key. The snapshot is what a signature of an adopted key
// is made from; the exported view is for a person to read and cannot steer it.
//
// An adopted key signs through an [AdoptedIssuer], which joins that snapshot to a [crypto.Signer]: RSA
// with 4096 bits (PKCS#1 v1.5), Ed25519 (EdDSA legacy, algorithm 22) or ECDSA on P-384, each with
// SHA-384. The signer is given the SHA-384 digest (and, for Ed25519, which takes no hash, the digest as
// its message), and its answer is checked with the public key of the primary packet, with the standard
// library, before it is used. A signer of the adopted key may be the [ForeignSigner] or any other signer
// of the same key.
//
// The signatures of an adoption are planned before they are signed. [PlanAdoption] needs no signer: from the
// snapshot of the key and the parameters of one ceremony it lists every signature that the adoption makes (the
// self-signatures of the kept user IDs and of the new ones, the direct-key signature when the key has one, the
// revocations of the retired user IDs and the key revocations), each with its kind, subject, type, what it says
// (the end, the key flags and whether they are written, the carried preferences, where they were taken from) and
// the SHA-256 of the exact bytes that it hashes, and it refuses what the signing would refuse. The flags and the
// preferences of a new user ID come from the user ID that the person names as the template, and from no other.
// [ExtendAdopted] makes the same plan and signs it, except the key revocations, which [RevokeAdoptedKey] makes
// from the planned entry; it returns each signature as an [Addition] with the digest that was planned for it.
// [RevokeAdoptedSubkey] is the same for a subkey. [MergeAdoption] and [MergeAdoptionExport] put the whole of an
// adoption into the certificate, one to one with its plan and only into the certificate that the plan was made on
// (the second for the first merge, from the export, where no record holds a digest yet); a key revocation is
// stored apart and never merged. Both check the result before they return it.
// [ArmourPublicKey] writes a certificate as an armour block. The additions are a closed set: a certification of
// another key is none of them.
//
// [BindAdoptedSubkey] binds a new signing or authentication subkey under an adopted primary of each of the three
// kinds. The request is held to the rules of [BindSubkey] by the same code, the subpackets are the same, and the
// subkey ends 13 calendar months after the ceremony. [MergeBindings] adds the subkeys of one ceremony at the end of
// the kept certificate, which stays byte for byte as it was, and refuses a certificate of another primary and one that
// already has the key. The binding itself says nothing of the end of the primary: the caller shows it to the person,
// and a program that reads the certificate takes no signature by the subkey after the primary has ended.
//
// What the caller of a signing for an adopted key must do; the code cannot enforce it. The caller must read a
// kept certificate only against the digest that the newest record of the bundle's history lists for it, as a
// [HeldDigest], and never against a digest made from the file. It must show the person [ForeignKey.SigningBasis],
// and not the per-signature view, as what later signatures are made from. The basis describes the user IDs
// and the direct-key source fully; for the subkeys it gives the fingerprint, the algorithm, the revocation and
// the weak and tied marks only, with no key flags, end or binding time, and a builder that needs more of the
// binding of a subkey must add it to the basis first. The caller must show everything that a re-signing
// carries (the preferences, which are carried without the critical bit that
// they had, and then also listed among the dropped types) and drops (the types of the other subpackets), and
// the key flags of a source that has more than one octet, of which a re-signing writes the first only. Where the source of a user ID is
// weak, it must tell the person that the flags, the primary mark, the end and the preferences of that user ID
// come from a SHA-1 signature, re-sign only when the person confirms it, and never fall back silently to an
// older strong signature. It must show a choice that is tied: the bytes of the packets decided it, and it is
// arbitrary. The two fields [ForeignKey.UncountedClaims] and [ForeignKey.UncountedClaimsNewest] are on the key
// as read from an EXPORT (zero for a key read from a certificate) and are not part of the basis, so the caller
// must read them right after reading the export and before it hands the key on. It must refuse, or ask the
// person, when the export has uncounted claims whose newest time is newer than the newest signature that counted, and also when the count is above zero and
// the newest time is zero, since claims that have no time cannot be compared. It must refuse to build when
// the end of the key has no source, and it must extend the key first when the sources do not agree or one has
// a signature expiration time. An end that is the zero time means that the key never ends; it is not a
// missing value. A user ID whose text is not accepted (the basis says TextOK is false) holds a character that
// a person cannot read as written: the caller must not sign over it as if it were an ordinary user ID, and
// must ask. The basis names a primary user ID only when a live user ID carries the primary flag in its newest
// source, and none otherwise: the caller must take the user ID that gets the primary flag as an explicit
// choice of the person and never derive it from the basis or take the first of a list.
//
// A user ID has the one shape of the page, and each part of it follows the rule of its key in
// ritueel.yaml, so that no text of a caller can add a character that a person cannot read or an
// address that the user ID does not show.
//
// Every function returns no bytes when it returns an error. Times are whole seconds between 1970
// and 2106; a time with a fraction of a second is an error, never rounded. Every signature carries
// the Issuer Fingerprint subpacket (hashed) and the Issuer Key ID subpacket (unhashed).
package openpgp
