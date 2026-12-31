// Package cloudkms is the cloud key service of a root: the store aws-kms of record 0004 and
// docs/reference/kms-root.md. Three ceremonies of a company's root call it: the birth, the renewal, and the one that signs
// an intermediate. One ceremony of a key for software calls it, to make a signing key below the main key. The command
// `sign release` signs with such a key. The way of a signing key is apart from that of a root key. All of it was tried with a made-up service only, never with the real one.
//
// It makes the calls to AWS KMS that ritueel makes itself, and it signs through atom's driver
// (atoom.id/key/awskms), which is linked in process and may not make a key. Each role of the holder has a
// type of its own, with only the calls of that role:
//
//   - [Admin] makes a multi-Region key with its replica ([Admin.Birth]) and ends a test key
//     ([Admin.EndTestKey]). It has no call that signs and none that deletes.
//   - [BreakGlass] makes the replica of a test key, when a test run asks for that. It has no other call.
//   - [Reader] reads a key and its replica back and runs the checks 1 to 8 of the page.
//   - [Ceremony] is a Reader with a session of the ceremony role. It also runs check 9, and it is the
//     only type that opens a root key that signs. The checks run again before every signature.
//   - [Deletion] schedules the deletion of a test key, for [Admin.EndTestKey], and of nothing else. The
//     deletion of a root key is an act of the holder: ritueel never does it (record 0004, rule 11).
//   - [SigningAdmin] makes a signing key ([SigningAdmin.Birth]) and reads it back. It is the one admin role that signs:
//     once, at the birth, that the key belongs to its main key (record 0032, rule 4).
//   - [SigningKey] is a key that signs files below a main key ([OpenSigningKey]). It is a single key and
//     never a root key, and its client has two reads and Sign.
//
// The package also reads a requester's key for check 7 of the hand-off contract ([EvidenceConnector]), with
// three reads and, when a read role is named, AssumeRole. `check request` and `apply` use it.
//
// A caller gives the rest of the package its clients. One file, load.go, takes the caller's own credentials from
// the standard places of AWS and makes clients with them: [ConnectAdmin] and [ConnectCeremony] for a root,
// [ConnectSigningAdmin] and [ConnectSigning] for a signing key, and [EvidenceConnector] for a requester's key. It keeps, prints and stores
// none. For each of them it refuses a configuration that sends the calls to another address than the service's
// own ([AddressError]). No other file names a function of the AWS library that loads a configuration or a
// credential, a test holds the package to that, and in a test binary load.go connects to nothing.
//
// # The birth of a key
//
// AWS does not share a key policy between the keys of a multi-Region set, and the final policy refuses new
// replicas to everyone but the break-glass principal. So a key is made in this order: the key, with a first
// policy under which nobody can sign and the admin role can replicate to the one replica Region; the
// replica, which has the final policy from its first moment; the final policy on the key; and then
// everything is read back from both Regions. Each ARN is given to the caller at once, for the birth journal.
//
// The tags go into the two calls that make a key, and never into a later one. A caller can give the first
// policy too, and more tags ([Making]). For a test key the break-glass role can make the replica: then the
// final policy goes on the key first, the replica is made with no policy, because AWS refuses one that its
// caller could not change, and the admin role writes the final policy on the replica after that. Every key is
// named by its ARN: no alias is made, read or needed.
//
// AWS refuses a key policy under which its own caller could not write the next one, and has a parameter that
// turns this refusal off. The package never sets it. A key whose policy nobody can write can no longer be
// managed by its holder, and a mistake in a role's name would then cost a root key and not an error.
//
// # What the package cannot see
//
// The admin role may write the key policy, because AWS refuses a policy that locks out its own caller. So a
// person with the admin role can give a role the right to sign, sign, and put the old policy back. The
// checks see the policy of the moment they run. Only the audit trail of the holder shows the rest.
//
// The checks read what the key's own policies allow. They do not judge who else may write the policy or
// make a grant, because the page has no check for it.
//
// # Text from the service
//
// A policy, a tag and a principal are written by others. They are bounded before they are parsed, and an
// error holds fixed words, never the text of the service. Of an error of the service only its code is shown.
package cloudkms
