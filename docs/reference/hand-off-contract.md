# Hand-off contract, version 1

*ritueel's newest version, 0.2.0, is an unsigned pre-release. The checks of the certifier and the checks of the requester are built as libraries, except most of the checks for the type `ssh-ca-key`. What the commands do today is listed under [Built so far](/reference/cli/#built-so-far). This is version 1 of the specification ([issue #7](https://github.com/truvity/ritueel/issues/7)), and its [test vectors](/reference/hand-off-contract/#test-vectors) follow it; the README of the set lists the rules that have no vector yet. The choices that had a real alternative are in [Choices made](/reference/hand-off-contract/#choices-made).*

A system that holds intermediate keys, called the **requester** on this page, and ritueel, called the **certifier**, depend on neither product nor shared code. They meet at standard formats (PKCS#10, X.509, OpenPGP packets and attestation certificates; [record 0001](../decisions/0001-what-ritueel-is.md), rule 14), and this page is the one place that says exactly which. A requester can be built from this page alone, and so can a certifier. The vocabulary (root, intermediate, ceremony) is in [Root and intermediate](/learn/root-and-intermediate/).

## What travels

| Kind | The requester sends | The certifier sends back |
|---|---|---|
| X.509 intermediate (`x509-intermediate`) | A PKCS#10 certificate request, and a proof file | A certificate, and a result file |
| OpenPGP subkey, for signing or authentication (`openpgp-subkey`) | The public subkey and its back-signatures (one for every active primary) as OpenPGP packets, and a proof file | The subkey bound by a primary, as OpenPGP packets, and a result file |
| SSH CA key (`ssh-ca-key`) | The public key as an OpenSSH line, an SSH signature by that key, and a proof file | A result file: the key is on the next [SSH CA key list](/reference/ssh-ca-key-list/) |

The key is made where it will live (a YubiKey slot, a card's OpenPGP applet, an AWS KMS key, or a file in development) and never leaves. Only public keys, signatures and certificates travel. The proof file says where the key lives and carries the evidence for it. An SSH CA key is not certified: a host trusts it by being given its public key, so ritueel lists it instead.

## The floor: PKCS#10 in, X.509 out

The least a system that holds an X.509 intermediate needs from a root is a certificate for its request. That is the **floor** of this contract: the requester sends a PKCS#10 request, as in [the request](/reference/hand-off-contract/#the-request), and gets back a certificate. Any certificate authority that can be configured to the profile below serves the floor; ritueel serves the floor and the rest of the contract. The floor is X.509 only: an OpenPGP subkey and an SSH CA key need the full contract.

**What the CA issues.** The rows of [What is issued](/reference/hand-off-contract/#what-is-issued) that the requester checks on the floor (version 3, the subject, the public key, the four requested extensions and the validity), and nothing critical besides. In the terms of a CA tool:

- Copy the subject and the public key of the request, unchanged.
- Copy the requested extensions with their criticality: basic constraints (critical, `cA` true, path length 0), key usage (critical, `keyCertSign`, and `cRLSign` when asked), name constraints (critical, at least one permitted subtree), and extended key usage (required in the request). Add no other critical extension.
- Make it valid for 13 calendar months from the time of issue.

The serial number, the form of the key identifiers and the issuing key are the CA's own; ritueel uses P-384 and `ecdsa-with-SHA384`, and a CA on the floor should too. The requester accepts a CA certificate with an ECDSA key on P-256, P-384 or P-521, an Ed25519 key, or an RSA key of 2048 bits or more, signed with SHA-256, SHA-384 or SHA-512, or with Ed25519. It refuses any other key or signature, a SHA-1 or MD5 signature included. [The test vectors' README](https://github.com/opwerm/ritueel/blob/main/testdata/hand-off/README.md) has an `openssl` recipe that issues a floor certificate for a vector's request.

**What the requester checks on the floor.** Of [its checks](/reference/hand-off-contract/#what-the-requester-checks-before-it-installs), those that need nothing but the certificate: that it is signed by a CA certificate the operator installed (`issuer`), that it holds the requester's own key (`key-mismatch`), the profile (`profile`) and the validity (`validity`). The version, `request_sha256`, the digests of `result.json` and the trust sequence cannot be checked, because there is no result file. The requester reports those checks as not run, never as passed, and reports that nobody but itself checked where its key lives: the certifier's checks 6 to 8 are not run on the floor ([principle 4](/principles/)).

**Trust on the floor.** The requester's anchors are the CA certificates the operator installed, and nothing else. The certificate must be signed by one of them itself. The requester builds no chain through other certificates, so the operator installs the CA certificate that signs the answer. A signed [root list](/reference/root-list/) is optional: without one there is **no trust sequence and no protection against rollback**, so an older file of anchors put back in place is accepted, as a TLS client accepts the file it is given.

**The full contract** is the floor plus the proof file and its evidence, the result file, the reason codes, and the trust sequence with the signed root list. A requester that sends a proof file gets all of it from ritueel.

## Messages and files

A message is a set of files that share a **stem**, a name the requester chooses: lower-case letters, digits and hyphens, 1 to 63 characters, starting with a letter or a digit. The certifier repeats the stem in its answer.

| Message | Files |
|---|---|
| X.509 request | `<stem>.csr.pem`, `<stem>.proof.json` |
| OpenPGP request | `<stem>.subkey.pgp`, `<stem>.proof.json` |
| SSH CA key request | `<stem>.sshca.pub`, `<stem>.sshca.sig`, `<stem>.proof.json` |
| Answer, always | `<stem>.result.json` |
| X.509 answer, issued | `<stem>.cert.pem` |
| OpenPGP answer, issued | `<stem>.bound.pgp` |
| SSH CA key answer, issued | None: the key is on the list, and the result file says so |

**JSON files** are one UTF-8 object, with no byte order mark and no more than 256 KiB. A member name appears once. A member this page does not define is an error, not something to skip. Numbers are integers. A member is never `null`; an integer is between −9007199254740991 and 9007199254740991, the range that the canonical form of RFC 8785 holds exactly; nesting is at most 10,000 levels deep. A time is `YYYY-MM-DDThh:mm:ssZ` in UTC (RFC 3339, whole seconds). A digest is SHA-256 in lower-case hexadecimal. A certificate or a public key inside JSON is standard Base64 (RFC 4648, with padding) of its DER encoding, as in the `x5c` member of a JSON Web Signature (RFC 7515, section 4.1.6).

**Transport is not specified.** The files may travel in a shared directory, on removable media, as attachments or as pipeline artifacts. No network protocol is defined, and nothing authenticates the requester. Authenticity comes from the ceremony: the requester prints the fingerprint of its key when it makes the request, and the person at the ceremony compares it with the one the certifier shows before anything is signed. Integrity of the answer comes from the answer itself: a certificate or a binding signature verifies against a root that the requester already trusts.

## Versioning

- Every JSON file has the member `handoff`, an integer. This page is version `1`.
- A receiver that does not know the version refuses the message with `version-unsupported` and reads nothing else in it.
- The answer carries the version of the request it answers. A requester refuses an answer whose version is not the one it sent.
- **The types.** `x509-intermediate`, `openpgp-subkey` and `ssh-ca-key` are all version 1. A receiver that does not know a type refuses it with `malformed`. From the first version, 0.1.0, on, version 1 is not rewritten for `x509-intermediate` and `openpgp-subkey` ([the fixed formats](https://github.com/opwerm/ritueel/blob/main/GOVERNANCE.md#formats-fixed-by-the-first-version)), and a new type is a new version. The type `ssh-ca-key` is not fixed: its checks are not built.
- Any change to a member, a rule, a profile or a reason code that can turn an accepted message into a refused one, or the reverse, is a new version. A rewording that changes no outcome in the test vectors is not.
- **The compatibility window.** A release of the certifier states the versions it reads. It drops a version only in a major release, and not earlier than 24 months after the first release that read its successor.
- The test vectors are versioned with the contract (`testdata/hand-off/v1/`). A change to a vector that flips its outcome is a new contract version.

## The proof file

`<stem>.proof.json` ties a request to its evidence.

| Member | Required | Meaning |
|---|---|---|
| `handoff` | yes | The contract version, `1`. |
| `type` | yes | `x509-intermediate`, `openpgp-subkey` or `ssh-ca-key`. |
| `request_sha256` | yes | SHA-256 of the request: the DER of the CSR, the bytes of the `.subkey.pgp` file, or the bytes of the `.sshca.pub` file. It binds the proof to its request and catches a swapped pair of files. |
| `store` | yes | Where the key lives: `piv` (a PIV applet, as on a YubiKey), `openpgp-card`, `aws-kms` or `software`. |
| `evidence` | for `piv`, `openpgp-card` and `aws-kms`, absent for `software` | The proof, as below. |
| `primaries` | for `openpgp-subkey` only | The fingerprints (40 hexadecimal digits each, version 4) of every active primary on the signed root list the requester read, in the order of that list. |
| `capabilities` | for `openpgp-subkey` only | A list of one capability: `["sign"]` for a signing subkey (key flag `0x02`), or `["authenticate"]` for an authentication subkey (key flag `0x20`), such as one that serves SSH. Version 1 binds no other capability and no subkey with two. |
| `use` | for `ssh-ca-key` only | `user` or `host`: whether the key will sign SSH certificates for users or for hosts. One key does one; a host that trusts user CAs is not made to trust host CAs. |

### `piv`

```json
{ "attestation": ["<slot certificate, Base64 DER>", "<card certificate, Base64 DER>"] }
```

The YubiKey makes two certificates on request. The first is the **attestation certificate of the key's slot**: it says that this key was made inside this token, and carries its policy. The second is the **token's own certificate** (slot F9), which signed the first. The list is in this order, leaf first. Certificates above them (the maker's intermediates) are not on the token. The certifier uses its own pinned copies. It reads only the first two certificates of the list, and a later one never helps to build a chain. **A root in the file is never trusted.** Only the roots the certifier has pinned are.

What the certifier reads from the slot certificate:

| Extension (`1.3.6.1.4.1.41482.3.…`) | Content |
|---|---|
| `.3` | Firmware version, three raw bytes (`05 08 00` is 5.8.0). |
| `.7` | Serial number, a DER INTEGER. |
| `.8` | Two raw bytes: PIN policy (1 never, 2 once, 3 always), then touch policy (1 never, 2 always, 3 cached). |
| `.9` | Form factor, one raw byte. It may be absent. When it is there it is recorded and not enforced. |

Firmware 5.7 and newer chain to the maker's *current* attestation root; older tokens chain to the earlier PIV root. The certifier pins whichever roots the holder lists, so a chain that ends in an unpinned root is refused. The certifier also needs the maker's **intermediates**: the list that piv-go v2.6.0 embeds lacks the intermediate that firmware 5.8 uses, and its built-in verification fails. The certifier's pinned set is therefore the maker's current root plus the full intermediate set in the attestation bundle, and a card whose intermediate is missing from it is refused until the attestation bundle is refreshed.

### `openpgp-card`

```json
{ "attestation": ["<key certificate, Base64 DER>", "<card certificate, Base64 DER>"] }
```

The key lives in the OpenPGP applet of a card, and the card attests it with its own command (on a YubiKey, `80 FB 01 00`, after the user PIN is verified). The list holds the certificate the card returns for the key, then the card's own attestation certificate that signed it, leaf first. The certifier chains them to a pinned root of the maker through the maker's intermediates, from its own pinned copies, as for `piv`; on firmware 5.8 the chain passes through the intermediate "Yubico OPGP Attestation B2 1". This store is the one a person's daily subkey uses, with the person's own card as the requester. A request of the type `x509-intermediate` with this store is refused with `store-not-allowed`, as is a request of the type `ssh-ca-key`: the attestation says nothing of a PIN rule.

What the certifier reads from the certificate of the key, as it was [measured on 2026-12-24](/research/yubikey-openpgp-attestation-fields-2026-12-24/). Each value is DER, unlike some of the raw bytes of a PIV slot:

| Extension (`1.3.6.1.4.1.41482.5.…`) | Content | Must be there |
|---|---|---|
| `.1` | The name of the cardholder, a UTF8String. Its form is checked, and it is not recorded. | no |
| `.2` | The source of the key, an INTEGER: 1 is a key that the card made. | yes |
| `.3` | Firmware version, an OCTET STRING of 3 bytes (`05 08 00` is 5.8.0). | yes |
| `.4` | The fingerprint that the card held for the key when it attested it, an OCTET STRING of 20 bytes. | yes |
| `.5` | The creation time that the card held for the key, an OCTET STRING of 4 bytes: seconds since 1970, the highest byte first. | yes |
| `.6` | The signature counter, an INTEGER, for the signature key only. Its form is checked, and it is not recorded. | no |
| `.7` | Serial number, an INTEGER. | yes |
| `.8` | Touch setting, an OCTET STRING of 1 byte: 0 off, 1 on, 2 on and fixed, 3 cached, 4 cached and fixed. A fixed setting cannot be changed until the key is deleted. | yes |
| `.9` | Form factor, an OCTET STRING of 1 byte. | no |

The card writes `.4` and `.5` from what a program told it. **So the requester writes the fingerprint and the creation time of the subkey to the card before it asks for the attestation**, and an attestation that was made earlier is refused.

Decided on 2026-12-25: the certifier holds the evidence to the card, to the origin of the key and to its touch setting, wherever it judges a request (`ritueel check request` and `ritueel apply`). The origin is always held (check 7). The serial number is held when the delegation names a card, and the touch setting when the delegation asks for one (check 9). Only a delegation of a personal bundle does either, and `check request` refuses a personal bundle. So today only `ritueel apply` compares the two.

The attested touch setting is the setting at the time of the attestation. A setting that is not fixed can be changed on the card later.

### `aws-kms`

```json
{ "key_arn": "arn:aws:kms:eu-west-1:123456789012:key/11111111-2222-3333-4444-555555555555",
  "public_key": "<the public key, Base64 DER SubjectPublicKeyInfo>" }
```

The ARN names the key together with its Region and account. A bare key identifier does not, and the same identifier can exist in two Regions. The `key_arn` has the form `arn:PARTITION:kms:REGION:ACCOUNT:key/ID`. The partition is `aws`, or `aws` followed by lower-case letters and hyphens, such as `aws-cn`. The Region is 1 to 32 lower-case letters, digits and hyphens, and starts with a letter. The account is 12 digits. The ID is a UUID in lower-case hexadecimal, or `mrk-` and 32 lower-case hexadecimal digits. Any other text is `malformed`. An alias ARN, an alias and a bare key identifier are examples. The public key is a claim. **The certifier does not trust it: it reads the key from KMS** with `DescribeKey`, `GetPublicKey` and `GetKeyPolicy`, and compares. A key in the certifier's own account is read with its own credentials. **A key in another account is read through a small read-only role inside that account**, because `GetKeyPolicy` does not work across accounts. The requester creates the role. It allows `DescribeKey`, `GetPublicKey` and `GetKeyPolicy` on that key, nothing else (no `Sign`), and trusts the certifier's principal to assume it. The certifier assumes the role and reads the key and its policy as a same-account caller, so the single-principal rule below is checked the same way for both. The role's ARN is not taken from the request: the certifier's policy lists it for the requester, so a request cannot make the certifier assume a role of its choosing. **The certifier re-reads the public key itself. It never accepts a copy of the description, the policy or the key in the proof**, not even one marked unverified. A proof whose key the service refuses is refused (`proof-invalid`). The service refuses with one of these answers: AccessDeniedException, AccessDenied, NotFoundException, InvalidArnException, DisabledException, KMSInvalidStateException, UnsupportedOperationException or InvalidKeyUsageException. Any other failure leaves the check not decided. This covers a throttle, a timeout and a fault of the service. Nothing is accepted or refused, no answer is written, and the check is run again. **KMS has no attestation.** The evidence for a KMS key is what the certifier reads: the key's description, its public key and its policy. The audit trail of the key's uses is the holder's to watch. The certifier does not read it. One further fact applies to an OpenPGP key in KMS: the OpenPGP creation time fixes the fingerprint and is not KMS's creation date, so the requester has to keep it (for example as a tag on the key) and put it in the subkey packet; the certifier takes it from the packet.

### `software`

No `evidence`. A software key proves nothing about where it lives. The certifier accepts it only when its policy says so, which is the development setting, and it records the key as unprotected.

## X.509 intermediate

### The request

`<stem>.csr.pem` is a PKCS#10 certificate request (RFC 2986), PEM-armoured with the label `CERTIFICATE REQUEST`. The file holds one such block and nothing else. The file starts with the line `-----BEGIN CERTIFICATE REQUEST-----`, has one or more lines of base64, and ends with the line `-----END CERTIFICATE REQUEST-----`; the two marker lines have nothing else on them, and one line end may follow the last one and nothing else. The line end is LF or CRLF, one kind in the whole file. A line of base64 has 1 to 76 characters of the standard alphabet and `=`, so there is no blank line, no space, no tab and no header line. The lines together are the standard base64 text, with padding, of the DER of the request: decoding it and encoding it again gives the same text. A file that breaks one of these rules is `malformed`. The file and the request in it are each at most 256 KiB, the limit of a JSON file; a larger one is refused before it is read.

- The request is PKCS#10 version 1: the version number in the file is 0 (RFC 2986, section 4.1). A request whose version number is 1, or any number other than 0, is refused.
- The key is ECDSA on P-384 (`id-ecPublicKey` with `secp384r1`). Version 1 accepts no other key type.
- The request is signed by that key with `ecdsa-with-SHA384`, and with no other algorithm: a request signed with SHA-1, SHA-256 or SHA-512 is refused. This is the proof of possession; for a key in a YubiKey or in KMS the device makes the signature.
- The key of the request is not the key of any root key of the bundle (the keys on its [root list](/reference/root-list/)).
- The subject is the name the requester wants in the certificate. The certifier issues it as asked or refuses; it never rewrites it. A subject has this form in version 1:
  - It is a name of RFC 5280, section 4.1.2.4, in DER, and neither it nor a relative name of it is empty. The attributes of a relative name that holds several stand in DER order (X.690, section 11.6).
  - Any attribute type is accepted. Every value is a PrintableString or a UTF8String of at least one character, with these exceptions, which RFC 5280, Appendix A.1, defines. A domain component and an e-mail address attribute are IA5Strings, and must be. A country, a serial number and a distinguished name qualifier are PrintableStrings, and must be; a country has exactly two characters. A value of another string type (a BMPString, a TeletexString, a NumericString), or one that is not a string (an integer, an octet string), is refused.
  - A PrintableString holds only the characters of its definition: letters, digits, space and `'()+,-./:=?`. So `_`, `@`, `!`, `;`, `*` and `&` are not allowed in a PrintableString.
  - Every character of a value is printable ASCII: the letters A to Z and a to z, the digits, the space and the punctuation signs of ASCII (U+0020 to U+007E). A value has no space at its start or its end, and no two spaces in a row. A value may hold `/`, `,` or `=`, which some tools print as separators between the parts of a name, so a person reads a subject in a form that prints each part on its own line, and not in a form that joins the parts with signs.
  - The 17 attribute types that RFC 5280, Appendix A, names have the string type and the size given here. The upper bounds hold for a value, counted in characters: 64 for a common name, an organisation, an organisational unit, a title and a serial number; 128 for a locality, a state or province and a pseudonym; 32768 for a name, a surname, a given name, initials and a generation qualifier; 255 for an e-mail address; exactly 2 for a country. A domain component and a distinguished name qualifier have no upper bound. An attribute type that the table does not know, such as a street or a private type, is a PrintableString or a UTF8String of one character or more, with no upper bound.
  - An attribute type stands once in a subject. The exception is an organisational unit and a domain component: each may stand more than once, each time in a relative name of its own, and never twice inside one relative name.
  - The subject is not the name of any root key of the bundle (the names of its root certificates). Names are compared as OpenSSL compares them (OpenSSL 3.5, read 2026-11-14): without regard to case, and with a run of spaces as one space.
- The bundle holds each root name once and each root key once. A list of roots in which one name has two keys, or one key has two names (names are compared as for the subject, above), is refused before the request is read, as a fault of the certifier's own setting, with no reason code. The same root listed twice counts as one.
- The extensions the requester wants are in the standard `extensionRequest` attribute (RFC 2985, section 5.4.2). The request has this one attribute, with exactly one value, and no other attribute: a request with a challenge password, or with a second `extensionRequest`, is refused. Version 1 knows these extensions:

| Extension | In the request |
|---|---|
| Basic constraints | Critical. `cA` true, path length 0. |
| Key usage | Critical. `keyCertSign` is required. `cRLSign` and `digitalSignature` may be added. |
| Name constraints | Critical. At least one permitted DNS name or URI constraint. Permitted IP ranges may be added. Excluded subtrees: with a permitted IP range, none; with none, either none or exactly `0.0.0.0/0` and `::/0` (every IP address), both present. Every other excluded subtree is refused. |
| Extended key usage | Required. Not critical. serverAuth, clientAuth, or both, each once. It states what the certificates under the intermediate are for. |

Any other extension, and a known extension whose value is not the one in this table (a path length other than 0, an extension that is not critical, a key usage without `keyCertSign`), is refused with `policy`. So is a request without extended key usage, and one whose extended key usage is critical, names `anyExtendedKeyUsage` or any purpose other than those two, or names a purpose twice. So is a request in which an extension stands twice, and one whose extended key usage is empty. The key usage is a BIT STRING with no trailing zero bit and the count of unused bits that follows from it, and the extended key usage is a SEQUENCE of object identifiers, both in DER; another encoding of the same value is refused with `policy`.

**The names in the name constraints.** A permitted subtree is a DNS name, a URI constraint or an IP range, and nothing else. A URI constraint is a host (`example.com`) or a period and a domain (`.example.com`), with no scheme, port or path. An IP range is an address and a mask, 8 octets for IPv4 and 32 for IPv6 (RFC 5280, 4.2.1.10). The mask is ones followed by zeros, the address has no bit set beyond the mask, and an IPv4 address is not written as IPv6. One address has a mask of all ones (`/32` or `/128`). A request whose only permitted subtrees are IP ranges is refused, because it would leave DNS names and URIs without a limit. A request that permits an IP range has no excluded subtree. A request that permits none excludes nothing, or the two ranges of the table. A subtree has its base and nothing else (RFC 5280, 4.2.1.10: the minimum is 0 and the maximum is absent): a subtree with a minimum stated, even 0, with a maximum, or with any other element after its base is refused. A subtree of any other kind is refused: an e-mail name, and an other name, an X.400 address, a directory name, an EDI party name or a registered ID. A name has the form RFC 5280 gives its kind. A DNS name and a URI host are in the syntax of RFC 1034, sections 3.1 and 3.5, and RFC 1123, section 2.1, as this page profiles them, in lower case: letters a to z, digits and hyphens, in labels joined by single periods. A label has 1 to 63 characters and no hyphen at its start or its end. The name has at most 253 characters; the period at the start of a URI constraint does not count. Its last label is not all digits, so that the last label is not a number. A name is not empty, has no wildcard and no upper-case letter, and has no period at its end. Only a URI constraint may have one period at its start. The name constraints hold the permitted list and then the excluded list, each at most once, in DER, and the base of a subtree is a general name with a tag from 0 to 8. A list of subtrees that is present is not empty, and the name constraints are not an empty sequence.

**What a name constraint permits and what it bounds.** A permitted DNS name permits that name and every name below it (RFC 5280, 4.2.1.10): `example.org` permits `example.org` and `www.example.org`, and not `badexample.org`. A name constraint bounds only the kinds of name that it holds, because a certificate with no name of a kind is acceptable to a verifier (RFC 5280, 4.2.1.10). A certificate under the intermediate is bounded in IP addresses when the request permits an IP range or excludes the two ranges, in DNS names when the request holds a DNS name, and in URIs when it holds a URI constraint. It is not bounded in e-mail names, other names or directory names, because no request may name them; extended key usage is the only limit there. Go 1.27 and OpenSSL 3.5 both read it so (2026-11-14): a certificate with a URI name or an e-mail name passed an intermediate whose only permitted name was a DNS name.

**A permitted IP range bounds both families.** IPv4 and IPv6 addresses are one kind of name. Once one range is permitted, an address that is in none of the permitted ranges is not permitted, in either family. So an intermediate that permits only IPv4 ranges permits no IPv6 address. Go 1.27, OpenSSL 3.5 and OpenSSL 3.6 read it so (2026-12-27): below an intermediate that permits `192.0.2.0/24`, both rejected `198.51.100.7`, `2001:db8::7` and `::1`.

The certifier **issues exactly what was asked, or refuses**. The request is the requester's statement of how much power it needs, and the policy of the certifier says how much it may have. A request for more than the policy allows is refused, not trimmed. Validity is the one thing the request does not carry: the certifier decides it.

### What the certifier checks

In this order. The first check that fails gives the reason code; the others are not reported.

| # | Check | Code |
|---|---|---|
| 1 | The contract version is known. | `version-unsupported` |
| 2 | The files parse, with no unknown or repeated member. | `malformed` |
| 3 | `request_sha256` is the digest of the request. | `request-mismatch` |
| 4 | The key is ECDSA P-384. | `algorithm-unsupported` |
| 5 | The request's signature verifies with its own key. | `possession-invalid` |
| 6 | The store is allowed by the policy and by the type of the request. | `store-not-allowed` |
| 7 | The evidence is valid, as below. | `proof-invalid` |
| 8 | The key in the evidence is the key in the request. | `key-mismatch` |
| 9 | The policy accepts the request, as below. | `policy` |
| 10 | The person at the ceremony confirms. | `declined` |

**The code of a request that is refused for its form or its content.** The order is the order of the checks above, and the first fault gives the code. A fault of the form of the request file or of the request is `malformed` (check 2): the DER shape, the version, the attributes (not exactly the one `extensionRequest` with one value, or no extensions), the shape of an extension (its object identifier, its critical flag, its octet string), the structure of a name (a name or a relative name that is empty, a name that has bytes after it, a relative name that is not in DER order, a value that is constructed, of a class other than universal, or followed by bytes), the size, a file that is not one block with the label above, a key that is not a public key structure, or a P-384 key that is not in canonical form. A key that is not P-384 is `algorithm-unsupported` (check 4). A signature with another algorithm than `ecdsa-with-SHA384`, or one that does not verify, is `possession-invalid` (check 5); an algorithm element that is not well-formed is `malformed`. A signature that is not one ECDSA value in DER (two INTEGERs in their shortest form, in one SEQUENCE, with nothing after it) is `possession-invalid` too. A signature element that is not a BIT STRING with no unused bits is `malformed`. Everything about what the request asks for is `policy` (check 9): the text and the string types of the subject (a value that is not a string, as an integer or an octet string, a value of another string type, an empty value, a value above its upper bound), every extension and its value (a value that is not DER, an extension that stands twice, an empty extended key usage), the name constraints (their structure, a minimum or a maximum, the kinds and the form of a name), and a key or a name equal to that of a root key of the bundle. The order of the checks holds inside a subject too: a fault of form anywhere in the subject is `malformed`, also when a fault of content stands earlier in it.

**Evidence for a PIV key (check 7).** Both certificates parse. The chain from the slot certificate through the token's certificate and the maker's intermediates leads to a pinned root, with every certificate valid at the time of the ceremony; the token's certificate is a CA with path length 0. The subject of the slot certificate is exactly one name with one attribute, the common name. It is written as a UTF8String or a PrintableString. Its value is `YubiKey PIV Attestation <slot>`. The slot is written in lower case. It is `9a`, `9c`, `9d` or `9e`, or a hexadecimal number from `82` to `95`. The extensions `.3`, `.7` and `.8` are present and have the right length. A missing or wrong one is `proof-invalid`. The serial number is a positive integer in its shortest form, of at most 8 octets. Each certificate is at most 16 KiB. The public key in the slot certificate is an ECDSA key on P-384. Any other key is refused with `proof-invalid`. **Evidence for an OpenPGP-card key (check 7).** Both certificates parse, and the chain from the key's certificate through the card's certificate and the maker's OpenPGP intermediates leads to a pinned root, with every certificate valid at the time of the ceremony. A certificate is valid in its first second and in its last second. The certifier keeps the maker's PIV intermediates and OpenPGP intermediates apart: a chain needs an intermediate of its own kind, so a PIV key never passes as a card key. The intermediate of its own kind is the one that signed the card's certificate; an intermediate above it may serve both kinds, as Yubico's `Attestation Intermediate` does. The key's certificate is not a CA, and the card's certificate is a CA with path length 0. A certificate with a critical extension that the certifier does not know is refused with `proof-invalid`. The public key in the key's certificate is an ECDSA key on P-384. Any other key is refused with `proof-invalid`. The subject of the key's certificate is exactly one common name, written as for a PIV key: `YubiKey OPGP Attestation SIG` for a request whose capability is `sign`, and `YubiKey OPGP Attestation AUT` for `authenticate`. The extensions are those of [the table above](/reference/hand-off-contract/#openpgp-card). These are refused with `proof-invalid`: an extension that must be there and is not, one that stands twice, a value of another type or length or with bytes after it, a serial number that is not positive, a touch setting that is not in the table, a source other than 1, a firmware older than 5.7.4 whatever the policy says, and a fingerprint or a creation time that is not the one of the subkey in the request, all zeros included. An extension of the same arc that is not in the table is recorded by its name and not read; when it is critical, the evidence is refused. When the attested key is not the key of the request at all, the code is `key-mismatch` (check 8). **Evidence for KMS (check 7).** The key's state is `Enabled`, its usage `SIGN_VERIFY`, its spec `ECC_NIST_P384`, its origin `AWS_KMS` and its manager `CUSTOMER`, and the ARN in the proof is the ARN KMS reports, character for character. The key policy has a `Version` of `2012-10-17` or `2008-10-17`. A policy that the certifier cannot read is `proof-invalid`. Two examples are a `Statement` list that is empty, and a `Principal` that is a string other than `*`, a list, a number or a boolean.

**Key match (check 8).** The attested public key (PIV or OpenPGP card), the key KMS returns, and the `public_key` in the proof, where one is given, are all the key in the request.

**Policy (check 9).** The policy is the certifier's, and is not part of the wire format. The reference policy of the test vectors has these rules, and a certifier may add more:

| Rule | Reference value |
|---|---|
| Firmware of a YubiKey | 5.7.4 or newer. |
| PIN policy of the key | Once or always. Never is refused. The attestation of an OpenPGP-card key holds none, so the rule is not applied to it. |
| KMS key policy | Every statement that allows `kms:Sign` (directly, or through `kms:*`) names the same single principal: a role or a user, not a wildcard and not the account root. A key with no such statement is refused. An action is compared without regard to case. A `Deny` statement and a `Condition` are ignored, so a principal that a condition pins is still counted. A principal that is a service, a federated name or a canonical user is refused. The rule reads the policy of the key that the ARN names, and nothing else. It does not count a principal that may call `kms:CreateGrant`, `kms:PutKeyPolicy` or `kms:ReplicateKey`, although such a principal can give itself the right to sign later. It does not read the policy of a replica of a multi-Region key. The certifier records whether the key is multi-Region and does not refuse it. |
| Name constraints | Present, and every permitted subtree inside the entries the policy lists for the requester: its URI hosts, its DNS names and its IP ranges. A permitted URI constraint is inside only when it equals a listed URI host, a permitted DNS name only when it equals a listed DNS name, and a permitted IP range only when it equals a listed range. A range inside a listed range is refused. A request for less than a listed entry, such as `a.example.org` when the policy lists `example.org`, is refused on purpose: the request names the entry. An entry that is a period and a domain is an entry of its own: `.example.org` is inside when the policy lists `.example.org`, and not because it lists `example.org`. A URI constraint that is a host with no period at its start is the one form of name that two verifiers read differently (Go 1.27 and OpenSSL 3.5, read 2026-11-14): Go's standard library also permits the subdomains of the host, and OpenSSL permits only the host, as RFC 5280 says; a period and a domain is read in the same way by both. So no URI constraint can mean the host alone for a verifier written in Go, and a policy that needs that cannot be written. A request with a permitted IP range has no excluded subtree. A request with none has no excluded subtree, or exactly `0.0.0.0/0` and `::/0`, both present, in either order: every IP address, as two `iPAddress` subtrees of the zero address with the zero mask (8 and 32 octets), so that an IP address is not left unconstrained (RFC 5280). Any other excluded subtree, alone or beside these, is refused, and so is an e-mail name as a permitted subtree. |
| Validity | 13 calendar months. |

Touch policy and form factor are read and recorded, and the reference policy does not enforce them. A chain to the maker shows a card of the maker, and not whose card it is: [an OpenPGP request](/reference/hand-off-contract/#what-the-certifier-checks-1) has one more rule for that. A certifier that is given no delegation runs the rules of check 9 that need none. It reports check 9 as not run, and it never accepts the request.

### What is issued

The profile of the certificate. On the full contract the requester checks every row, and the extensions stand in the order of the rows: basic constraints, key usage, name constraints, extended key usage, subject key identifier, authority key identifier.

| Field | Value |
|---|---|
| Version, serial | 3. A positive number of at most 20 bytes from a cryptographic random source, with at least 64 random bits. |
| Signature | `ecdsa-with-SHA384`, by a root key on P-384. |
| Issuer | The subject of the issuing root. |
| Subject, public key | The CSR's, unchanged. |
| Validity | `notBefore` is the ceremony time; `notAfter` is 13 calendar months later (same day and time of the month, or the last day of the month if it has none), both UTC. |
| Basic constraints | Critical. `cA` true, path length as requested (0 in version 1). |
| Key usage | Critical. Exactly as requested. |
| Name constraints | Critical. Exactly as requested. |
| Extended key usage | Not critical. Exactly as requested: the same purposes in the same order. |
| Subject key identifier | Not critical. The leftmost 160 bits of the SHA-256 of the subject public key bits (RFC 7093, section 2, method 1). |
| Authority key identifier | Not critical. The `keyIdentifier` of the issuing root, computed the same way. |
| Anything else | Absent. |

`<stem>.cert.pem` holds the issued certificate and nothing else, because a root issues an intermediate directly. **The root is not in the file.** The requester takes its anchors from its own root list, never from the answer. `result.json` names the issuing root so the requester can tell which anchor to use.

### What the requester checks before it installs

Each failure gives one of these codes. They belong to the requester and are not sent anywhere.

| Check | Code |
|---|---|
| The answer's version is the one sent, and `request_sha256` is the digest of its own request. | `version-unsupported`, `request-mismatch` |
| The certificate verifies to an anchor in its root list, which is at least `trust_sequence` of the answer. | `issuer` |
| The public key is its own key. | `key-mismatch` |
| The subject, basic constraints, key usage, name constraints and extended key usage are exactly what it asked. No extension outside the profile is critical. | `profile` |
| The validity is the length it expects (for example 12 to 14 months) and has not ended. | `validity` |
| The digests in `result.json` match the files. | `malformed` |

On the full contract the requester refuses with `profile` a certificate that has any extension besides the six of the profile, critical or not. It refuses with `profile` a certificate that differs from a row of What is issued in the version, the serial, the key identifiers, the order of the extensions, or a validity of other than 13 calendar months. It refuses with `issuer` a certificate that is not signed with `ecdsa-with-SHA384` or that names another issuer. A validity outside the length the requester expects gives `validity` first.

## OpenPGP subkey

### Keys and hashes

Version 1 uses version 4 keys: the primary and the subkey are ECDSA on P-384 (algorithm 19, curve OID `1.3.132.0.34`). RFC 9580 (section 5.2.3.2) wants a digest of at least 384 bits for P-384. Every signature of the contract uses **SHA-384**, which is also the 48-byte digest a YubiKey or a KMS key signs as it is given; a KMS P-384 key accepts no other digest length. Other algorithms are refused with `algorithm-unsupported`. A subkey of any version other than 4 is refused with the same code (check 4). OpenPGP version 6 keys wait for a later version of the contract, once the verifiers people use accept them; GnuPG (`gpg` 2.4.8) refuses to parse a version 6 certificate ([record 0009](../decisions/0009-release-keys-and-the-keyring.md)).

### The request

`<stem>.subkey.pgp` is binary OpenPGP and holds one Public-Subkey packet followed by one back-signature for every primary in `primaries`, in this order:

1. A **Public-Subkey packet** (tag 14) with the subkey.
2. One **Signature packet** (tag 2) of type `0x19` for every active primary, in the order of `primaries`: the primary key binding, also called the **back-signature**. Each is made by the subkey, and says that the subkey agrees to belong to that primary (RFC 9580, section 5.2.1.9). It signs the primary key and then the subkey, each as `0x99`, a two-byte length and the packet body, followed by the usual signature trailer. Its hashed area has the signature creation time and the issuer fingerprint of the subkey, and nothing else. Its unhashed area has the issuer key ID of the subkey (see [Issuer key ID](/reference/hand-off-contract/#issuer-key-id)), and nothing else. No subpacket is marked critical. The signature is version 4, made with ECDSA and SHA-384. Its creation time is not before the creation time of the subkey and not after the time of the check. The packet has no byte after the two signature numbers. The left 16 bits of the signed hash value (RFC 9580, section 5.2.3) are the first two bytes of the digest. A signature that breaks one of these rules is `possession-invalid`.

Because a back-signature covers the primary's key, it must exist before that primary can bind the subkey. **The request therefore back-signs for every active primary.** The requester reads the signed root list it already trusts, takes the active primaries from it, and makes one back-signature for each, in one request. Either root card can then make the binding: the card of the year, the other card next year, or the surviving card after one is lost, with no second request. The binding itself is made by one primary, the one the ceremony uses.

A subkey file that is not whole OpenPGP packets is refused with `malformed` (check 2). So is a file whose first packet is not a Public-Subkey packet, and a file with more than 26 packets after the first. So is a subkey packet that is not in the form of this page, for example one with a creation time of zero. A subkey with a back-signature that is missing for a listed primary, of another type, made over another primary, without the issuer key ID, or damaged is refused with `possession-invalid` (check 5). So is a packet after the subkey that is not a Signature packet. So is a number of such packets that is not the number of `primaries`. GnuPG and Sequoia refuse a signing subkey without a good back-signature, so the certifier does not bind one. RFC 9580 needs the back-signature only for a subkey that signs; the contract asks it of an authentication subkey too, because it is the request's proof of possession, and a card makes it with the same key.

### What the certifier checks

The same ten checks and codes as for X.509, with these differences.

| # | In OpenPGP |
|---|---|
| 2 | `capabilities` is `["sign"]` or `["authenticate"]`. Any other list, such as two capabilities or `["encrypt"]`, is `malformed`. |
| 3 | After the digest, `primaries` must be exactly the active primaries on the certifier's signed root list. A listed primary the certifier does not hold, or an active one the list leaves out, gives `unknown-primary`: the requester's root list is not current. |
| 4 | The subkey is ECDSA P-384. |
| 5 | The packets are the ones above, one back-signature for each listed primary. Each has type `0x19` and verifies with the subkey over that primary and the subkey, and carries the issuer fingerprint and the issuer key ID of the subkey. |
| 7, 8 | As for X.509. The key in the evidence is the point of the subkey. |
| 9 | Reference policy: as for X.509, without the name constraints rule, and the capability is the `capability` of the delegation the holder declared. When the delegation names a card, the serial number in the evidence of a token is that of the card, from the holder's own file of it; a key on any other card, or evidence with no serial number, is `policy`, and the reason does not print the number. When the delegation names no card, no card is compared, and the certifier says so. When the delegation asks for a touch setting (`on`, `off` or `cached`), the evidence of a token shows that setting, and a fixed one counts as the same; another one, or none, is `policy`. A `software` key has no evidence, so no card is compared. It shows no touch either, so it is `policy` when the delegation asks for a touch setting. The key of the subkey is not the key of an active primary and not the key of a root key of the bundle. If it is, the code is `policy`. |

### What comes back

`<stem>.bound.pgp` holds two packets: the same Public-Subkey packet, and a **subkey binding signature** (type `0x18`) made by the primary:

| Part | Value |
|---|---|
| Hashed area | Signature creation time (the ceremony time). Key flags: the capability asked, `0x02` (signing) or `0x20` (authentication), and nothing else. Key expiration time, marked critical, in seconds after the subkey's creation, so that the subkey ends at the same instant a certificate issued at that ceremony would. Issuer fingerprint of the primary. |
| Unhashed area | Issuer key ID. **Embedded signature** (subpacket 32): the request's back-signature for this primary, unchanged. |

Add the packets to the primary's certificate to get the updated certificate, with any tool that concatenates files:

```sh
cat test-primary-a.pgp pgp-piv-valid.bound.pgp > updated.pgp
```

A verifier then needs nothing from ritueel: a signature made by an accepted subkey verifies against `updated.pgp` with `sqv` and with `gpgv`, and one made by a subkey whose answer lacks the embedded back-signature, or was bound by another primary, does not. `gpg` lists the authentication subkey with the capability `a`, and the subkey bound for signing with `s`.

### What the requester checks before it installs

| Check | Code |
|---|---|
| The version, and `request_sha256`, as for X.509. | `version-unsupported`, `request-mismatch` |
| The first packet is its own subkey. | `key-mismatch` |
| The binding verifies, with the primary's key from its keyring, over that primary and the subkey, and the primary is one of those it named. | `issuer` |
| The key flags are exactly the capability it asked. The embedded signature is its own back-signature for that primary. | `profile` |
| The expiry is the length it expects, and has not passed. | `validity` |

### Issuer key ID

Every version 4 signature ritueel writes, and every back-signature it accepts, carries **both** the Issuer Fingerprint subpacket (type 33, hashed) and the Issuer Key ID subpacket (type 16, unhashed). go-crypto v1.5.2 writes a version 4 signature with the fingerprint only, and `gpg` 2.2.27 rejects a certificate made of such signatures on import, so a signature without the key ID is not safe to ship. The rule is in [record 0009](../decisions/0009-release-keys-and-the-keyring.md) too.

## SSH CA key

An SSH CA key signs SSH certificates, for users or for hosts. It enters by a third request type, `ssh-ca-key` ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 27): the request below holds the public key as an OpenSSH line and an SSH signature as proof of possession, and the proof file says where the key lives. ritueel does not certify it, because there is nothing to certify: an SSH host trusts a CA key by being given its public key. What ritueel does, at a ceremony and after the checks below, is **list** the key on the signed [SSH CA key list](/reference/ssh-ca-key-list/), which hosts read the way they read the root list.

### The request

`<stem>.sshca.pub` is the public key as OpenSSH writes it: one line, `ecdsa-sha2-nistp384 <Base64>`, a newline, and nothing else (no comment, no options). Version 1 accepts no other key type. The key is ECDSA on P-384 (RFC 5656), the algorithm of the rest of the contract.

`<stem>.sshca.sig` is the proof of possession: an SSH signature (SSHSIG, OpenSSH's `PROTOCOL.sshsig`) in its armoured form, made by that key over the bytes of `<stem>.sshca.pub`, in the namespace `ssh-ca-key@ritueel.id`, with the hash algorithm `sha512` and an empty reserved string. For a key `ssh-keygen` can reach, it is what `ssh-keygen -Y sign -n ssh-ca-key@ritueel.id -f KEY` writes. For a key in a PIV slot or in KMS the requester builds the same blob and has the device sign its digest, which is the SHA-384 the device signs for every other type. The namespace keeps a signature made for another purpose from being taken for this one.

The proof file has `type` `ssh-ca-key`, `store`, `evidence` as for the other types, `use`, and no `primaries` or `capabilities`. `request_sha256` is the SHA-256 of the bytes of `<stem>.sshca.pub`.

### What the certifier checks

The same ten checks and codes as for X.509, with these differences.

| # | For an SSH CA key |
|---|---|
| 4 | The key is `ecdsa-sha2-nistp384`. An Ed25519 or RSA key is refused with `algorithm-unsupported`. |
| 5 | `<stem>.sshca.sig` is a valid SSHSIG by the key in the request, in the namespace above, over the bytes of `<stem>.sshca.pub`. Anything else, including another namespace, is `possession-invalid`. |
| 6 | The store is `piv`, `aws-kms` or `software`, and the policy allows it. An `openpgp-card` key is refused with `store-not-allowed` for this type: a person's daily card is not an SSH CA. |
| 7, 8 | As for X.509: the attested key of a PIV slot, or the key KMS returns, is the key in the request. |
| 9 | Reference policy: the rules of X.509 that do not concern a certificate (firmware, PIN policy, the KMS key policy), and `use` is the `use` of the delegation the holder declared. A `use` other than `user` or `host` is `malformed`. |

### What is listed

On confirmation the certifier adds the key to the SSH CA key list of the ceremony, under the name of the delegation the holder declared, with the `use` asked. If that delegation already has a key on the list, the new key replaces it: that is the event path of a delegation whose key changes. The list is signed in the same ceremony, so the answer carries the trust sequence of the list that holds the key. Nothing else is written for the requester.

`<stem>.result.json` has `outcome` `issued`, an empty `artifacts` list, `valid_from` (the ceremony time), no `valid_until` (a key stays on the list until a ceremony withdraws it; the list has its own expiry), `issuer` (the SHA-256 of the DER `SubjectPublicKeyInfo` of the root that signed the list) and `trust_sequence`.

### What the requester checks before it relies on it

| Check | Code |
|---|---|
| The version, and `request_sha256`, as for X.509. | `version-unsupported`, `request-mismatch` |
| It holds an SSH CA key list that its own checks accepted and whose `sequence` is at least `trust_sequence`. | `issuer` |
| That list holds its public key, under the name of its intermediate. | `key-mismatch` |
| The entry has the `use` it asked for. | `profile` |
| `artifacts` is empty, and the digests and members of `result.json` are well formed. | `malformed` |

The requester reads the list from where the holder publishes it, with the host rules of [its page](/reference/ssh-ca-key-list/#how-a-host-reads-it); the answer does not carry it. A key is withdrawn when a ceremony writes a list without it, and hosts stop trusting it when they take that list. No revocation signature exists for an SSH CA key, and certificates it already signed stay valid to a host that still holds the key.

## The answer

`<stem>.result.json`:

| Member | Meaning |
|---|---|
| `handoff`, `type`, `request_sha256` | As in the request. `request_sha256` is the digest of the request that was answered. |
| `outcome` | `issued` or `refused`. |
| `reasons` | When refused: a list of one or more codes from the table below. |
| `artifacts` | When issued: a list of `{ "name", "sha256" }`, one for each file of the answer other than this one. Empty for an SSH CA key. |
| `valid_from`, `valid_until` | The validity that was issued. An SSH CA key has `valid_from` only. |
| `issuer` | For X.509, the SHA-256 of the DER `SubjectPublicKeyInfo` of the issuing root. For OpenPGP, the fingerprint of the primary. For an SSH CA key, the SHA-256 of the DER `SubjectPublicKeyInfo` of the root that signed the list. |
| `trust_sequence` | The sequence number of the trust set (root list, CA bundle and keyring) that the answer belongs to. The requester must hold a root list at least this recent before it installs. |

A refused answer holds `handoff`, `type`, `request_sha256`, `outcome`, `reasons` and `trust_sequence`, and no other member: no artifacts, no dates, no issuer and no secret. The codes:

| Code | Meaning |
|---|---|
| `version-unsupported` | The contract version is not known. |
| `malformed` | A file does not parse, or has an unknown or repeated member, or the request is not of the form of this page. |
| `request-mismatch` | The proof is not for this request. |
| `unknown-primary` | OpenPGP only: `primaries` is not the set of active primaries the certifier holds. |
| `algorithm-unsupported` | The key is not ECDSA P-384. |
| `possession-invalid` | The request's signature, or the back-signature, does not verify or is not the right kind. |
| `store-not-allowed` | The policy does not allow this key store, or the contract does not allow it for this type of request. |
| `proof-invalid` | The evidence does not verify. |
| `key-mismatch` | The evidence is for another key. |
| `policy` | A rule of the certifier's policy refuses it, or the request asks for what this page does not allow. |
| `declined` | The person at the ceremony did not confirm. |

The answer does not say which part of a policy failed. The certifier's output and its ceremony record do. A requester that reads an answer with `outcome` `refused` installs nothing. It checks that the answer is well formed, that the version is the one it sent and that the answer is for its request. Then it shows the `reasons` and runs no other check. A refusal by the certifier is not a fault of the answer.

**Trust files.** The CA bundle, the keyring, the signed root list, the SSH CA key list and the CRLs are not part of this contract. ritueel builds them and publishes none of them; the user's own pipeline publishes them ([record 0006](../decisions/0006-bundle-history-and-trust-files.md)). The contract fixes one thing about them: they carry the **trust sequence**, one integer that grows by one each time any of them changes, and `trust_sequence` in the answer says which one the answer needs. The root list's own format, and the CA bundle's, are in [the root list reference](/reference/root-list/), the SSH CA key list's in [its reference](/reference/ssh-ca-key-list/), and the CRLs in [theirs](/reference/crl/), each with vectors made from the same test roots as these. The one thing ritueel sends out is a public OpenPGP key, to the keyservers the holder lists ([record 0011](../decisions/0011-publishing-and-what-to-do-after-a-ceremony.md)); the contract does not carry it.

## What the certifier records

The ceremony record ([its format](/reference/ceremony-record/#the-record), [issue #9](https://github.com/truvity/ritueel/issues/9)) gets, for each request: the digests of the request and the proof; the store; the fingerprint of the key; for a YubiKey the serial, firmware, PIN and touch policy and form factor read from the attestation; for KMS the ARN, the key's description and the digest of its policy; for an SSH CA key its fingerprint and `use`; the policy that was applied; the result and the digests of the artifacts. It never holds a PIN, a passphrase or a key. The record does not decide anything on this page.

## Plain requests

*`ritueel apply` signs a plain request with a company's root on two root cards ([an intermediate](/reference/ceremony-record/#an-intermediate)). That is proven with simulated cards and test keys only. A root in AWS KMS signs one too, tried with a made-up service only. The whole way was tried with OpenBao 2.7.3 and cert-manager 1.22.0 on 30 December 2026, also the installed answer and a certificate for a server below it ([what was run](../research/an-intermediate-with-openbao-and-cert-manager-2026-12-30.md)).*

A **plain request** is a PKCS#10 request for an X.509 intermediate with no proof file beside it. It is not a message of version 1. That version, its codes and its vectors stay as they are. This part has rules of its own ([record 0024](../decisions/0024-ritueel-also-signs-a-plain-request.md)). Two statements of this page do not hold here: that the certifier issues exactly what was asked, and that a request without a proof file is `malformed`.

The program that wrote the request often cannot state the limits of its certificate. So the person with the root states them, and they alone decide what the certificate allows. For a plain request, ritueel cannot check where this key lives. It treats the key as one that can be copied.

### When a request is plain

- The certifier takes a plain request only when its own list of wanted keys allows one for that service: `plain_request: true` in [the wanted file of the delegation](/reference/bundle/#a-delegation-file). For every other service, a missing proof file is a refusal.
- A proof file that is there is always judged. When it is broken, empty or cannot be read, the request is refused. It is never read as a plain one. ritueel also refuses when another name in the folder starts with `<stem>.proof`, or when the folder has another file of a version 1 request with that stem.
- An OpenPGP subkey and an SSH CA key always need their proof.

### The limits that the person sets

| Limit | Form | Needed |
|---|---|---|
| DNS names | A host name in lower case, as in [the request](/reference/hand-off-contract/#the-request). It permits itself and every name below it. | At least one |
| URI hosts | A host name, or a period and a host name. | No |
| IP ranges | One range such as `192.0.2.0/24`, with no bit set beyond its length. | No |
| Purposes | Servers, clients, or both. | At least one |

A limit holds only for its own kind of name (RFC 5280, section 4.2.1.10). That is why ritueel asks for a DNS name: with URI hosts alone, the key could sign for every DNS name. With no URI host in the limits, the key can sign for URI names of any host. No limit here covers e-mail names, so the certificate does not stop a leaf with an e-mail name. The purposes limit what such a leaf can be used for, in a program that checks them.

### What is read, shown and refused

The file is one PEM block by the rules of [the request](/reference/hand-off-contract/#the-request), or the DER of the request. It is at most 256 KiB. The rules for the version, the key, the signature and the subject are the ones there: ECDSA on P-384, `ecdsa-with-SHA384`, printable ASCII. The request may have no attribute at all.

The subject and the public key go into the certificate, unchanged. Everything else that the request asks for is shown beside what ritueel will write, and is not copied. Names of the service itself, a key usage, a longer path and an extension that ritueel does not know are shown and left out.

ritueel refuses a plain request that:

- has another key type than P-384, a wrong signature, or a signature that is not made with SHA-384;
- has an empty subject, or one that breaks the rules for a subject;
- holds a challenge password, or any other attribute than one extension request;
- has the key or the name of a root of the bundle;
- says that it is not for a CA: basic constraints without `cA` true, or a key usage without `keyCertSign`;
- holds name constraints or an extended key usage other than the person set. The order and the critical flag do not count;
- has an extension twice, or one of the five known extensions in a form that cannot be read;
- asks for more than 32 extensions, 100 alternative names or 16 KiB of extension values, because nobody can read such a list.

### Ranges of IP addresses

A person may list ranges of IP addresses in `permitted_ip_ranges` of the wanted file. With none, the intermediate signs for no IP address. The list of a plain request has one written form, and ritueel refuses every other:

- Each range is the first address and the length, such as `192.0.2.0/24` or `2001:db8::/32`, with no bit set beyond the length. One address is `/32` or `/128`. IPv6 is in lower case and in its shortest form (RFC 5952), and an IPv4 address is not written as IPv6.
- IPv4 ranges come before IPv6 ranges, and the lowest address comes first.
- No range stands twice or lies inside another.
- `0.0.0.0/0` and `::/0` are refused.
- There are 16 ranges at most.

Below an intermediate with only IPv4 ranges no IPv6 address is accepted, and the other way round. The tests check this with OpenSSL and with Go.

A request with a proof states its own ranges, and the rules above are not asked of it. The [contract](#what-the-certifier-checks) holds each of its permitted ranges to an equal entry of the delegation, and the certificate has them in the order of the request.

### What the person compares

Nothing in a plain request says who made it. So before the yes, the person compares the key in the plan with the key that the service shows. The plan has it in two forms, and one of them is enough:

- **The SHA-256 fingerprint** of the public key. A service that has a copy of its request can print it with the `openssl` command that the plan names.
- **The key identifier**, 20 pairs of hexadecimal digits with colons between them. OpenBao shows only this one, as `subject_key_id`.

Get the value from the service itself, not from the folder or the message that brought the request. When one character differs, do not say yes.

### What ritueel writes

The profile and the order of the extensions are those of [What is issued](/reference/hand-off-contract/#what-is-issued). These rows differ:

| Field | Value |
|---|---|
| Basic constraints | Critical. `cA` true, path length 0, whatever the request asks for. |
| Key usage | Critical. `keyCertSign` and `cRLSign`. |
| Name constraints | Critical. The names that the person set: DNS names and URI hosts, each in the person's order, then the [ranges of IP addresses](#ranges-of-ip-addresses). With no IP range, `0.0.0.0/0` and `::/0` are excluded. With one, nothing is excluded: an address in no range is not permitted, of either family. |
| Extended key usage | Not critical. `serverAuth`, `clientAuth` or both, in this order. |

The certificate is valid for 13 calendar months. ritueel signs for the same key until three years after the first certificate for it. After that the service makes a new key.

To renew, the service brings a new request for the same key into a folder of `requests/` that no earlier request has, and `apply` signs it for the same delegation. The certificate of before stays valid until its own end. The three years hold for a key that can be copied: a key file, and the key of a plain request. A key on a card has no such end. *A new key under the name of an old delegation is not built: declare a new delegation with a new name.*

Before the key is used, and again when the certificate is finished, ritueel reads it back and compares each member with the limits. A certificate that differs is not given out.

The answer is the certificate alone, with no result file. So the service can check it only as [on the floor](/reference/hand-off-contract/#the-floor-pkcs10-in-x509-out).

### Vectors for plain requests

The vectors are in [`testdata/hand-off/plain/`](https://github.com/opwerm/ritueel/tree/main/testdata/hand-off/plain): requests, one broken proof file, and a `manifest.json` with the limits and the outcome of each case. Every key was made in software and thrown away. The clock is `2026-11-15T12:00:00Z`, and the root is `test-root-a.pem` of the version 1 set. Where a case has no `first_signed`, the certificate is the first one for its key. A `reason` is a name inside this set. It is not a code of version 1, and nothing sends it.

| Outcome | Cases |
|---|---|
| Signed | No attributes, without IP ranges, with ranges of both families, of IPv4 only and of IPv6 only, and on the last day of the three years. The CA mark alone, with names of the service, and with a key usage. A path length of 3. An extension that ritueel does not know. The same limits as the person's, in another order. |
| Refused | Other names or purposes than the person's. Any purpose. A key whose first certificate is older than three years. Not for a CA, in two ways. An extension twice. A challenge password. A P-256 key, a SHA-256 signature, a wrong signature. An empty subject. The name of a root. A broken proof beside the request. |

The folder [`real/`](https://github.com/opwerm/ritueel/tree/main/testdata/hand-off/plain/real) holds requests that OpenBao and cert-manager made. The script [`tools/plainrequests/record.sh`](https://github.com/opwerm/ritueel/blob/main/tools/plainrequests/record.sh) makes them again, with new keys, and `TestTheRealPlainRequests` in `internal/handoff` reads them. `TestCp1TheVectorsGoThroughTheCeremony` in `internal/ceremony` takes the requests of both folders through the whole ceremony, with a simulated card.

## Test vectors

The vectors are in [`testdata/hand-off/v1/`](https://github.com/opwerm/ritueel/tree/main/testdata/hand-off/v1). They are public material only: CSRs, certificates, public subkeys, signatures and JSON files. Every key was made in software by [`generate.py`](https://github.com/opwerm/ritueel/blob/main/testdata/hand-off/generate.py), and its private half was never written down. The attestation hierarchy is a made-up "Example Test" hierarchy, not the maker's, and the certifier's roots are test roots.

- `manifest.json` lists every case with its files, the policy configuration it runs under, and the expected outcome and reason.
- `pki/` holds the pinned test attestation root and intermediates (one for the PIV applet, one for the OpenPGP applet), and the certifier's test roots: A and B are on the signed root list, each an X.509 root and an OpenPGP primary, as on two root cards; Z is on no list. The roots follow the [root profiles](/reference/bundle/#the-root-certificate). The signed root list of trust sequence 7, which every answer here carries, is `seq7-a` in [the root list vectors](/reference/root-list/#test-vectors), and the SSH CA key list of that sequence, which the answers of type `ssh-ca-key` name in their `ssh_ca_key_list` member, is `seq7-a` or `seq7-b` in [its vectors](/reference/ssh-ca-key-list/#test-vectors).
- The clock of every vector is `2026-11-15T12:00:00Z`. A test fixes its clock to that time, so the vectors do not expire.
- Every case is confirmed by the person at the ceremony, except one marked `"confirmation": "declined"`: the person declines it at check 10, and the certifier answers `declined` ([Declining](/reference/ceremony-record/#declining)).
- Three configurations: `production` (a PIV, OpenPGP-card or KMS key; software refused), `development` (software allowed) and `development-listed-names`, which is the development policy with the badly formed names of the cases listed in `permitted_uri_hosts` and `permitted_dns_names`, so that only the form of such a name can refuse it. Each refused case of a name form has a twin against that configuration: the same files, refused with the same code. The first two use the reference policy above, and all three list the URI hosts `example.org` and `.example.org` (`permitted_uri_hosts`), the DNS name `example.org` (`permitted_dns_names`), the IP ranges `192.0.2.0/24` and `2001:db8::/32` (`permitted_ip_ranges`) and the read-only role for the one other account the KMS vectors use (`kms_read_roles`).
- A floor answer is marked `"floor": true` and is one file, `<case>.cert.pem`, with no result file. It answers the request `x509-response-request`, and its anchor is `pinned.floor_anchors`, a test CA that is not a ritueel root.
- A KMS case comes with `<case>.kms-stub.json`: the answers of `DescribeKey`, `GetPublicKey` and `GetKeyPolicy` that a test replays instead of calling AWS. For a key in another account the stub starts with `assume_role`, the role the certifier must assume first, and its answers are the ones that role gets.

| Group | Accepted | Refused |
|---|---|---|
| X.509 requests | A PIV key, a KMS key, a KMS key in another account read through its role, a software key in development, one that excludes every IP address, one that permits an IPv4 and an IPv6 range, one that permits only an IPv4 range. | A software key in development that the person declines, software in production, a bad CSR signature, a P-256 key, version 2, a proof for another request, an unknown member, an attested key that is not the request's, an untrusted attestation chain, PIN policy never, old firmware, no name constraints, a name constraint outside the policy, an excluded subtree other than all IP addresses (one range, a DNS name, or a DNS name beside both ranges), a permitted IP range that is narrower or wider than a listed one or not listed, permitted ranges beside an excluded range or with no DNS name or URI constraint, a range with host bits set, with a mask that is not ones then zeros, or of IPv4 written as IPv6, a KMS key that is not the request's, a KMS policy that names two actors, a KMS key in an account with no read role. |
| X.509 requests, form and content | Extended key usage of `serverAuth` and `clientAuth` in this order, and of `clientAuth` alone; a permitted DNS name `example.org` and a URI constraint `.example.org`; a DNS label of 63 characters and a name of 253; a domain component written as an IA5String; a country of two characters as a PrintableString; an e-mail address attribute as an IA5String; an attribute type that the profile does not name; a common name of 64 characters; an organisational unit in each of two relative names; a domain component three times, each in a relative name of its own; a relative name of two attributes in DER order. | `malformed`: two extension-request attributes that differ, an extension request with two values, a challenge password beside the extension request, a request whose version number is 1 or 2 (this page requires 0), a file with the block twice, a file with a line of text after the block, an empty subject, a value that is a constructed string, a value followed by an element, a relative name out of DER order, an empty relative name, an extension request that holds no extension, a signature algorithm element that is not well-formed, a subject with a fault of content in the first relative name and a fault of form in the second. `possession-invalid`: a request signed with `ecdsa-with-SHA256`. `policy`: no extended key usage, `anyExtendedKeyUsage`, `codeSigning`, an allowed purpose beside one that is not, a critical extended key usage, `serverAuth` twice, an empty extended key usage, an extension that stands twice; an e-mail name, a permitted IP range that the policy does not list, a directory name, an other name, an X.400 address, an EDI party name and a registered ID; a subtree with a minimum of 0 stated, with another minimum, or with a maximum; a DNS name that is empty, in upper case, a wildcard, with a period at its end or at its start, with a last label of digits, with a label of 64 characters, over 253 characters, with a hyphen at the start or the end of a label, with an empty label, or with an underscore; a URI constraint with a scheme, a port or a path (each of these name faults also against the third configuration); a domain component written as a PrintableString; a common name written as a BMPString, as an IA5String, or as an integer; a PrintableString with a character outside its alphabet (`_`, `@`); an empty value; an organisation of 65 characters; a country as a UTF8String or of three characters; a serial number, a distinguished name qualifier or an e-mail address attribute as a UTF8String; a common name of 65 characters; a non-ASCII character, two spaces in a row, or a space at the end of the common name; a common name twice; an organisational unit twice in one relative name; the key or the name (in capitals) of root A or of root B. The README of the set lists the rules that have no vector yet. |
| X.509 answers | A PIV key, a KMS key, a software key, an answer from the other key, an answer with extended key usage of two purposes in the order that was asked. | Another key, path length 1, expired, an issuer that is not on the root list; extended key usage dropped, another purpose, widened, critical, or its purposes in another order (`profile`). |
| OpenPGP requests | A PIV key, a KMS key, an OpenPGP-card key, a software key; each with a back-signature for both active primaries. An OpenPGP-card key for authentication. | No back-signature; one for only one primary; one over a primary not on the list, of type `0x18`, damaged, or without the issuer key ID; version 2; a primary not on the list; `primaries` missing an active one; an attested key that is not the subkey; an untrusted OpenPGP-card chain; an Ed25519 subkey; two capabilities, and `encrypt` (`malformed`). |
| OpenPGP answers | A PIV key, a KMS key, an OpenPGP-card key, a software key, a binding by the other primary; an authentication subkey, with key flag `0x20`. | No embedded back-signature, another subkey, a primary not on the list, an expiry of two months; an authentication subkey bound for signing (`profile`). |
| SSH CA key requests | A PIV key for users, a KMS key for hosts, a software key in development. | Software in production, an OpenPGP-card key, a signature over other bytes, a signature in another namespace, an Ed25519 key, version 2, a proof for another request, an unknown member, `use` missing or `both`, an attested key that is not the request's, an untrusted attestation chain, PIN policy never, a KMS key that is not the request's, a KMS policy that names two actors. |
| SSH CA key answers | A key on the list, a list signed by the other key. | A key not on the list, listed with the other use, a list older than `trust_sequence`. |
| X.509 floor answers | A certificate from the installed foreign CA, with SHA-1 key identifiers, which the requester does not check. | One without the requested extensions (`profile`), one from a CA that is not installed (`issuer`), one valid for two years (`validity`). |

A request of type `ssh-ca-key` is `<case>.sshca.pub` with `<case>.sshca.sig`, and `ssh-keygen -Y check-novalidate -n ssh-ca-key@ritueel.id -s <case>.sshca.sig < <case>.sshca.pub` accepts every one except the two that are refused for their signature.

CI checks that the manifest names every file of the set, that every file it names is in the repository, that the digests in the proofs and results match their files, that an answer of type `ssh-ca-key` names a list of the SSH CA key list vectors, and that an installed floor answer holds its request's key and is signed by a floor anchor (`just check-vectors`).

A certifier passes when its outcome and reason code match the manifest for every request; a requester passes when its decision and code match for every answer. The vectors fix the outcome and the code, not the wording of a message.

## Choices made

The choices that had a real alternative, with the reason each alternative lost.

| Choice | Chosen | Other options | Why |
|---|---|---|---|
| The floor | PKCS#10 in, X.509 out, with the profile stated so that any CA can be configured to it. | Only the full contract; a floor that also needs the signed root list. | A system that holds intermediates can be certified, and tested, by any CA, so it does not wait for ritueel. A root list on the floor would make ritueel's own format a requirement on every CA. The cost is a second trust mode, without a trust sequence, which the page states plainly. |
| Encoding of the proof file | JSON, with certificates and keys as Base64 DER. | CBOR; ASN.1 DER; one PEM file with headers; a TAR holding everything. | Readable by a person who must compare it with what they expect. Every language has a strict parser. The `x5c` precedent covers the encoding of certificates. CBOR and DER are smaller and harder to read; PEM headers have no standard shape. |
| Compatibility window | Read the previous version for 24 months after its successor first ships. | A fixed 12 months; "any older version, always". | Ceremonies are yearly. A year is not enough for a missed one. |
| Unknown members | Refused. | Ignored. | An ignored member is a field one side thinks it understands. |
| KMS key in another account | The certifier assumes a small read-only role inside the key's account (`DescribeKey`, `GetPublicKey`, `GetKeyPolicy`) and reads the key and its policy as a same-account caller | Grant the certifier's principal access in the key policy, which `GetKeyPolicy` does not honour across accounts; accept a snapshot of the description in the proof and mark it unverified; apply the policy rule to same-account keys only. | A copy is a claim, and the contract's rule is that the certifier reads the key itself. Only a role in the key's account can read the policy, so the rule is checked for every key. |
| Certificate file | The issued certificate only; the root is named in `result.json`. | The chain with the root included. | A root in a file invites trusting it. |
| Who decides validity and constraints | The certifier decides validity. The requester asks for constraints in the CSR, and the certifier issues them exactly or refuses. | The certifier overrides the request; the requester asks for validity. | Silent change is the failure to avoid: the requester then installs something it did not ask for. |
| Third request type in version 1 | `ssh-ca-key`, added to version 1 in place. | Contract version 2 for the new type; a separate contract for SSH. | No version had been released, so there was no receiver that version 1 could surprise, and a version that had to be read next to version 1 for 24 months would cost every reader a second code path for no one. The rule that a new type is a new version starts with the first release. |
| Proof of possession of an SSH CA key | An SSHSIG signature over the request file, in a fixed namespace. | A self-signed SSH certificate; a signature in a made-up format; none, since the ceremony compares fingerprints. | `ssh-keygen -Y check-novalidate` verifies it, so a requester and a certifier can both be tested with a tool people already have, and a card or KMS key signs its digest as for every other type. A certificate would carry validity and principals that mean something else. Comparing fingerprints proves nothing about possession. |
| An SSH CA key enters the list | By a request, a proof and a ceremony, like every other key. | The holder edits the list; a request that carries the list entry. | A key that is listed without a check of where it lives is the one place the contract's evidence rules would not apply, and a hand-edited list would be a second way to change what hosts trust. |
| Subkey capabilities | One per subkey: `sign` or `authenticate`, each with its back-signatures, and the capability fixed by the delegation the holder declared. | Several flags on one subkey; no back-signature for an authentication subkey; an encryption capability. | One purpose per subkey, as [Root and intermediate](/learn/root-and-intermediate/) teaches, and one proof of possession for both. Encryption is not a capability of version 1 (this row's choice). A person's encryption subkey is made in software, loaded onto each day-to-day card and kept as a wrapped backup in the bundle, so a lost card does not lose the mail it decrypted; its format and command are fixed with stage one ([record 0008](../decisions/0008-a-persons-own-key.md)). |
| OpenPGP request | The subkey and a back-signature for every active primary, plus the proof naming the primaries. | One primary per request, with a second request for the second key; the whole primary certificate in the request. | Either root card can make the binding, with no second request, and the requester need not know whose year it is. The certifier already holds the primaries. Cost: one more signature in the request for each active primary. |
| Criticality of extended key usage | Not critical. | Critical, with one rule for all four extensions of the request. | The public rule for a subordinate CA marks it not critical (CA/Browser Forum Baseline Requirements 2.3.1, tables 7.1.2.5.1 and 7.1.2.6.1; read 2026-11-13 and not read again since), and that rule is the model for the purposes. No source read says that the flag adds protection here. |
| What a request may be | PKCS#10 version 1, signed with `ecdsa-with-SHA384`, with the one `extensionRequest` attribute and one value; not the key or name of a root key of the bundle; an attribute type once; at most 256 KiB. | A request of any form that the libraries read. | The request that is read is the request that is issued. Go and OpenSSL read two attributes with different extensions in two ways: Go reads the extensions together and OpenSSL shows only the first (Go 1.27 and OpenSSL 3.5, 2026-11-14; Go refuses two attributes that repeat one extension). So a person who reads the request with `openssl req -text` would see something else than what is issued. A key or a name of a root key in a request gives a second certificate for the root's key, or a name that a verifier takes for the root's. A size limit keeps a hostile request from filling the memory of the certifier. The cost: a requester whose tool writes another form must change its request. |
| Names in name constraints | A DNS name or a URI constraint, in a strict lower-case form, beside them permitted IP ranges that each equal a listed range, or else the two excluded ranges. | Only a DNS name; the four kinds of RFC 5280 with no strict form; all nine kinds. | Nothing is issued that the contract's own rules could not allow, and no name that matches nothing. Go's standard library refuses a critical name constraint of five of the nine kinds (Go 1.27, 2026-11-14), so a reader for each would serve names that no one asks for. The URI host stays because the contract allows it today; the one difference in how two verifiers read it is stated above. The cost: an upper-case name, or a name with a period at its end, which some tools write, is written again by the requester. |
| String types of a subject | PrintableString or UTF8String; IA5String for a domain component and an e-mail address; PrintableString for a country, a serial number and a distinguished name qualifier. | Every string type that both verifiers read. | It is what RFC 5280 asks of a CA (section 4.1.2.6), and one small set to test. The older types are for a CA that wrote them before. The cost: a requester whose tool writes an older type must change its request. A request made with Go's own library writes a domain component as a PrintableString and is refused; OpenSSL writes it as an IA5String (Go 1.27 and OpenSSL 3.5, 2026-11-14). |
| Characters of a subject | Printable ASCII only in version 1. | Unicode with a finer rule; Unicode with a rule by the kind of a character. | One rule that a person can check by eye: no letter of another script that looks like a Latin one, no invisible character, nothing that changes the direction of the text, no normal form to check, and no list to keep true when Unicode grows. Look-alikes inside ASCII, such as `I` and `l`, stay. The cost: a subject in another script needs a later version of this contract. The name of a root is held to ASCII for the same reason ([the root certificate](/reference/bundle/#the-root-certificate)). |

## Follow-ups

- **GnuPG on the vectors.** `gpg` and `gpgv` join the verifier matrix for the OpenPGP vectors ([issue #25](https://github.com/truvity/ritueel/issues/25)).
- **The fixture generator** becomes Go once the module exists, so one toolchain builds everything ([issue #10](https://github.com/truvity/ritueel/issues/10)).

## Standards

| Standard | Used for |
|---|---|
| [RFC 2986](https://datatracker.ietf.org/doc/html/rfc2986) | PKCS#10 certificate request. |
| [RFC 2985](https://datatracker.ietf.org/doc/html/rfc2985) | The `extensionRequest` attribute. |
| [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) | The certificate profile, name constraints, key usage. |
| [RFC 7093](https://datatracker.ietf.org/doc/html/rfc7093) | The key identifiers. |
| [RFC 9580](https://datatracker.ietf.org/doc/html/rfc9580) | OpenPGP packets, signature types `0x18` and `0x19`, subpackets. |
| [RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515) | The `x5c` precedent for certificates in JSON. |
| [RFC 5656](https://datatracker.ietf.org/doc/html/rfc5656) | `ecdsa-sha2-nistp384` public keys and signatures in SSH. |
| OpenSSH `PROTOCOL.sshsig` | The SSH signature format of the proof of possession of an SSH CA key. |
| OpenSSH `PROTOCOL.certkeys` | What an SSH CA key signs: user and host certificates. |
| [RFC 4648](https://datatracker.ietf.org/doc/html/rfc4648) | Base64. |
| The maker's PIV attestation documentation | The extension arc `1.3.6.1.4.1.41482.3` and the attestation chain. |
| AWS KMS API | `DescribeKey`, `GetPublicKey`, `GetKeyPolicy`, `Sign`. |
