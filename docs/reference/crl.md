---
title: Root-signed CRLs, version 1
description: The CRL that each ritueel root key signs to revoke an intermediate certificate, its profile, cadence and the rules for a relying party, with test vectors.
sidebar:
  order: 8
---

*Partly built. A root on two root cards signs its CRL when it signs [an intermediate](/reference/ceremony-record/#an-intermediate), and again in each later renewal and each `revoke` of another root key that it signs. A root key that vouches for [an added key](/reference/ceremony-record/#an-added-root-key) signs one too. The entries for a root key that was revoked or that ended, and for a key whose adding stopped, are built and tested with simulated cards. `revoke` of an intermediate is not built. `verify crl` is not built. `status` warns of the `nextUpdate` of a company's CRL at 60, 30 and 14 days ([Commands](/reference/cli/#exit-codes)). This is the page that [record 0006](../decisions/0006-bundle-history-and-trust-files.md) leaves for the format, cadence and rules; the rest of the code is [issue #30](https://github.com/truvity/ritueel/issues/30), in M4, and its [test vectors](/reference/crl/#test-vectors) follow this page; the README of the set lists the rules that have no vector yet.*

An intermediate certificate is revoked by a certificate revocation list (CRL), the standard way an X.509 client learns that a certificate it can still build a chain to must not be used (RFC 5280, section 5). Each root key signs a CRL of its own, because a CRL is per issuer, and a client that builds a path through either root key may ask for either list ([Several keys, one root](/learn/two-roots/#what-to-expect-from-clients)). A root key that has revoked nothing signs an empty one, so that the client always has a current list to check. The exception is a root key on a card that has certified nothing yet: it may be born without a CRL ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 55).

ritueel puts **no CRL distribution point in any certificate** it issues ([the profile](/reference/hand-off-contract/#what-is-issued): "Anything else: absent"). A relying party configures the file, the way a server is told which CRL file to load. The holder's pipeline publishes the files; the names a relying party fetches them under are the holder's choice.

## Files

| File | Content |
|---|---|
| `crl-<label>.pem` | The CRL of the root key `<label>`: one `X509 CRL` in PEM armour (RFC 7468), with LF line endings and Base64 in lines of 64 characters. |

ritueel writes the CRL of every active root key that has signed one into the trust set with the other trust files ([the bundle](/reference/bundle/#the-layout)). A ceremony **signs** the CRL of the root key that signs it, and **copies unchanged** the newest CRL of every other active root key, so the folder of any sequence holds a current CRL for each root key and the same bundle gives the same bytes.

## When a root key signs its CRL

- **At every ceremony in which the root key signs,** whether or not anything changed, also at the `revoke` of another root key. It is one more planned signature in the ceremony, counted in the plan's touches, with the kind `crl` ([the plan](/reference/ceremony-record/#the-plan)). It drops entries for certificates that have expired by then.
- **When a root key is born** (by `apply`), with no entry, so that every active root key has a CRL from its first day. A root key on a card may leave this to the ceremony of its first certification (record 0006, rule 55).
- **When an intermediate is revoked** (`revoke`): the CRL of **each root key that issued a certificate of that intermediate which has not yet expired** gets an entry, so `revoke` needs the card of each of those root keys. Normally one certificate of an intermediate is alive, and two for about a month while two yearly ceremonies overlap, so one card is the usual case and two the exception. A cloud root has one key.
- **When the card that issued a live certificate is lost,** its CRL cannot be signed again, and the answer is the one for a lost root key: the root key leaves the root list and the CA bundle, and with it everything it issued ([a lost root card](/guides/lost-root-card/)).

A revoked root key has no CRL in the new trust set. A relying party that still trusts that root key has not taken the new root list.

**At the `revoke` of a root key,** each key that stays signs the new root list, and before it its own next CRL. That is one touch more for each. Two rules decide what is in it:

- **The cross-certificates of the revoked key are revoked.** When the key that signs had vouched for the revoked key with a [cross-certificate](/reference/transitions/#the-x509-cross-certificate), its CRL gets an entry for each one that has not ended. The reason is that of the `revoke`. Without the entry, a client that trusts the key that signs would trust the revoked key through that certificate, for up to 13 months.
- **A key that has certified nothing signs no CRL** (record 0006, rule 55). It had no CRL before and has no certificate to revoke, so its one signature is that of the root list.

**At the [end of a root key](/reference/ceremony-record/#the-end-of-a-root-key) in good order,** each key that stays signs the new root list, and before it its next CRL when it has one. The CRL of the key that ended is not in the new trust set.

- **The cross-certificates for the ended key are revoked.** The key that ended is not revoked, but nobody may trust it any more through another key. A cross-certificate that outlives the overlap would vouch for a retired root, which [record 0007](../decisions/0007-changing-and-losing-a-root.md) rejects. So the CRL of each key that had vouched for the ended key gets an entry for each such certificate that has not ended. The reason is `cessationOfOperation`, and the revocation date is the time of this ceremony. A key that must revoke one signs a CRL even when it had none. The plan names each of these certificates before the yes.

**After a stopped adding of a root key,** a signed cross-certificate can stand for a key that never came on a root list ([closing it](/reference/ceremony-record/#closing-a-stopped-adding-of-a-root-key)). No revocation of a key ever speaks of it. So the next CRL of the key that vouched, at whatever ceremony it signs, gets an entry for that certificate. The reason is `cessationOfOperation`, and the revocation date is the start of the certificate itself, because it was never to be trusted. The key then signs a CRL even when it had none. `check history` finds these certificates through the closing records, and demands the entry. A cross-certificate that a stopped renewal left for a key that is on the root list gets no entry while that key stands, and goes with the key when the key is revoked or ends.

**An entry stays in every later CRL of that key** until the certificate that it names has ended. A renewal and an intermediate repeat it, with the same revocation date. ritueel reads the serial number and the end from the cross-certificate itself, in the earlier trust sets of the bundle, and `check history` reads them there too. A CRL that lost such an entry is a finding.

## The profile

Version 2 (RFC 5280, section 5.1). A CRL is valid for 25 months and an entry lasts until the certificate it names expires ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 24). Its CRL number is the trust sequence (record 0006, rule 14). A relying party can check every row.

| Field | Value |
|---|---|
| Signature | `ecdsa-with-SHA384`, by the X.509 root key (the key of its root certificate, which has `cRLSign`). |
| Issuer | The subject of the certificate of the root key. |
| `thisUpdate` | The ceremony time, as `UTCTime` (RFC 5280 uses `GeneralizedTime` only from 2050). |
| `nextUpdate` | 25 calendar months after `thisUpdate`: the same day and time of the month, or the last day of the month if it has none. |
| Authority key identifier | Not critical. The `keyIdentifier` of the root key, computed as in its certificate ([RFC 7093](https://datatracker.ietf.org/doc/html/rfc7093), method 1). |
| CRL number | Not critical. The trust sequence of the ceremony that signed it. It grows with every signing of this CRL and is not consecutive: a root key that did not sign at a sequence keeps the number of its last CRL. |
| Revoked entries | One for each unexpired certificate of a revoked intermediate, for each unexpired cross-certificate of a root key that was revoked or that ended, and for each that a stopped adding of a root key left: its serial number, the time of the ceremony that revoked it as the revocation date, and a reason code (non-critical). For the last kind the date is the `notBefore` of the certificate. |
| Reason codes | `keyCompromise`, `superseded` or `cessationOfOperation`, from `revoke --reason compromised`, `superseded` or `cessation` ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 13). The certificate that a stopped adding of a root key left, and one for a root key that ended in good order, have `cessationOfOperation`. A reason of `unspecified` is not written, as RFC 5280 asks. |
| Anything else | Absent: no issuing distribution point, no delta CRL, no freshest CRL. A critical extension a reader does not know makes the CRL unusable (RFC 5280, section 5.2), so ritueel writes none. |

**Why 25 months.** The cards alternate by year, so a root key signs about every second year, and its CRL has to stay current until the next time it signs: two yearly ceremonies and a month for a late one. A CRL that lasted 13 months would be expired for most of every other year, and a client that checks CRLs refuses an expired one. The cost is that a CRL says less about how recently its issuer was used; the root list's 13 months still do that for the whole system, and a missed ceremony shows there first.

**What a CRL does not say.** An entry lasts until the certificate it names expires, which is at most 13 months. After that the entry is useless, and the next signing of that CRL drops it. A CRL says nothing about OpenPGP: a subkey is revoked by a revocation signature and a keyring package without it ([record 0009](../decisions/0009-release-keys-and-the-keyring.md)).

## How a relying party reads it

A relying party holds, for each root key it trusts, the last good CRL of that root key. It checks a new CRL in this order; the first check that fails gives the reason code, and the party keeps the CRL it holds.

| # | Check | Code |
|---|---|---|
| 1 | The file is one PEM `X509 CRL` that parses, is version 2, is signed with `ecdsa-with-SHA384`, has a CRL number, and has no critical extension. | `malformed` |
| 2 | Its issuer is the subject of the certificate of an active root key of the root list the party holds, in the CA bundle it holds. | `unknown-signer` |
| 3 | The signature verifies with that root key. | `signature-invalid` |
| 4 | The CRL number is not lower than the held CRL's of the same issuer. | `rollback` |
| 5 | When the numbers are equal, the file is byte for byte the held one. | `sequence-conflict` |
| 6 | The party's clock is not before `thisUpdate`. | `not-yet-valid` |
| 7 | The party's clock is before `nextUpdate`. | `expired` |

A CRL whose number equals the held one and whose bytes are the same passes: ritueel copies an unchanged CRL into every later sequence. When the CRL a party holds passes `nextUpdate` and no newer one has arrived, it keeps the CRL and raises a warning, as for the root list; a TLS library that treats an expired CRL as a failure will fail, which is the reason for the cadence above. `ritueel verify crl` reports it as the warning `held-expired` in the member `warnings` of its JSON output and prints it on standard error; the exit code does not change ([the output](/reference/cli/#machine-readable-output)). These codes belong to the party and are not sent anywhere.

**The dates of a CRL are its own.** The rule of [the root list](/reference/root-list/#how-a-host-reads-it) that holds a list to 13 calendar months and to a signing time not later than the host's clock ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 49) is not the rule of a CRL. The fields of the CRL decide: a `thisUpdate` after the party's clock is `not-yet-valid` (check 6), and the checks above do not look at the distance between `thisUpdate` and `nextUpdate`.

:::caution[Open]
One stolen root key can sign its CRL with a far higher CRL number. A party that takes it refuses every later CRL of that root key (`rollback`), and so no later revocation of a certificate that the key issued reaches it, also after [the root list](/reference/root-list/) has healed through its way back ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 53). No way back is decided for this file ([issue #244](https://github.com/truvity/ritueel/issues/244); [what other systems do](/research/root-list-sequence-and-a-stolen-key-2026-11-14/)). Until then the way back is that the party removes the CRL it holds of that root key and takes the honest one.
:::

**Is this certificate revoked.** A certificate is revoked when the current CRL of its issuing root key lists its serial number. The party takes the issuer from the certificate, so it needs the CRL of each root key that may have issued a certificate in the chains it accepts, and both when two root keys are active. With OpenSSL this is `openssl verify -CAfile ca-bundle.pem -crl_check -CRLfile crl-A.pem -CRLfile crl-B.pem CERT`: it reports a listed certificate as `certificate revoked` and refuses an expired CRL with `CRL has expired` (OpenSSL 3.5.5, checked 2026-11-01 with the vectors' files). Servers built on OpenSSL take the same file in their own setting (for example nginx `ssl_crl` and PostgreSQL `ssl_crl_file`, from their documentation).

**The command.** `ritueel verify crl FILE --ca-bundle FILE [--held FILE] [--cert FILE]` runs these checks on `FILE`, against the CA bundle that lists the roots the party trusts (its first line names the sequence of the root list; a root not in it is not trusted) and the CRL the party holds. `--cert FILE` also says whether the certificate is listed: exit code 3 with the code `revoked`. The CA bundle is held to the check of [record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 52, as for `ritueel verify root-list --ca-bundle`: each certificate names itself as its issuer (its issuer name equals its subject name, compared as bytes), verifies with its own key and is a CA certificate, or the bundle is refused with `ca-bundle-mismatch`. There is no root list here, so the keys are not compared with pins. It signs and writes nothing ([Commands](/reference/cli/#commands-for-the-trust-files-that-come-later)).

## Test vectors

The vectors are in [`testdata/crl/v1/`](https://github.com/opwerm/ritueel/tree/main/testdata/crl/v1). They are public material only, made by the same run of [`generate.py`](https://github.com/opwerm/ritueel/blob/main/testdata/hand-off/generate.py) as the hand-off vectors, so the root keys are the same test root keys: keys A and B are active and Z is on no list. Key A signed at trust sequence 7 and key B at sequence 6, and B's CRL is still current at the clock of the vectors.

- `manifest.json` names each root key with its pin, two intermediate certificates (one issued by A, one by B) with their serial numbers, every CRL with its signer, number, times and revoked serials, every case and every revocation case.
- A case gives the CRL the party holds (`held`, or `null`), the CRL it receives (`candidate`), the labels of the active root keys (`roots`), the clock if it is not the manifest's `2026-11-15T12:00:00Z`, and the expected outcome: `accept`, `refuse` with a reason code, or `warn` with a warning.
- A revocation case names a certificate and a CRL and expects `revoked` or `good`.

| Group | Cases |
|---|---|
| Accepted | A first CRL of each root key; the CRL of the root key that did not sign for a year, still current; an update that lists a certificate; the same CRL again. |
| Refused | A lower number (`rollback`); another CRL with the same number (`sequence-conflict`); a CRL by Z, and one by a root key that left the root list (`unknown-signer`); a CRL changed after signing (`signature-invalid`); an expired one (`expired`); one that is not yet valid (`not-yet-valid`); one with a critical extension, and one signed with SHA-256 (`malformed`). |
| Warned | The held CRL expired and no newer one came. |
| Revocation | A certificate that a CRL lists is `revoked`; the same certificate against an earlier, empty CRL, and the other root key's certificate against its own CRL, are `good`. |

CI checks that the manifest names every file of the set, that the pins match the root files, that every CRL parses and has the number, times and serials the manifest says, that its signature verifies except the one a case expects to fail, and that each revocation case agrees with its CRL (`just check-vectors`). The files were also run through `openssl verify -crl_check` on 2026-11-01 (OpenSSL 3.5.5): the listed certificate is reported revoked, the others are accepted, and the expired CRL is refused.

## Choices made

| Choice | Chosen | Other options | Why |
|---|---|---|---|
| How an intermediate is revoked for X.509 | A CRL that each root key signs, which a relying party loads. | OCSP; a distribution point in every certificate; no revocation, only short lives; a revoked-certificate list in the root list. | A CRL is a file, which fits a tool that runs a ceremony once a year and publishes nothing live. OCSP needs a responder that signs online, which ritueel never holds. A distribution point would name a host in a certificate that outlives it, and TLS libraries do not fetch it by default anyway. Short lives are already the case (13 months) and cannot answer a theft this month. The root list pins keys, and an entry per certificate would make it grow with every renewal. |
| Which root key signs | The issuer of each certificate, each for its own list. | One root key of the year signs one CRL for both root keys (an indirect CRL); a single CRL for all. | Standard clients accept a CRL only from the issuer, or from a CRL issuer the certificate names, which ritueel's certificates do not. An indirect CRL is poorly supported. |
| Validity of a CRL | 25 months. | 13 months, like the root list; both root keys sign at every ceremony. | The cards alternate. 13 months would leave every other CRL expired, and signing both at every ceremony needs both cards every year, which is what the alternation exists to avoid. |
| CRL number | The trust sequence. | A counter of its own for each CRL. | One counter ([record 0006](../decisions/0006-bundle-history-and-trust-files.md)). RFC 5280 asks only that the number grows, so gaps are allowed. |
| Reason codes | Three, from the command. | All of RFC 5280's; none. | Nothing reads the others. A reason is what a person reading the CRL gets for free. |
| Format | PEM. | DER. | The files OpenSSL-based servers load are PEM, and the other trust files are text. A DER file is a conversion away for a party that wants it. |

## Follow-ups

- The code: writing, signing and reading the CRLs, `revoke` with its entries, and a test that the same inputs give the same bytes ([issue #30](https://github.com/truvity/ritueel/issues/30)).
- The plan's signature kind `crl` ([issue #30](https://github.com/truvity/ritueel/issues/30)).

## Standards

| Standard | Used for |
|---|---|
| [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) | The CRL profile, section 5, and the key usage `cRLSign` of the root key. |
| [RFC 7093](https://datatracker.ietf.org/doc/html/rfc7093) | The key identifier. |
| [RFC 7468](https://datatracker.ietf.org/doc/html/rfc7468) | PEM armour. |
