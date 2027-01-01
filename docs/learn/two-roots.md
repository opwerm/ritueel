# Why does one root have several keys?

*This page is read here, in the repository. It is not a page of the site [ritueel.id](https://ritueel.id/).*

Two keys are redundancy, not control. One holder operates both cards, which are stored in two locations, and the cards alternate by year. Losing a card is survivable, because the other key already exists.

This page teaches a design. Parts of it are not built yet, and parts come with the next version: see [Not built yet](#not-built-yet).

This page assumes the [basics](what-is-a-root.mdx#keys-from-zero), [the custody chain](custody-chain.md), and a first look at where a key lives: [a card](how-a-yubikey-holds-keys.md) and [a cloud key](how-a-kms-key-works.md).

This page shows that the practice of two keys is ordinary, and what to expect from clients. It is about cards, which cannot be copied. One pair of cards may serve more than one [bundle](../glossary.md) of one holder, each bundle in its own row. A cloud root has one key for each kind of root the bundle uses, each with a replica.

## What others do

Check these facts again before you rely on one: see [Sources](#sources).

- **Public CAs run several roots at once.** [Let's Encrypt](https://letsencrypt.org/certificates/) operates ISRG Root X1 (RSA 4096) and ISRG Root X2 (ECDSA P-384). X2 also has a certificate cross-signed by X1.
- **One intermediate can have two certificates.** Several Let's Encrypt intermediates had one certificate from ISRG Root X1 and a second, cross-signed one from an older root. So clients that trusted either root could build a chain.
- **Roots are replaced with old and new trusted together.** [RFC 4210, section 4.4](https://datatracker.ietf.org/doc/html/rfc4210) describes a root key update. In it, the old key stays in use until relying parties have the new one.
- **Purposes are kept apart.** The [Chrome Root Program policy](https://googlechrome.github.io/chromerootprogram/crp/policy), section 1.3.2, wants TLS server hierarchies dedicated to that one purpose. That rule is for the web PKI. But it is a good reason for roots that certify only the intermediates of one system.

What is less common is two keys that are **both permanently active and back each other up**. The conventional design keeps one root key and copies it between hardware security modules. In that design the wrapping key is split among several custodians (an M-of-N scheme). The [YubiHSM 2 backup](https://docs.yubico.com/hardware/yubihsm-2/hsm-2-user-guide/hsm2-backup-restore.html), for example, exports a key under a wrap key and imports it into a second device. That design has one root key to publish. But the copy is a key that has left the device it was born in. So the second device cannot attest where the key came from.

ritueel takes the other branch for two reasons. No key is ever copied, so each card keeps its attestation. And losing a card is survivable, because the other key already exists. The price is two root keys to publish, document and watch.

## How the cards alternate

An intermediate's certificate is signed by the card of the year and lasts about 13 months. At the yearly ceremony the other card signs a new certificate over the same intermediate key. So years overlap by about a month. The key is not made again each year. It is replaced on an event, and a key in software also at most every three years. Between ceremonies the root signs nothing. ritueel holds no online key.

| Year | Card at the ceremony | Certified that year | Still valid from the year before |
|---|---|---|---|
| 1 | A | Certificates 1 | none |
| 2 | B | Certificates 2 | Certificates 1, for about a month |
| 3 | A | Certificates 3 | Certificates 2, for about a month |

If card B is lost in year 2, it never issues certificates 2. Card A signs them over the same intermediate keys. Outsiders get a CA bundle and a keyring without B, and a replacement key is added. See [a lost root card](../guides/lost-root-card.md).

## What to expect from clients

The effects below appear during an overlap. They appear whenever a cross-certificate exists, that is, when one intermediate key has two certificates.

- **A server presents one chain.** The chain holds the leaf and one certificate of the intermediate, issued by one root. Do not put both certificates of the intermediate in the same chain.
- **Path building differs between libraries.** The OpenSSL command line takes the first intermediate whose name matches. It does not try the other one if that path fails. Go backtracks and tries both. The same family of bug is why OpenSSL 1.0.x broke when [a cross-signed root expired in 2021](https://openssl-library.org/post/2021-09-13-letsencryptrootcertexpire/). The reason: it preferred the chain it was sent over a valid path through its own trust store. A verifier that uses the OpenSSL command line should pass the chain it wants explicitly, or the root that matches it.
- **A revocation list is per issuer.** A client may build the path through either key, so it may ask for either list. A key that has no revocations still publishes an empty, current list. Each key signs its [CRL](../reference/crl.md) only when it signs, about every second year. So a CRL is valid for 25 months, and the other key's CRL is carried unchanged.

## Moving and mixing

A root is built from one or more keys, in any key store. Cards and a cloud key may belong to one root. For example, a company that wants a root independent of one provider gives it keys on cards too. The keys of one root change by steps, which [moving from one root to another](transitions.md) teaches in full. Not all of this is built: see [Not built yet](#not-built-yet).

**From one kind of key store to another.** A transition never moves a key. It makes a new key in the new key store, and an old key vouches for it. The new key store must give evidence for a root. So a key file cannot be the new home of a root that others rely on.

| From | To | What the records say |
|---|---|---|
| Key file | Card | A key file is a copy by nature ([record 0002](../decisions/0002-where-a-key-lives.md), rule 11). A root card key is born on its card and never leaves it ([record 0002](../decisions/0002-where-a-key-lives.md), rules 2 and 5). |
| Key file | Cloud key | A cloud key is born in the service and is never exported ([record 0002](../decisions/0002-where-a-key-lives.md), rules 2 and 5). Its evidence is the key's description, public key and policy, read from the service ([record 0004](../decisions/0004-the-cloud-root.md), rule 12). |
| Card | Cloud key | A root key on a card has a PIN rule and a touch rule ([record 0003](../decisions/0003-root-cards.md), rule 2). A cloud key is confirmed by the typed plan digest and a session of the ceremony role ([record 0004](../decisions/0004-the-cloud-root.md), rule 8). |
| Cloud key | Card | A root on cards has two independent keys, A and B, one on each card. One holder keeps them in two places ([record 0003](../decisions/0003-root-cards.md), rule 1). |

**Adding a key.** An active root key vouches for the new one. For X.509 it uses a cross-certificate. For OpenPGP it uses a certification of the new primary. Adding a root key is a two-card ceremony. A change of the root keys runs alone.

**An overlap.** Old and new key are active. The holder says how long it lasts, as a wanted end date. ritueel invents no default.

**Retiring a key.** ritueel leaves the retirement out of the plan until every declared delegation has a certificate or binding from another active key. That certificate or binding must be valid for 30 more days.

**Revoking a key.** `revoke` is an act of its own, for an emergency. A root key leaves by a new root list without it. The surviving keys sign that list, and it carries the key's removal authorisation.

**The revocation is prepared at birth.** ritueel makes the revocation material when a key is born. For every OpenPGP primary, it makes a revocation signature for each of two reasons, compromised and superseded. For every root key, it makes a removal authorisation. The holder keeps them apart from the cards, in at least two places. Each costs one more touch at a card ceremony. Each key has its own, because there is no designated revoker. The removal authorisation is made "so the key can leave the set without its own signature". [Revoke](revoke.md) says what a revocation reaches.

:::caution[Open]
It is not decided how the card of the year is found. The case: one root has a key on a card and a key in the cloud ([issue #137](https://github.com/truvity/ritueel/issues/137)).
:::

## The limit you accept

Whoever holds one root card and its PIN can sign things that outsiders trust, until that key is revoked and the update reaches them. Standard tools cannot require two keys to agree. Do not describe the second card as a spare. Do not describe the custody as two-person control.

ritueel's own signed [root list](../reference/root-list.md#who-signs) is the one place where keys agree. Renewing the list with the same keys needs one key, as every yearly ceremony does. Changing the root keys requires every current key, or a key's stored removal authorisation. That authorisation is the key's consent to its own removal, which the key signs when it is born. The file is kept with its revocation signature, so a lost card can still leave the set.

## Not built yet

- One root with keys on cards and in a cloud together.
- Replacing a cloud root key.

Root keys on two cards are built, and proven with test keys only. These come with the next version: a root key in AWS KMS, never run against AWS; adding, overlapping and retiring a root key on cards; `revoke` of a root key; and the CRL of each root key. The [guide to a lost root card](../guides/lost-root-card.md) says what is built.

## Sources

- Checks of other projects were made on 2026-10-29 and not repeated since; check again before you rely on one.
- [Record 0003](../decisions/0003-root-cards.md): the model of this page; one pair of cards for several bundles.
- [Record 0004](../decisions/0004-the-cloud-root.md): the cloud root with a replica for each key. Rule 2 of record 0004: cards and a cloud key in one root.
- [Record 0001](../decisions/0001-what-ritueel-is.md), rule 29: one or more keys, in any key store.
- [Record 0002](../decisions/0002-where-a-key-lives.md), rules 7 and 8: evidence for a root. [The accepted limit](../decisions/0002-where-a-key-lives.md): one card and its PIN can sign.
- [Record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 10, a transition never moves a key; [Record 0007](../decisions/0007-changing-and-losing-a-root.md), rules 7 and 9, adding a key; [Record 0007](../decisions/0007-changing-and-losing-a-root.md), rules 3 and 5, an overlap has no default; [Record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 8, retiring; [Record 0007](../decisions/0007-changing-and-losing-a-root.md), rules 11 and 12, revoking; [Record 0007](../decisions/0007-changing-and-losing-a-root.md), rules 21 to 23, revocation material. Section "Not yet proven or only proposed": the card of the year is not decided.

Checked against the repository: 2026-12-17.
