# 0008 — A person uses OpenPGP as their own key, an adopted primary first and card-born primaries later

**Status:** Accepted; amended by 0018, 0019, 0022, 0026, 0027
**Date:** 2026-11-13

## Decision

1. Every employee uses OpenPGP as a person's own key. There is no staff key and no company-side flow for it. A person's key comes before a company's roots in the build order, because it is the smaller case.
2. OpenPGP is used for root management, the same for a company and a person; for a subkey bound on a YubiKey; and for a subkey bound in the requester system for CI signing that cosign cannot cover. "Same" means the same commands and lifecycle with a different key store.
3. A person's identity is their own name and address, not a release identity.
4. A personal bundle is an ordinary bundle with `kind: personal`. A person has a bundle of their own, which never shares a history or root list with a company bundle. It has one root, of the kind OpenPGP, and no X.509 root, CA bundle, CRL, root list or SSH CA key list. The root holds one key at first, and several from stage two (rule 19). It uses the same engine, the same ceremony, ceremony records and hand-off files as a company bundle: `new` makes the folder, and the first `apply` makes the primary and its revocation signatures. The personal case is a company case with the X.509 half switched off.

5. Adoption comes first, then card-born primaries. In stage one, an existing personal primary may be adopted as it is, with its history, as a software key in a key file, opened in the default way for software key files. Its ceremony record marks it as adopted. It may arrive as RSA-4096 or Ed25519 and without an expiry, which is outside the P-384 profile until it is replaced. It gets an expiry at adoption, and is replaced within three years of adoption or moved to stage two.
6. A person's primary is certify-only, OpenPGP version 4, ECDSA P-384. It lives in the software store, in the encrypted file backend, offline. Until stage two it is not on a card, not in 1Password and not in the system keyring. The ceremony records say it can be copied. The guide says to keep two encrypted copies in different places, and the restore drill checks one.
7. Each personal subkey is bound for about 13 months and renewed by re-signing at the yearly ceremony, like an intermediate; keyring upkeep is that renewal, with the expiry warnings of status. The personal primary is valid about three years and extended at each use. A software primary is replaced at most every three years, and the guide says so before the first one is made.
8. A primary on hardware (a card) or in a cloud KMS is replaced on events, not by calendar: an advisory about the device or firmware that affects the key, deprecation of the algorithm, or loss or end of life of the card. A primary in a KMS is not covered for a person yet; it is planned.

9. Each day-to-day card gets its own set of a signing subkey and an authentication subkey, born in one ceremony on the card's OpenPGP applet, with the card as requester and the primary binding each. The signing subkey carries its back-signature. The authentication subkey serves SSH through gpg-agent. gpg and scdaemon use both directly. Copying one set to several cards is Backlog, on demand only.
10. An encryption subkey is X25519, made in software, loaded onto each day-to-day card, and kept in a wrapped backup in the bundle, because a key born on a card cannot be copied and a lost card would lose the mail it decrypted. It can be copied; the ceremony records and the guide say so. The backup opens with a passphrase of its own, typed twice and tested before the key is used, and no recovery key is printed on paper. Making the key and loading it are two runs of `apply`: making needs the main key and no card, and loading needs a card and no main key. After a replacement every card gets the newest key, and old mail is read from the old backup in GnuPG. No setting pins a card to an old key. The format is on [the bundle page](/reference/bundle/), and the command on [the personal OpenPGP page](/reference/personal-openpgp/).
11. On a day-to-day card, anything done daily or more often (signing, SSH to non-production) has touch off and a PIN once per insertion. Rarer operations and production access need a touch. Every decryption needs a touch. The touch setting of each key is the holder's choice, and the guide says what each choice costs.
12. A passkey for an employer's sign-in may live on a person's own day-to-day card.
13. The openpgp-card store speaks to the card's OpenPGP application through ritueel's own command layer, on the USB transport that atoom's driver gives ([record 0012](0012-key-stores-come-from-atoom.md)); no outside card library is vendored. It holds a person's day-to-day signing and authentication subkeys and the encryption subkey loaded from software. Its evidence is the card's own attestation command (80 FB 01 00 on a YubiKey). The layer must read the supported algorithms of firmware 5.8, write the correct ECDSA fingerprint with PUT DATA, verify the user PIN in each process and send the attestation command. On a card that is set up, the Admin PIN is the sealed one ([record 0003](0003-root-cards.md), rule 15). ritueel owns the layer and the attestation bundle.

14. A lost card is answered by the primary, which revokes the subkey and binds a new one. The primary's own revocation signatures are for the day the primary is lost, and for a primary on a card that day takes the "compromised" one ([record 0007](0007-changing-and-losing-a-root.md), rule 13). The "superseded" one ends a replaced primary (rule 23).
15. A replaced subkey is retired by a revocation with the reason "superseded", dated on the day of the switch, or by expiry; "compromised" is for compromise only. Leftover software-only subkey sets are left to expire. What verifiers do with the signatures of a retired subkey is in [a dated research note](../research/openpgp-subkey-retirement-2026-11-10.md).
16. Changing an identity is a ceremony like any other. A person edits the wanted user IDs: one to add, or an old one to retire. `apply` then makes a new self-certification for the new user ID and gives the old user ID a revocation that says it is no longer valid. The fingerprint and all trust stay. For a person's own key it is in the milestone of a person's key (M3).

17. The output is the person's public certificate as binary and armoured files, to import into gpg. ritueel can send it to the listed keyservers and prints how to add it to a code host ([record 0011](0011-publishing-and-what-to-do-after-a-ceremony.md)). No package is built. A person with no card can run a personal bundle for a drill, with the subkey in software, as a test. A rehearsal with a card uses a test key ([record 0005](0005-a-ceremony-and-where-it-runs.md), rule 26), and its cards are rehearsal cards.

18. With one day-to-day card plugged in, the command uses it. With several, it stops, lists the USB ports and asks for `--card-port PORT`. It never opens a card that was not chosen, because a program that opens a card keeps every other program out of it.

19. Stage two starts with one ceremony that births two new primaries on two root cards, one to publish and one as its standby. The adopted primary certifies both, and the published one also certifies the standby. Only after that are new daily keys made under the published primary, on new day-to-day cards. The encryption subkey is a new one too, with a backup of its own (rule 10); the present one is not taken over. The old cards are kept and never wiped, and they still read the old mail.
20. Each new primary carries the user IDs that the root file lists for its key (`user_ids`), and the first of them is its primary user ID.
21. The person's active primary is the published key. The standby binds no daily key and is not published. It is in the active state of [record 0007](0007-changing-and-losing-a-root.md), rule 3, and is not the person's active primary until it takes over (rule 31).
22. The adopted primary's certification of each new primary is inside the new public certificate and also in a file of its own under `vouches/` ([record 0007](0007-changing-and-losing-a-root.md), rule 7).
23. The overlap of this change is six months, written as the wanted end date ([record 0007](0007-changing-and-losing-a-root.md), rule 5); ritueel does not fill it in. Then the adopted primary ends by publishing its "superseded" revocation, made long before, and not by expiry. It retires only when rule 8 of record 0007 is met.
24. The birth ceremony of rule 19 runs on the holder's workstation, once. This is an exception to [record 0005](0005-a-ceremony-and-where-it-runs.md), rule 22, for this ceremony only: the adopted key can be copied, and it signs there. No real root card is used before a rehearsal with two rehearsal cards has passed.
25. After the birth of rule 19, only the published primary binds daily keys. The adopted primary's certificate does not change until that primary ends (rule 23), with one exception: when an old day-to-day card is lost, the adopted primary revokes the subkeys of that card (rule 14).
26. After that birth, ritueel writes nothing to an old day-to-day card: no new set-up, no key born there and nothing loaded, unlike rule 10. A card is old when a run, a stopped one included, used it for a key of the adopted primary.
27. A new day-to-day card gets delegations with new names. A request that was made for the adopted primary is not used again.
28. The encryption key under the published primary is a new one (rule 19), so the person raises `encryption_generation`. A backup that was made under an earlier primary is never finished or loaded.
29. A ceremony that binds a subkey under the published primary adds to that primary's certificate only. It copies every other file of the trust set unchanged.
30. Unlike rule 7, a published primary is extended only when a new subkey needs it. A renewed binding that would end after the primary is such a need.
31. When the published primary is lost, broken or stolen, the standby takes over. `revoke` adds the revocation made at birth to the published primary's certificate, with no card. The revoked certificate and every vouch file stay in every later set.
32. The published primary is the one that the first birth made to publish. When the published primary is revoked, the unrevoked standby that it certified becomes the published primary. No file of a key is rewritten for that.
33. After a takeover, daily keys are bound under the new published primary as after the birth: new keys, new delegation names, a new day-to-day card. The encryption key is a new one too, with a higher `encryption_generation`. Rules 26 to 29 then read "the adopted primary" as "any earlier primary".
34. When the published primary has no standby, after a takeover or after the standby is revoked, one ceremony births a new standby on a root card. The published primary certifies it, and the adopted primary must certify it too while the adopted primary is not revoked. Its revocation signatures are made as at the first birth. The ceremony runs on the holder's workstation, an exception to [record 0005](0005-a-ceremony-and-where-it-runs.md), rule 22, like rule 24. A standby that is not revoked is never replaced. Until the ceremony, `status` says that a standby is due.
35. The holder of a revoked primary publishes its certificate with the revocation, and the certificate of the new published primary.
36. When every primary of a person is lost, the person starts again with a new key and tells the contacts. ritueel makes no second standby against this. The two root cards are kept in two places, and a lost one is replaced at once (rule 34).
37. The certification of the standby lasts 13 months. The published primary makes it again at the yearly ceremony that renews the daily keys. That ceremony changes the standby's certificate and its vouch file as well, an exception to rule 29. It is due by the window of [record 0007](0007-changing-and-losing-a-root.md), rule 18.
38. The holder keeps one empty card that can be a root card ([record 0003](0003-root-cards.md), rule 13). It is adopted only when a root card is lost or broken.
39. The standby's card comes home once, about 24 months after its birth, so that the standby is extended: a run of its own on that one card signs a new self-signature over the same key, and the next trust set holds the standby's certificate with it. The card then goes back to its place.

## Why

- The new primaries are born and vouched for before the new daily keys (rule 19), so no new daily key hangs from a primary that is about to end.
- After the birth one primary binds (rules 25 to 29), so no new key hangs from the ending one, and the old cards keep what they hold.
- The standby is born with the published primary, so a loss needs no birth on the day (rules 31 to 33). `revoke` needs no card and no wanted file, so it acts at once, and a new standby restores the cover (rule 34).
- A person is the smallest case of the root ritual, so it shares the engine and comes first. A card cannot be copied and has no backup, so the primary stays in a file and the cards hold subkeys that the primary can replace. Adoption keeps the history that contacts have certified under the person's own name. The profiles are in the [personal OpenPGP reference](/reference/personal-openpgp/) and the wanted files in the [bundle page](/reference/bundle/); the card layouts are in the [cards reference](/reference/cards/).
- The encryption subkey is X25519 (rule 10) because it is the default of GnuPG (since 2.3) and of Sequoia `sq`, the OpenPGP applet of a YubiKey holds it for decryption, and RFC 9580 makes X25519 mandatory to implement, while ECDH on P-384 is optional (RFC 6637, RFC 9580). The sender can be anyone with any mail tool, so the curve that the standard makes mandatory is the safer one.
- An adopted primary may be Ed25519 as well as RSA-4096 (rule 5) because Ed25519 is the GnuPG default since 2.3.0 and many keys of 2021 to 2026 are Ed25519; every `gpg` since 2.1 reads it, and the standards do not object to an existing key.

## What it costs

- An adopted primary may be outside the P-384 profile for up to three years.
- The software primary can be copied: the guide must teach two copies, and the drill checks one.
- Replacing a software primary costs every contact; the guide must say so first.
- Stage two needs two root cards and new day-to-day cards, and the old cards stay in keeping.
- A lost old card cannot be replaced under the adopted primary: its replacement is a new card under the published one. To revoke the lost card's subkeys, the file of the adopted primary is opened once more.
- A request made for the adopted primary is made again for the published one, under a new delegation name.
- A published primary that needs no new subkey is not extended, and its end comes closer.
- After a takeover, nothing is bound under the new published primary until a new day-to-day card is at hand.
- A new standby needs a third root card, and opens the adopted key once more on a networked computer while that key is not revoked.
- Until the new standby is born, the new published primary has no successor.
- Two root cards lost at the same time end the identity. The revocation files still end the old keys, and every contact has to accept the new one (rule 36).
- The holder buys a card that lies unused, and has to check its firmware when it comes (rule 38).
- Whoever holds the revoked certificate has to be given the new one.
- During the birth ceremony the adopted key is open on a networked computer. A program that controls the workstation then could copy it, and could sign with it until it ends (rule 24).
- The encryption subkey exists outside the card.
- ritueel owns the command layer for the card's OpenPGP application and the attestation bundle, and keeps both.
- Every subkey is renewed yearly, with the advisory review at the same ceremony.
- The standby's card is brought home once, and both root cards are then in one place (rule 39).

## Roads not taken

- **Make a new primary at once and drop the old one.** Nothing is imported, but every contact certifies again and the history is lost.
- **Adopt the key and keep it forever, with no expiry.** It is the least work, but a copyable key with no end is what the three-year rule exists to prevent.
- **The primary on a card.** It cannot be copied, but a card has no backup and a lost primary is a lost identity; stage two answers it with a standby primary.
- **The primary in 1Password or the system keyring.** It is convenient, but whoever unlocks the vault, or any program of the user once the keyring is unlocked, has the master key.
- **The birth ceremony in the offline system.** The adopted key would never be open on a networked computer. It needs a boot stick that is prepared and rehearsed first, for one ceremony; after it the new keys cannot be copied.
- **Take the present encryption key over to the new primary.** One key would open old and new mail. It works only when its private half can be exported, and every old copy of it stays a risk.
- **Let the adopted primary expire instead of publishing its revocation.** No act is needed, but an expiry does not say that the key was replaced.
- **Wipe the old cards for the new daily keys.** Fewer cards to buy, but the old keys on them are gone.
- **Extend the published primary at each use.** As record 0007, rule 15, has it for a root key; the end stays far, but each use costs more touches and signatures.
- **Write to an old card after the birth.** Fewer cards to buy, but new daily keys would replace keys that are still in use.
- **Leave the subkeys of a lost old card valid.** The old key file stays closed, but only the card's PIN protects the subkeys until they expire.
- **Carry a request for the adopted primary over.** No new key is made elsewhere, but its back-signature names the adopted primary and binds under no other.
- **Bind the same daily keys again under the standby.** No new card is needed, but one key would sit under a revoked and a live primary, and keys already on a card would need new code.
- **A takeover as a line in a wanted file.** One way for every change, but it waits for a valid wanted state while a stolen key lives.
- **No new standby.** Nothing more to build, but the next loss of a primary has no successor.
- **Let the certification of the standby lapse and make it at a takeover.** Fewer touches each year, but at a takeover the published primary is revoked or lost and can certify no more.
- **Let the standby end, then revoke it and make a new one.** Its card stays out for three years, but it needs a new card and new revocation files, leaves a gap and costs more.
- **A standby born with a longer life.** Fewer visits, but it breaks the rule of about three years for a primary.
- **Two standbys at the same time.** Losing two cards at once is then covered, but it needs a third root card in a third place, and one more key to renew every year.
- **A new standby that only the published primary certifies.** The adopted key stays closed, but people lose the path they already trust, and the standby has one vouch only.
- **A separate tool for personal keys.** Each tool is smaller, but the ceremony, the ceremony records and the checks are written twice.
- **A release identity for a person.** It is a name that outlives the person, but a person's key is certified by contacts under their own name.
- **A day-to-day subkey in a PIV slot.** One applet serves every key, but gpg reads the OpenPGP applet, so the key would not be usable day-to-day.
- **The day-to-day subkey generated in software and moved to the card.** It is the usual practice and gives a backup, but the key would have existed outside its key store.
- **Signing subkey only.** It is the least code, but a person who wants SSH through gpg-agent would make that subkey by hand, outside the ceremony record.
- **A P-384 ECDH encryption subkey.** One profile with the other keys, but RFC 9580 makes it optional, and it was not tested with mail tools; the subkey is X25519 (rule 10).
- **Adopt RSA-4096 primaries only.** One shape fewer, but a person with an Ed25519 key would have to make a new primary and lose the certifications of their contacts (the road "Make a new primary at once").
- **An encryption subkey born on each card.** Nothing is imported, but a lost card loses the mail it decrypted.
- **An encryption key kept only in a file, not on the cards.** No copy is on a card, but every decryption needs the file opened.
- **A recovery key on paper for the encryption backup.** A forgotten passphrase would not end the way to the backup, but whoever finds the paper reads every old mail.
- **One run that makes the encryption key and loads it.** One command fewer, but it needs the main key and a card at once, and later cards need the second path anyway.
- **A setting that pins a card to an old encryption key.** Old mail would stay on hardware, but that card reads no new mail, and there is one more state to keep.
- **The primary lives until an event, whatever its key store.** It is what most people do, but a copyable file ages unobserved and the replace path is exercised only by accident.
- **Replace every primary at most every three years, whatever its key store.** It is one rule, but it forces a new key on a card that cannot be copied, at every contact's cost.
- **Replace a primary every six years.** It halves the cost, but the number is invented and no standard gives it.
- **A new key and a new fingerprint for a new address.** The simplest, but the fingerprint and its trust would be lost.
- **Retire the old user ID as compromised.** The usual wording, but a user ID no longer valid is not a compromise; the reason says what happened.
- **The new address typed as the confirmation.** It names the change, but a second thing to type breaks the one confirmation; the person types the first eight characters of the plan's digest and nothing more ([record 0005](0005-a-ceremony-and-where-it-runs.md), rule 9).
- **Retire a replaced subkey as "compromised".** It is the simplest wording, but it states a compromise that did not happen, and verifiers treat it more harshly.
- **The upstream go-openpgp-card as it is.** There is nothing to maintain, but it needs three fixes on firmware 5.8 and has had no functional commit since December 2024 as of 2026-11.
- **A vendored, patched fork of the outside go-openpgp-card.** The code exists, but ritueel would keep the three fixes, the attestation command and a PIN that survives reopening the card, on a library with one maintainer and no functional commit since December 2024 as of 2026-11, and on PC/SC (it resets the card on close), which [record 0012](0012-key-stores-come-from-atoom.md) leaves for direct USB so that the one executable stays static with cgo off.

## Not yet proven or only proposed

- **Not yet proven.** That ritueel's own layer for the card's OpenPGP application (rule 13) handles a missed touch on an authentication, and the fixed touch setting, on a real card with firmware 5.8, on the transport that atoom's driver gives. Making, using and attesting signing, authentication and encryption keys worked there on a rehearsal card on 2026-12-24. On 2026-12-25 the layer changed both factory PINs there, and `apply` made and bound a signing and an authentication key with touch off, and with touch on. The same day a touch worked for a decipher, and the layer loaded an X25519 key ([the measurements](../research/yubikey-openpgp-touch-and-x25519-load-2026-12-25.md)). Later that day `apply` made an encryption key and loaded it there ([the measurements](../research/encryption-key-on-a-card-2026-12-25.md)) ([#18](https://github.com/truvity/ritueel/issues/18)).
- **Not yet proven.** Stage two (rules 19 to 35) is built but for the retirement of the adopted primary (rules 22 and 23). It passed a [rehearsal on real cards](../research/rehearsals-on-real-cards-2026-12-27.md) with test keys, on one card model and firmware; no real ceremony has been held ([#204](https://github.com/truvity/ritueel/issues/204)).
- **Not yet proven.** The yearly certification of the standby (rule 37) is built, as part of the renewal, and passed a rehearsal on real cards with test keys. It is needed 13 months after the birth of the keys at the latest ([#44](https://github.com/opwerm/ritueel/issues/44)).
- **Not yet proven.** The extension that a renewal or a new subkey needs (rule 30) is built for a published key, and the run on the standby's card (rule 39), `apply --with CARD`, is built. Both passed a rehearsal on real cards with test keys. The standby ends about 36 months after its birth ([#44](https://github.com/opwerm/ritueel/issues/44)); after a takeover its first new subkey extends it too.
- **Proposed.** The "superseded" revocation of rule 23 is made fresh at the retirement, when the adopted key is at hand, and the one of the adoption day is not used ([#204](https://github.com/truvity/ritueel/issues/204)).
- **Not yet proven.** That the encryption subkey of rule 10 is X25519: one test with mail tools of correspondents, and a decryption by GnuPG with a real touch. `apply` loaded such a key onto a rehearsal card, and GnuPG 2.4.8 decrypted through it with touch off ([measured 2026-12-25](../research/encryption-key-on-a-card-2026-12-25.md)) ([#18](https://github.com/truvity/ritueel/issues/18)).
- **Proposed.** The plan certifies the new user ID, makes it primary and revokes the old one (rule 16); non-ASCII characters show as U+XXXX; the list of next steps ends with publishing ([#18](https://github.com/truvity/ritueel/issues/18)).
- **Proposed.** Who owns the user IDs of the adopted key and when a later change of them is applied: once for the root, or for each primary; and how an old user ID is marked to retire in the wanted file. The first user IDs of the new primaries are wanted for each key (rule 20) ([#18](https://github.com/truvity/ritueel/issues/18)).
- **Proposed.** A person's primary in a cloud key of a personal account is planned and not covered yet (rule 8). Its milestone is proposed and not decided, and it needs its own record when it is designed. ([#287](https://github.com/truvity/ritueel/issues/287))
- **Proposed.** Where an existing personal primary is imported and where its expiry is signed is not decided: [record 0005](0005-a-ceremony-and-where-it-runs.md), rule 22, uses a key that can be copied only in the offline system ([#18](https://github.com/truvity/ritueel/issues/18)).
