# 0003 — Root keys live on two independent root cards laid out as six rows of four slots

**Status:** Accepted; amended by 0018, 0019, 0026, 0037
**Date:** 2026-11-13

## Decision

1. A root on cards has two independent keys, A and B, one on each card. Each card generates its own keys; they are never copies. One holder operates both and keeps them in two places. They are redundancy, not two-person control. A person's root also keeps its adopted key, so its two card keys take the next labels ([record 0008](0008-a-persons-own-key.md), rule 19).
2. Every key has its PIN rule and touch rule stated; root keys have both always. A touch rule is fixed at birth.

3. The 24 PIV slots are taken four at a time in the order 9a, 9c, 9d, 9e, then 82 to 95, as six rows. Row 1 is the card's own jobs: 9a and 9c empty, 9d a spare unlocking key made only if passkey unlocking cannot be used, 9e never used. Rows 2 to 6 are each the keys the card keeps for one bundle, in four columns: an X.509 root key, an OpenPGP primary, a break-glass SSH CA key and a `backup-recovery` key (fewer kinds leave cells empty; a personal bundle has only the primary). A row's number is in the ceremony record. Details: [cards reference](/reference/cards/).
4. The slot map is built into ritueel, versioned (version 2), written into every ceremony record, and not edited by the holder. It gives each purpose one place and refuses a collision or a purpose with no place. A checked copy is in the requester system.
5. The bundle holds one wanted card file for each card it uses. ritueel writes a card map of each card from the read-only check, every slot of its PIV, OpenPGP and FIDO2 applications mapped to its use; nobody edits it. A card may hold keys of several bundles, each by its row. A serial is never reused for another holder's role.
6. A read-only check compares the whole card with the built-in layout and reports anything not the layout's own.

7. Each card holds its own keys of every bundle on the pair, in rows 2 to 6 shared by all bundles. One row stays free on each card for a replacement born beside the old keys, so a pair serves at most four bundles; more need another pair.
8. One pair may serve more than one bundle of the holder. Each bundle keeps its card files (the same serial is in both) and its own copy of the card secrets, sealed under a passphrase (rule 15). The card has one PIN, one PUK and one management key for all its bundles; a sealed copy out of step shows as check 7, `management-key-unsealed`.
9. A second bundle cannot adopt the cards again. It gets its sealed copy by a request to the first bundle (rules 27 and 28). The request holds no secret, and the secrets never travel in the clear. Request and answer travel as in [record 0005](0005-a-ceremony-and-where-it-runs.md), rule 28. Neither ceremony record names the other bundle; each names the card by its serial. A day-to-day card's OpenPGP Admin PIN is the card's, so a set-up from a second bundle makes the first bundle's copy stale.
10. A row of another bundle of the holder is declared in the wanted card file. An undeclared occupied row is a finding.

11. A card has one of four kinds and never changes it. Root: holds root keys by row, and the `backup-recovery` keys of their bundles; adopted; used on the workstation or in the offline system by the rules of the ceremony record. Day-to-day: a person's signing and authentication subkeys and passkeys; adopted. Server: stays plugged into a requester's server and signs for its services; an ordinary card, not an HSM product, named "server"; ritueel lists it and only reads it: no adoption, no secret changed or sealed, no layout check. Rehearsal: for practice and tests; never holds a real key, may be reset, serves only a test root; the M1 proofs and drills use it. A test key of a person counts as a test root: its subkeys go on a rehearsal card and never on a day-to-day card. A rehearsal card's OpenPGP Admin PIN is set up as a day-to-day card's is (rules 15 and 23).
12. A root card is never also a server, day-to-day or rehearsal card (a card driver and scdaemon each open a card exclusively); a day-to-day card is never also a requester card or a root card. The holder keeps at least three cards: two root cards and a day-to-day card. A ceremony that signs with a root key never changes the day-to-day card's OpenPGP applet, except the subkeys it binds there ([record 0008](0008-a-persons-own-key.md), rule 9).

13. The firmware floor for a root card is 5.7.4: older firmware cannot hold a root.
14. PIN, PUK and management key are changed from factory values before any key is born. The holder sets each root card's PIN with the maker's tool. ritueel reads whether they are still factory values and refuses if so, never guesses a PIN to find out, and refuses a card that cannot report them. That refusal is for root cards and for making keys; at the first set-up of a day-to-day or rehearsal card, ritueel asks for the current Admin PIN. An empty answer means the factory PIN; without that answer ritueel never sends the factory PIN.
15. Adoption, on the workstation only, replaces the management key by a random one that needs a touch, and seals it in the bundle (one file per card); nothing else is accepted for a root card. The PUK is random and sealed the same way. A root card's adoption is a full ceremony and leaves a ceremony record. A day-to-day or rehearsal card's OpenPGP Admin PIN is random. `apply` sets it in a set-up, a ceremony of its own before the one that makes keys. A card's sealed file, a root card's included, opens with a passphrase of its own. It is typed twice and tested by opening the file before the card changes. It is not sealed to the key file's recipients and has no passkey and no recovery key. Each new secret is sealed in a new file, beside the earlier ones (record 0006, rule 31), and flushed to disk first, and set on the card after that, so a stop between the two never leaves a card whose secret nobody has. The holder remembers only the PINs and passphrases typed.
16. The one-time-code (OTP) application is switched off on the root and day-to-day cards ritueel adopts; on a server card ritueel changes nothing; on a rehearsal card it may switch it off.
17. A card that holds real root keys is never reset; a half-born key is removed by deleting that one slot. A used slot of a bundle's row carries a placeholder certificate that tools looking for empty slots skip.

18. Attestation of a piv key is verified against the maker's current root and an attestation bundle of intermediates, shipped in the repository with a refresh step and a test that fails when a chain does not verify. No built-in root list of a card library is used. A card with a missing intermediate is refused until the bundle is refreshed; `--extra-intermediates` may supply it as a helper only, and it must chain to the pinned root. An openpgp-card key's attestation chains to the maker's root through its OpenPGP intermediate.
19. The piv store reaches a card through atoom's driver ([record 0012](0012-key-stores-come-from-atoom.md)) and holds root keys on a root card and an intermediate in a card slot; its proof is the slot's attestation certificate and the card's certificate. ritueel builds the OpenPGP packets and the card signs digests; no gpg at run time.
20. If the PIN was accepted in the same session and the card refused after 10 seconds or more, ritueel reports that no touch was given in time or PIN state was lost; a sooner refusal is reported as a refusal. It claims no more than it knows and does not retry.

21. ritueel unblocks a card's blocked PIN with the sealed PUK. ritueel never shows the PUK.

22. No certified hardware level is claimed for a root card. What ritueel checks is the card's attestation (rule 18) and its firmware (rule 13).

23. The ceremony record names the current sealed file. After a stopped set-up, the next run finishes the file that the closing record lists and draws no new secret. It collects and checks the old PIN before it sends anything. Then it sends the new one, and the old one only when the card refuses the new one, each once. It needs three tries of the Admin PIN left. On a root card, a stopped run sends the new and then the old PUK in the same way, once each, only with three tries left, and tries the new management key before the old one. A higher `admin_pin_generation` in the card file sets a card up again: the person says which PIN the card has now, and it is sent once. The earlier files stay.

24. Version 2 of the slot map gives the fourth column of rows 2 to 6 its purpose and moves nothing. What was adopted, born or recorded under version 1 stays valid, and under version 1 that column is empty.
25. A `backup-recovery` key is an ECDH P-384 key that only agrees keys, with a PIN and a touch at each use. It is born on the card and attested. In row 3 it is slot `89`. It is one half of a pair, and the other half is on paper ([record 0015](0015-a-backup-recovery-key-is-a-pair.md)).
26. Each card of a pair holds its own `backup-recovery` key, one for each bundle that has one, and it is never copied.
27. The first bundle answers a request for the card secrets (rule 9) with a sealed file under a new passphrase, typed twice. The answer is a ceremony with a record. The second bundle writes the request with no ceremony.
28. The second bundle proves the card secrets on the card before it records them. It seals them again, under a passphrase and a ceremony name of its own. It does both in the ceremony that makes its keys, before the first key.
29. The first keys of a bundle on a card take the lowest row that is empty there and that the card file does not declare for another bundle.
30. Another program may use one slot of a root card, the `backup-recovery` slot of the bundle's row, only in an emergency and only on the holder's ceremony workstation. Three wrong PINs in any program lock every bundle on the card.
31. A company's root that is born on root cards is born in one ceremony: on each of the two cards the X.509 root key, the OpenPGP release primary and, when the bundle has one, the `backup-recovery` key.
32. The card file of a shared root card declares, in `other_rows`, the rows of the bundle that adopted the card. A bundle that finds them asks for the card secrets and does not adopt the card.

## Why

Each card makes its own keys, so no copy exists and each key can be attested at birth. A company's root is born in one ceremony so that its first root list pins both kinds of key (rule 31). A `backup-recovery` key on a card opens a backup, together with its paper half, when the everyday keys are lost, and no file holds either half.

## What it costs

- The PIN, PUK and management key are the card's, so three wrong PINs lock the roots of every bundle on it.
- A lost card is one revocation or transition in each bundle.
- No bundle sees the whole card.
- What keeps one bundle's ceremony from another's keys is ritueel's code, not the card.
- In an emergency another program asks for the PIN of a root card, so that workstation is trusted with it (rule 30).
- A lost card is one recipient fewer for the holder's backups.
- A second bundle costs one more passphrase (rule 27).
- A day-to-day card's Admin PIN is lost with its sealed file or passphrase, and only a reset of the OpenPGP application brings the card back ([the set-up](/reference/cards/#setting-up-the-admin-pin)).
- A root card's sealed file or its passphrase, once lost, takes the PUK and the management key with it. The keys on the card still sign with the PIN.
- A root card has no certified hardware level (rule 22). The public rules for CAs ask for a module certified at FIPS 140 level 3 or Common Criteria EAL 4 (CA/Browser Forum Baseline Requirements 6.2.7; ETSI EN 319 411-1, OVR-6.5.2-01; US Federal PKI Common Policy 2.13, 6.2.1). They bind public CAs, trust service providers and federal systems, not a private root.

## Roads not taken

- **One root, one card, a spare.** The spare is a copy or nothing a verifier trusts.
- **Off-card key imported into both.** No card can attest its birth.
- **Software key wrapped, or split 2-of-2.** In memory at each signing; a split stops signing if one card is lost.
- **A certified module for the root key.** It would meet the public rules for CAs (see What it costs), but the design takes cards whose keys are attested at birth and claims no certified level (rule 22), and uses no hardware security module now ([record 0002](0002-where-a-key-lives.md), rule 6).
- **HSM pair with a wrapped export.** About EUR 786 a device ([the research note](../research/private-root-alternatives-2026-11-02.md)), and the key is copied.
- **Two holders, or a remote one.** Either card alone signs, so separation is procedural, and each ceremony waits on a person.
- **One pair per bundle, or one pair per bundle until a later milestone.** A holder with two bundles keeps four cards.
- **Home bundle holding the sealed file.** A second bundle could not be used without it.
- **A card list above the bundle.** A new structure above the bundle.
- **Rows by purpose.** A root's keys scatter, and a replacement cannot be born beside the old one.
- **Third key signing the root list.** A slot and a touch per card, for the same audience, lifetime and revocation.
- **Holder-edited slot map.** A collision becomes a user error that overwrites a key.
- **Typed or PIN-protected management key.** A thief with card and PIN could replace a root key, or a second secret is kept.
- **Default management key.** Anyone with the card could replace a root key.
- **PUK and Admin PIN in a password manager.** A person keeps a secret the tool can generate.
- **One ceremony for the set-up and the keys.** One run less to confirm, but one stop could leave a changed PIN and a half-born key, and one record would mean two things (rule 15).
- **The factory Admin PIN sent without asking.** One question fewer, but it is a guess, and it spends a try on every card whose PIN was changed by hand (rule 14).
- **Finishing a stopped set-up with two tries left.** One floor for every run, but a card that still has the old PIN would end at one try, and later runs would be refused (rule 23).
- **Opening the key file to check the passphrase.** A passphrase unlike the key file's could never seal a secret, but a real key would be in memory on the workstation, and a key on a card has no key file (rule 15).
- **A root card's sealed file sealed to the key file's recipients.** One secret to type, but a key born on a card has no key file.
- **A passkey or a recovery key for a root card's sealed file.** A second way in, but one more secret to keep, and the keys sign without the file.
- **Second bundle opens the first one's sealed file.** Both bundles are needed and the secret is in the clear.
- **The second bundle keeps the answered file.** One passphrase less, but the file names the first bundle's ceremony and opens with a hand-over passphrase.
- **A ceremony of its own that takes the answer in.** The secrets would be proven earlier, but it adds two ceremonies and a record before the birth.
- **No placeholder certificate.** Tools looking for empty slots would offer to overwrite a root key.
- **Card reset for a half-born key.** It destroys every other root on the card.
- **The card list written only by ritueel.** One writer, but a row of another bundle needs a person to declare it; the card files are wanted files and the card map is what the check saw (rules 10 and 5).
- **Adoption on the stick as well as on the workstation.** A card could be adopted where the root is used, but two copies of a bundle could each make a secret for one card, and a lost stick could hold the only copy; adoption runs on the workstation only (rule 15).
- **Two kinds of card only.** A server's card and a practice card would have no honest place.
- **Server card managed like a root card.** Its slots belong to the requester; adoption would break the service.
- **The name "hsm" for a kind of card.** "hsm" names a product class that ritueel does not cover now.
- **Test root only in a file.** Proofs and drills need a real card.
- **One card for the roots and day-to-day gpg.** A shared PC/SC lock, a PIN prompt per operation, one reset for both.
- **Signing on the card with gpg-agent.** It needs gpg at run time; gpg 2.2 sent two wrong PINs to a test card.
- **Rust helper with openpgp-card and rPGP.** A second language and a helper to ship.
- **Own code for the OpenPGP applet on PC/SC.** ritueel does write the applet code itself ([record 0008](0008-a-persons-own-key.md), rule 13), but on the direct USB transport of [record 0012](0012-key-stores-come-from-atoom.md); PC/SC would need a service on the host and cgo, and a binding last pushed in 2024.
- **OTP application left on.** The card answers to a secret nobody tracks.
- **The `backup-recovery` key in slot 9d.** Other programs expect it there, but it spends the card's spare unlocking slot ([record 0002](0002-where-a-key-lives.md), rule 23) and sits outside the bundle's row.
- **Another program on any workstation.** Easier in an emergency, but a bad machine gets the PIN of a root card and can lock it.
- **A public key in the request for the card secrets, and an answer encrypted to it.** No passphrase travels, but the second bundle keeps one more private key, and there is more code.
- **The X.509 root and the OpenPGP primary born in two ceremonies.** Each is shorter, but a born key has no way yet to gain a primary, and the first root list would change at once.

## Not yet proven or only proposed

- **Not yet proven.** On Linux the card is reached by direct USB through atoom's driver ([record 0012](0012-key-stores-come-from-atoom.md)); macOS is for planning only, with no card access. To be tried on a spare real card ([#200](https://github.com/truvity/ritueel/issues/200)).
- **Not yet proven.** At a card: touch always holds across a ceremony with several signatures through the driver, and reading the factory-value report spends no PIN try. On a rehearsal card in M1: deleting one slot works on firmware 5.7.4, and that other tools skip a placeholder certificate made by ritueel (the stock `age-plugin-yubikey` skipped a placeholder made by the vendor tool, see [the cards page](/reference/cards/#what-is-checked-on-a-card)) ([#200](https://github.com/truvity/ritueel/issues/200)).
- **Proposed.** A row of another bundle that the wanted card file declares is not a failure; a key outside the layout still fails with `card-layout`; another bundle's slot is listed as "use: other-bundle" with its row, no key hash ([#11](https://github.com/truvity/ritueel/issues/11)).
- **Proposed.** How the wanted files ask for a `backup-recovery` key, the file that holds its public half and how its birth proves that it agrees keys are not decided ([#11](https://github.com/truvity/ritueel/issues/11)).
- **Proposed.** The severity of an undeclared occupied row, and whether it blocks a ceremony or sets an exit code, are open ([#11](https://github.com/truvity/ritueel/issues/11)).
- **Proposed.** Whether a root card's adoption is a plan of its own applied before the plan that makes keys, or a first step of that plan ([#144](https://github.com/truvity/ritueel/issues/144)).
- **Proposed.** Two slots of row 3 (`87` and `89`) are also used by purposes of [atoom](https://github.com/truvity/atoom), for other cards. Each program declares only its own slots ([#11](https://github.com/truvity/ritueel/issues/11)).
- **Not yet proven.** That the program that opens a backup can use slot `89` for the key agreement ([#11](https://github.com/truvity/ritueel/issues/11)).
- **Proposed.** How a break-glass SSH CA key joins a root key that is already born on a card ([record 0006](0006-bundle-history-and-trust-files.md), rule 29) is not decided ([#55](https://github.com/truvity/ritueel/issues/55)).
