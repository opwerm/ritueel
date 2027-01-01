# 0007 — A root changes by add, overlap, retire and revoke; revocation material and a drill prove the way back

**Status:** Accepted; amended by 0019, 0036
**Date:** 2026-11-13

## Decision

1. ritueel supports six actions on a root key: create; vouch by an existing key for a new one; overlap old and new; supersede the old; revoke, with revocation material made in advance; expire, extended at each use.
2. A compromise is answered by revocation and a transition, in either setup, never by a second copy.
3. A root key is active, retired or revoked, never "lost". An overlap is a period with both keys active, not a state. The wanted root file says what a new key replaces and until when.
4. An X.509 root key is not renamed: its name is inside the certificate and every intermediate names it as issuer. A new name is a new key, by add, overlap and retire, and the command line and the page say so.

5. The holder says how long the overlap lasts, as a wanted end date; ritueel invents no default. A key is retired earlier only if the holder moves the date and records a reason.
6. The target is the number of root keys the holder wants, which is the number in the wanted root file; a deleted key line removes no key ([record 0005](0005-a-ceremony-and-where-it-runs.md), rule 5). `status` alerts while the set is short of it and notes a running overlap.
7. An active root key vouches for an added key: an X.509 cross-certificate for it, and an OpenPGP certification of the new primary. The cross-certificate is no trust anchor and is in no CA bundle. It lasts 13 months and is made again at each yearly ceremony while an overlap lasts; a longer overlap is the holder's choice, with a ceremony each year. The OpenPGP vouch is published in `vouches/`, not inside the keyring package.
8. ritueel leaves a key's retirement out of the plan until every declared delegation has a certificate or binding from another active key over the same key, valid for 30 more days, and lists what is missing (finding `still-needed`). The fix is the next `apply` with fresh requests over the same keys. For a person's primary the condition is another one, because its daily keys are new: each capability (sign, authenticate, encrypt) has a live binding under the new primary before the old one retires ([record 0008](0008-a-persons-own-key.md), rule 19).
9. Adding a root key is a two-card ceremony; the yearly ceremony stays one-card. A change of the root keys runs alone, never with renewals of delegations or of the root list.

10. A transition never moves a key, whatever the key stores. Every transition is one change of the wanted root file with the new key store's own checks; the new key store must give evidence for a root.
11. `revoke` is an act of its own, outside `apply`. It waits for nothing but the stored revocation material, checks it against bundle digests and writes the trust set without the key. What only that key had certified is critical in `status` until a ceremony certifies it again. For a person's primary, `revoke` writes the trust set with the key's certificate and its revocation in it, and the rules about root lists do not apply ([record 0008](0008-a-persons-own-key.md), rule 31).
12. Revoking a root key means a new root list without it, signed by the surviving keys and carrying its removal authorisation, also when the key can still sign, with a new trust set beside it. The revoked key is not asked to sign: its authorisation stands for its signature. If the authorisation is lost and the key can still sign, the key signs the list itself and the list carries no authorisation for it: `revoke` goes on and warns that the list names no key, so a host that took a thief's list will not take it. A list that retires a root key carries no removal authorisation for it and names no key, so it is not a way back for a host that took a thief's list: a host decides by the entries only ([record 0006](0006-bundle-history-and-trust-files.md), rule 53). The writer names a key in `removals` when it revokes the key and holds its removal authorisation, and for no other change.
13. `revoke` takes the reason `compromised` or `superseded` for every kind of key, and `cessation` for an X.509 intermediate only; a value that the kind does not have is refused. In a CRL entry they are written as `keyCompromise`, `superseded` and `cessationOfOperation`. A person always revokes a primary on a card that is lost, broken or stolen with `compromised`. `revoke` still takes the `superseded` file of a primary born on a card, and warns of what was measured.
14. A stolen intermediate is a small event: revoke it and certify a new key with the card of the year. Revoking it needs the card of each root key that issued one of its unexpired certificates; if that card is lost, that root key is revoked, with all it issued.

15. A root key is valid for about three years and each use extends it. The signing card extends its own key: a new OpenPGP self-signature and an X.509 root certificate issued again over the same key and subject. Every ceremony using a card includes this as one more planned, recorded signature. A dead or lost card shows itself by not extending. A person's published primary differs: it is extended only when a new subkey needs it ([record 0008](0008-a-persons-own-key.md), rule 30).
16. The cards alternate by year. The card of the year signed longest ago, ties to the lowest key label; after a replacement the new card signs next. A person may name another card, and must when the card of the year is absent; the reason is recorded.
17. An intermediate lasts about 13 months and is renewed by re-signing: a new certificate over the same key and a new binding extending the same subkey. No key is made at a yearly ceremony.
18. A renewal is due from 4 months before the end of what it renews, and this one window holds for a subkey binding, a certification of a key, a root certificate and the root list. For what lasts 13 months the yearly ceremony can be held from month 9. `status` warns about an intermediate at 60, 30 and 14 days and about a root key at 6 months, 3 months and 30 days, as notice, alert and critical.
19. A key that `ritueel` made needs no new request for a renewal: the request and the binding that stand are enough, only the root card signs, with no day-to-day card, and the result is the new certificate in the trust set, with no new answer. An outside requester still sends a request. The renewal plan stops when one is missing, unless the holder allows a missing request by name and it is recorded.
20. At every yearly ceremony the holder reviews the advisories for the devices, services and algorithms in use, and the ceremony record says so. The review is part of the yearly ceremony. The yearly reviews of 2030 and 2035 are fixed dates: at each, the review also asks whether a trigger of rule 28 has come.

21. At birth ritueel makes a revocation signature for each of two reasons, compromised and superseded, for every OpenPGP primary it creates (a root key's and a person's own); the holder may add retired or no reason in the wanted root file. It is stored apart from the card. There is no designated revoker. The signature is not a revocation: for apt users the new keyring package is; the signature serves gpg and Sequoia users.
22. At birth every root key also makes a removal authorisation: its X.509 root key signs a statement over its own pin, so the key can leave the set without its own signature, and a host that took a thief's list can take the list that revokes it ([record 0006](0006-bundle-history-and-trust-files.md), rule 53). It is kept like revocation material. Each signature and the authorisation take one more touch at a card ceremony: three more on each card.
23. Revocation material is written only where the holder names, and ritueel refuses a place inside the bundle or its repository. It never overwrites a revocation file, never prints a signature and does not record the path; the bundle keeps the digest and the reason only. It can be made again while the primary and its PIN exist, by `apply` for the reasons in the wanted root file, and checked at any time by a command that prints only a verdict. The holder keeps it apart from the cards, in at least two places.

24. A drill is a practice on test keys with a known start and end. The restore check reads the real bundle and holders, signs nothing, and passes only when every check ran and passed; a check that cannot run is accepted by name or the drill is incomplete. Walk-throughs are scripts beside the guides that run ceremonies on test roots; they call only public commands, CI runs every one, and the holder runs the lost-card one once on rehearsal cards. A drill never needs a real key or account: scripts refuse a card not registered as a rehearsal card and use a test root otherwise.
25. A restore drill rebuilds the state on a clean machine from the bundle and the password manager and compares it with the cards.
26. A drill is due once a year with the yearly ceremony; `status` notes a newest report older than 13 months. ritueel teaches the rhythm and does not enforce it. Cards are checked every six months (a read-only check of the cards, proof of life), per bundle for its own rows; the restore drill is yearly. Drill reports are files the holder commits, not records, and stay out of the hash chain.
27. Signed commits are checked against the holder's own signers file, never a key in the bundle; without the file the check is not run.

28. Roots and intermediates stay classical, P-384 with SHA-384 ([record 0002](0002-where-a-key-lives.md), rule 14), until a trigger comes. The trigger is one of two: (1) the key store of a root holds a post-quantum key in production, and the formats and verifiers that the root serves can carry and check it; or (2) a recommending body names a date.
29. The first post-quantum key of a root is hybrid, P-384 with ML-DSA-87: two signatures, one classical and one post-quantum, and both must verify. It joins the root by add and overlap, like any other key (rules 1 and 5 to 9).
30. Every format of ritueel names its algorithm and has a version.

## Why

- A root must change, and may be lost, without the trust files failing. So each change is a planned step with a checked end, and the way back is made at birth. A signature never tried is a hope, so a drill tries it.
- A root made to live for years needs a plan for post-quantum algorithms now, and not a post-quantum key now: that is what BSI, ANSSI and ETSI ask for. NIST IR 8547 (final, October 2026) deprecates ECDSA and EdDSA after 2030 and disallows them after 2035 at every key size, so a larger curve changes none of these dates; BSI recommends classical signatures alone only until the end of 2035. For long-lived signing keys the bodies ask for a hybrid, and ETSI lists ECDSA P-384 with ML-DSA-87 as its pair for high security over a long time (rules 28 and 29).
- As of 2026-11-13 the cloud key store lists ML-DSA and the cards do not, and the verifiers are not ready: for X.509 there are RFC 9881 and the composite RFC 10073, but Chrome has no plan to add post-quantum certificates to its root store; OpenPGP needs version 6 keys, which `gpg` cannot read; SSH has no standard. Add and overlap already carry a new key, so the process is ready and the formats and the places to hold the key are not (rule 30).
- A root certificate and an OpenPGP primary last about three years (rule 15) because the cards alternate by year (rule 16): one card signs about every second year, so a life of two years or less would end before the card signs again, and a much longer life would let a dead card stay silent for years (the road "A fixed ten-year root, or no expiry").

- A revocation made in advance carries the date of the birth (rule 13). `gpg` 2.4.9 treats both reasons alike. `sqv` 1.5.0 accepted later signatures again under `superseded`, once the key had a newer self-signature ([measured 2026-12-26](../research/revocation-made-ahead-2026-12-26.md)). Only `compromised` held.

## What it costs

- A person's card that is only lost is revoked as `compromised`, so verifiers distrust everything that primary signed before too.
- The holder chooses the overlap length, the target and each early step.
- A longer overlap costs a ceremony each year.
- A client's copy of a root certificate ends at most about three years after the last ceremony that client saw. The root list, which lasts 13 months, shows a missed ceremony sooner to every host that reads it; a plain TLS library does not read it.
- A root made now stays classical until a trigger. NIST disallows classical signatures in its standards after 2035 and BSI stops recommending them then, so a root that lives past 2035 has to move by then (rule 28).
- Each format carries one algorithm, P-384, today: another algorithm, a hybrid one included, needs a new version of the contract, the root list and the SSH CA key list (rule 30).
- Revocation material costs extra touches.
- `revoke` attaches the stored removal authorisation of the key also when the key can still sign. If the authorisation is lost and the key can still sign, `revoke` goes on without it: the key signs the list itself, the list names no key, and `revoke` warns that a host that took a thief's list will not take it (record 0007, rule 12). If the key cannot sign and its authorisation is lost, `revoke` refuses.
- A lost revocation signature cannot be replaced once the card and PIN are gone.

## Roads not taken

- **Overlap as a command.** A visible step, but nothing to do during an overlap, so it would only set a flag.
- **An overlap of a fixed length.** One fewer thing to decide, but the right length is the slowest client's and a default is wrong silently.
- **Retire by the clock at the end of the overlap.** Nothing to forget, but a root could leave while an intermediate still hung from it alone.
- **Vouch with X.509 only.** One profile fewer, but a gpg user would have no path to the old key.
- **List the cross-certificate in the CA bundle.** Old clients would find the path, but a non-anchor would be trusted as one.
- **A cross-certificate with no end, or the root's 36 months.** Nothing to make again, but it outlives the overlap and vouches for a retired root.
- **Put the OpenPGP vouch in the keyring package.** One file for users, but it breaks the package's rule of its own packets only.
- **Make `revoke` wait for re-certification.** Tidier, but an hour of re-certifying is an hour a stolen root still signs.
- **Run `new` again to replace a root.** Fewer commands, but it drops the old root and its history in one stroke and gives no overlap.
- **No written post-quantum position.** Nothing to write, but a root meant to last for years would have no stated plan, and BSI and ETSI ask for one now.
- **A hybrid root now.** The earliest start, but no card holds a post-quantum key, no verifier for X.509 or OpenPGP is ready, a software key is a copy, and NIST says hybrids add complexity (rule 28).
- **A hash-based root alone, SLH-DSA or LMS.** BSI and ANSSI accept it without a hybrid, but no key store of the project holds SLH-DSA, and LMS keeps a state whose loss or repeat breaks the key.
- **A fixed ten-year root, or no expiry.** No yearly change, but a dead card stays silent for years.
- **Replace every intermediate key every year.** Short-lived keys, but a key ceremony per holder per year moves a sound key for no gain.
- **A renewal window of 60 days, or of 3 months.** Fewer renewals over the years, but 60 days open at about month 11, too late, and 3 months leave one month of slack.
- **A new request each year for a key that `ritueel` made.** The day-to-day card would be proven each year, but it must then be plugged in, for a key and a binding that already stand.
- **Each intermediate certified by both roots.** Survives either loss, but some path builders skip the second certificate and every renewal needs both cards.
- **One OpenPGP subkey bound under both primaries.** Verifies under either, but rotation needs both cards and a revocation must be made twice.
- **A designated revoker, each root for the other.** Revocation without the stored signature, but RFC 9580 deprecates it and it widens what one stolen card can do.
- **One revocation signature, reason chosen at birth.** Simpler, but a wrong guess either believes a thief's backdated signatures or distrusts every release.
- **`superseded` for a person's card that is lost safely.** It says what happened, but the revocation carries the birth date, and a verifier can accept later signatures again.
- **A signature made at the event, from the card.** Right reason, but a lost card cannot sign.
- **No removal authorisation; a lost root removed from each host by hand.** Nothing more to make, but every host's pins need replacing out of band.
- **Write the signatures into the bundle, encrypted.** Backed up with it, but the bundle is cloned and pushed where a revocation should never be.
- **Print a signature on the terminal to copy.** Easy to copy, but the terminal scrolls into logs and transcripts.
- **A drill that passes when a check could not run.** Friendly in CI, but a green check that tests nothing.
- **A drill that replays real ceremonies on the real cards.** The truest test, but it spends touches and risks the real roots.
- **Verify the bundle's commits against keys in the bundle.** No extra file, but an attacker who rewrites history rewrites the signers too.
- **A card check only at the yearly ceremony.** One rhythm, but a dead card shows only at the next ceremony, up to a year later.
- **A sign-off per drill in the hash chain.** One history, but a drill signs nothing and the chain is for what was signed.
- **Rename an X.509 root in place.** One step, but the name is signed into the certificate and into every intermediate below it, so a rename would break every chain.
- **The target as a stored number.** Explicit, but it says again what the wanted root file says; the target is the number of wanted keys.
- **The overlap date as a flag of a command.** One step, but the date would live only in a ceremony record and would not be wanted; it is a wanted date with a reason.
- **A fourth key state, "lost".** It names what a person sees, but a lost key cannot be told from a stolen one and both are answered by `revoke`; three states stay.
- **The program chooses the card when the card of the year is absent.** No stop for a missing card, but a person would not see which card signs; a person names the card and the reason is recorded.
- **Revocation as a line in a wanted file.** One way for everything, but a revocation would wait for a plan; `revoke` is an act of its own.
- **A change of the root keys together with renewals in one ceremony.** One sitting, but a failed touch could leave the set half changed beside renewals nobody planned; it runs alone.
- **The spelling `compromise` for the first value.** One value for each CRL code, but rule 21 spells it `compromised`, and one flag would have two spellings for one idea; one spelling is used on every page (rule 13).
- **Only the two values `compromised` and `superseded`.** The smallest set, and both exist for every OpenPGP primary from birth, but an intermediate that ceased to be used with no replacement would be written as `superseded`, and the code `cessationOfOperation` of RFC 5280 would never be written (rule 13).

## Not yet proven or only proposed

- **Not yet proven.** The first proofs on a rehearsal card, before the key stores are built: the passkey secret with PIN and touch over USB from a static binary; the offline system reaching the card's passkey side; deleting one slot; that other tools skip a placeholder certificate made by ritueel (shown so far only for one made by the vendor tool: [the cards page](/reference/cards/#what-is-checked-on-a-card)); the read-only check; a factory-value report that spends no PIN try; and that AirgapOS boots from a stick with a second partition, mounts it and runs a static binary from it. If a proof fails, the fallback of its record applies and nothing else changes ([#200](https://github.com/truvity/ritueel/issues/200)).
- **Not yet proven.** Rule 30 holds today for the root list, the SSH CA key list and the card files, which carry a version and name their algorithm. The hand-off files, the ceremony record and `root.json` carry a version, but name the algorithm only in prose or through the key they hold; their reference pages are to say it ([#7](https://github.com/truvity/ritueel/issues/7), [#8](https://github.com/truvity/ritueel/issues/8), [#9](https://github.com/truvity/ritueel/issues/9)).
- **Not yet proven.** The renewal of rules 18 and 19 is partly built: `apply` finds it due, plans it and runs it for a person's published key on a root card, and `check history` judges it; it passed a rehearsal on real cards with test keys; the renewal of an outside requester and of an adopted key is not built; a person's standby key is extended by its own card with `--with`, proven the same way ([record 0008](0008-a-persons-own-key.md), rule 39); of a company's root `apply` finds, plans and runs the renewal of the root certificate, the OpenPGP primary and the root list, proven the same way; `--with` and `--reason` of rule 16 are built and tried with simulated cards only; its intermediates and CRL are not built; `status` says when it is due and warns of the ends ([the ceremony record](../reference/ceremony-record.md#the-renewal-of-a-companys-root)) ([#44](https://github.com/opwerm/ritueel/issues/44)).
- **Not yet proven.** That `sq` accepts a renewed binding that embeds the old back-signature again, on which the renewal with the root card alone rests (rule 19). GnuPG 2.4.9 and `sqv` 1.5.0 accept it before and after the old end (measured 2026-12-27 with test keys; `sqv` for a signing subkey) ([#44](https://github.com/opwerm/ritueel/issues/44)).
- **Proposed.** Revoke and a ceremony that runs on the same machine: whether `revoke` stops it (with `stop`) or waits for it, and whether `revoke` leaves a ceremony record and prints the end of the history like any ceremony. Two writers on one bundle could fork the history ([#141](https://github.com/truvity/ritueel/issues/141)).
- **Proposed.** How the card of the year is found when one root has a key on a card and a key in the cloud ([#137](https://github.com/truvity/ritueel/issues/137)).
