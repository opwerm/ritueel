# 0020 — ritueel keeps a list of owners and cards in the person's own folder, and the bundles stay the truth

**Status:** Accepted; amended by 0028, 0034, 0037, 0038, 0042
**Date:** 2026-12-30

## Decision

1. An owner is the person or organisation that a key belongs to. An owner has one bundle or several ([record 0019](0019-a-gpg-key-and-a-certificate-root-are-two-ways.md), rule 2). The list of owners joins them; no bundle names another.
2. The list lies in `~/.config/ritueel`, readable only by the person. It holds the name of each owner, the folders of their bundles, their name on GitHub when they gave it, and the name and colour of each card by its serial number.
3. The list holds no secret: no key, PIN, passphrase or sealed file. It also does not hold the place of a locked key file or of a revocation file, because both can lie in one folder and rule 23 of [record 0007](0007-changing-and-losing-a-root.md) keeps that place out of every record.
4. The program writes the list. A person needs no editor for it. This amends rule 5 of [record 0006](0006-bundle-history-and-trust-files.md) for the names of cards.
5. A card that ritueel did not set up can have a name in the list. ritueel only reads such a card, and writes nothing on it.
6. The list only helps to find things. Before every goal ritueel reads the bundle again, and where the two differ the bundle is right. No ceremony, plan or check rests on the list.
7. A new owner gets the folder `~/.local/share/ritueel/<owner>/`, and each bundle a folder of its own in it. The name of a bundle's folder is used once in the whole list, because a bundle is named by its folder (record 0006, rule 3).
8. A locked key file lies in a separate folder that the person chooses, never in a folder of rule 2 or 7. ritueel asks for that folder when a goal needs it.
9. `--dir` keeps working and wins. Without it, the folder in which the person stands counts when it is a bundle, as before. Only then ritueel looks at the list. A command with `--dir` does not need the list and does not change it.
10. A bundle that lies elsewhere is added by "Open keys that I made before". It stays where it is. The program never moves or copies a folder by itself.
11. When a folder of the list is not there, ritueel says so and keeps the entry until the person takes it off. Taking it off deletes no file.
12. When the list is lost or cannot be read, ritueel says so and builds a new one from the bundles: it looks in the default place and asks for other folders. The names of owners and the names and serial numbers of cards come back from the bundles. For a bundle outside the default place ritueel asks whether it belongs to an owner that is already there. Colours, names on GitHub and the names of cards that ritueel did not set up do not come back. The damaged file is kept under another name.
13. A card that serves several owners has no folder of its own. Each bundle keeps its own card file and its own sealed copy of the card's secrets ([record 0003](0003-root-cards.md), rules 8, 9, 27 and 28). The list shows them as one card, because the serial number is the same.
14. When both bundles are in the list, ritueel carries the request for the card's secrets and the answer from one to the other itself. The person still opens the first sealed file with its passphrase.
15. "Lost or stolen" is said once for a card. ritueel shows one list with a part for each owner and each key on the card, before the first yes. Each bundle keeps its own ceremonies, records and yes.
16. There is one calendar file for all dates of all owners. It names no owner, no card and no address.
17. On screens, in goal commands and in guides the words are "owner" and "folder". The word "bundle" stays in the records, the reference and the present commands. This amends rule 4 of record 0006.

## Why

A person knows whose key it is, and not in which folder it lies. Without a list, every command starts with a path, and a lost card has to be reported once for each folder.

The bundle must be able to stand alone. It is what a person backs up, and a company may one day be handed to somebody else. So the list may point at bundles, and nothing in a bundle may point back or depend on the list. This is also why a shared card gets no folder of its own: a bundle without the secrets of its cards could not be restored alone, and the format for a copy in each bundle exists and has passed a rehearsal with test keys.

A list that can be built again needs no backup and no repair by hand.

Proposal: [#234](https://github.com/opwerm/ritueel/issues/234).

## What it costs

- One more file that can be wrong, and code that compares it with the bundles.
- Whoever can read the person's files sees all owners, folders and card numbers in one place.
- The list is only on this computer. On a second one it is built again, without colours.
- ritueel asks for the folder of a locked key file each time.
- Two bundles on one card mean two sealed files, and both have to follow when a secret of the card changes.
- A lost card with three keys of two owners means more than one yes. The screens show one.
- The folder in the person's own directory is not a backup. [Record 0016](0016-a-closed-backup-of-a-bundle.md) says how a backup is made.

## Roads not taken

- **No list, only `--dir`.** Nothing to keep in step, but the app has nothing to show at its start.
- **A folder of its own for a shared card.** One sealed file for each card, but no bundle could then be restored alone, and a fixed format would change.
- **One bundle with several owners.** No list needed, but it mixes the files of a person and a company, which record 0006 refuses.
- **The owner's name inside each bundle, to join them.** The list could be built again without a question, but a company's files would name a person.
- **A signed or sealed list.** Nobody could change it unseen, but nothing rests on it, and a seal would need a passphrase at every start.
- **The program collects old folders into the default place.** Tidy, but it breaks paths, backups and repositories that a person set up.
- **Remember the folder of the locked key file.** One question less, but the list would show a thief where to look.
- **The list as a file that people write.** Easy to read, but one more format to learn, and a typing mistake would hide an owner.

## Not yet proven or only proposed

- **Not yet proven.** The list itself, building it again, and its reference page. Nothing of it is built ([#14](https://github.com/opwerm/ritueel/issues/14)).
- **Not yet proven.** A pair of root cards that serves two bundles of a person, or a certificate root that prepared the cards first. The rehearsal had a personal bundle first and a company second ([#3](https://github.com/opwerm/ritueel/issues/3)).
- **Not yet proven.** A lost root card with keys of several bundles. For a company's root it is not built ([#5](https://github.com/opwerm/ritueel/issues/5)).
- **Proposed.** The hand-over passphrase of rule 14 is drawn by ritueel, kept in memory only and never shown. Rule 27 of record 0003 has it typed twice ([#3](https://github.com/opwerm/ritueel/issues/3)).
- **Proposed.** How the program finds the two folders on a system that names others for settings and data ([#14](https://github.com/opwerm/ritueel/issues/14)).
