# 0037 — ritueel shows one card, tests and changes its PINs, and empties a part of it

**Status:** Accepted; amended by 0039, 0042
**Date:** 2027-01-02

## Decision

1. ritueel has one page for each card, in the app and on the command line. It covers the parts of a YubiKey that ritueel uses: PIV, OpenPGP, and the passkey part only for its reset. For every other part it links to the maker's tool. This adds to the scope in [record 0001](0001-what-ritueel-is.md) and amends its rules 10 and 12.
2. The page reads every key place of PIV and OpenPGP, and needs no PIN for it. For each key it says whose it is, its role and where the second card is, or that ritueel does not know it.
3. A part is called empty only when every place said that it holds no key. What could not be read is named.
4. The last four digits of the serial number stand in the window only.
5. The factory key is shown and checked against the maker's pinned root. ritueel never writes, replaces or deletes it. The page says "proven" only when a key on the card carries a statement of the factory key.
6. ritueel tests and changes the PIN and the PUK of PIV, and the user PIN and the Admin PIN of OpenPGP. It shows the tries left first, sends a typed value once, and never sends a last try. Secrets that ritueel keeps in a sealed file are tested and not changed by hand. This amends rule 5 of [record 0020](0020-a-list-of-owners-and-cards-in-the-persons-own-folder.md).
7. ritueel resets PIV, OpenPGP or the passkeys, each alone, after it has listed what is lost.
8. A card that a bundle names as the home of a key in use is not reset until that key is replaced or ended. No answer of the person opens this. Keys of a test root are not in use in this sense. This amends rule 17 of [record 0003](0003-root-cards.md).
9. ritueel also refuses a reset while a stopped plan or an open ceremony names the card, while a folder of the list cannot be read and the card has a name in the list, and when a place does not say whether it holds a key. Server cards and old day-to-day cards are not reset. Switching the GPG part of a card on again deletes nothing and is not a reset.
10. The yes to a reset is the typed name of the card. When the part holds a key that ritueel does not know, the person also types a second line that says how many such keys are deleted. The reset of passkeys always needs a second line, because ritueel cannot list them. The app and the command line ask the same, and no flag replaces it. This adds to rule 7 of [record 0018](0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md).
11. The yes is for one serial number and for what was read. ritueel reads the card again, sends nothing when something differs, and holds the card until the end. For passkeys it asks the card for its serial number again after the card was plugged in anew.
12. A reset writes no ceremony record. Before it resets OpenPGP, ritueel raises the generation of the Admin PIN in each bundle that had set it.
13. ritueel never asks for the PIN for websites. It lists a key that holds passkeys only, and says why it cannot be used.
14. The goals for cards also have `cards show`, `cards test`, `cards change` and `cards reset`. This amends rule 3 of [record 0022](0022-the-commands-follow-the-goals.md).

## Why

- A person who wants to know what is on a card, or to use a spare card again, has to take the maker's tool. That tool does not know which key belongs to whom, so it cannot warn.
- Other programs keep keys on the same cards. A reset deletes them too, and no copy exists.
- A PIV reset works only after the PIN and the PUK are blocked. A stop in between leaves keys that nobody can use, so every check and the yes come first.
- A refusal is right when ritueel does not know whether a place is used. When it knows that a place holds a key and not whose, it can name the place, and the person can decide.
- The passkey part deletes all only soon after the card was plugged in, and another card can be plugged in by mistake. So the card is asked for its serial number again.

## What it costs

- ritueel can delete keys for ever. The code for it needs its own safety review at each change.
- The strict rule can hold a person fast. When both root cards are unusable, no key can sign, and no record can end the key. The person then publishes the stored revocation, takes the folder off the list, and gives the longer yes.
- A bundle that was never on this computer cannot be seen. Its key is shown as unknown, and only the longer yes guards it.
- A root card that was reset cannot be set up again for the same bundle yet.
- ritueel needs a way to the passkey interface, and a reset in the PIV driver, which comes from atoom ([record 0012](0012-key-stores-come-from-atoom.md)).

## Roads not taken

- **Only read, and link to the maker's tool for the rest.** No risk in ritueel, but the person resets without the warning that only ritueel can give.
- **A full manager for the card.** One tool for all, but ritueel would own parts that it does not use.
- **Let a strong yes reset a key in use.** Nobody is ever held fast, but one tired evening ends a root.
- **Refuse every card with an unknown key.** Safest, but the card of a program that is long gone could never be used again.
- **One yes for all parts.** Faster, but it deletes passkeys that the person forgot.
- **Ask for the website PIN to list the passkeys.** A longer list, but still not a whole one, and one more PIN in ritueel.
- **Make a key to prove the factory key.** A full proof on every card, but a page that reads would write.

## Not yet proven or only proposed

- **Not yet proven.** A reset of PIV through the driver of atoom, and what a stop in the middle leaves ([#300](https://github.com/opwerm/ritueel/issues/300)).
- **Not yet proven.** A reset of OpenPGP by ritueel's own code on a real card ([#300](https://github.com/opwerm/ritueel/issues/300)).
- **Not yet proven.** That the serial number and the reset of the passkeys fit into the short time after the card was plugged in ([#300](https://github.com/opwerm/ritueel/issues/300)).
- **Not yet proven.** Taking a folder off the list, which is the way out when a key can never be ended; no page or command does it ([#301](https://github.com/opwerm/ritueel/issues/301)).
- **Proposed.** The PUK is blocked before the PIN, so that a stop leaves keys that the PIN still opens ([#300](https://github.com/opwerm/ritueel/issues/300)).
- **Proposed.** The second line is "delete 2 unknown keys" or "delete all passkeys" ([#300](https://github.com/opwerm/ritueel/issues/300)).
- **Proposed.** A card with an ended `backup-recovery` key needs the second line, because old backups may open only with it ([#300](https://github.com/opwerm/ritueel/issues/300)).
