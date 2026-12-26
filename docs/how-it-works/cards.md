# The kinds of card

*This page is read here, in the repository. It is not a page of the site [ritueel.id](https://ritueel.id/).*

ritueel is in its design phase: only [a part is built](../reference/cli.md#built-so-far), and the pictures show how its cards are designed to be used ([how a YubiKey holds keys](../learn/how-a-yubikey-holds-keys.md)). A fourth kind, the rehearsal card, is for practice and tests: it never holds a real key and may be reset.

## Root card

A root card holds keys of roots, and a few jobs of its own: row 1, and the passkey that opens a key file ([record 0003](../decisions/0003-root-cards.md), [record 0002](../decisions/0002-where-a-key-lives.md)). You keep two root cards. Each makes its own keys; they are never copies. A root has key A on one card and key B on the other, so if one is lost the other still holds a key of each root; the bundle names here are made up.

A root card may be used on your own workstation, under four conditions: a touch for every signature, the number of signatures stated in the plan, no retry of a failed touch, and the result checked against the plan on a second device. It may also be used in the offline system, which stays available ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md)).

![The 24 PIV slots of a root card, drawn as six rows of four. Row 1 has no root key: 9d is for a spare key and 9e is never used. Rows 2, 3 and 4 hold the keys of the bundles acme, personal and initech. The columns are X.509 root key, OpenPGP primary, SSH CA key and backup recovery key. Row 5 is room for a new bundle. Row 6 is kept free for a replacement root.](../figures/root-card.svg)

Six rows of four PIV slots. Row 1 is the card’s own jobs; each other row holds the keys of one bundle, the same key kind in each column. A break-glass key is an SSH CA key that ritueel holds offline. The fourth column is for a [`backup-recovery` key](../reference/cards.md#the-backup-recovery-key), which is no root key; another program may use it, only in an emergency.

One pair of cards serves up to four bundles. Each card has one PIN, one PUK and one management key, for all the bundles on it. Each bundle has its own card files and its own sealed copy of the card’s secrets. A second bundle gets its copy by a request to the first bundle, which answers with the secrets sealed under a new passphrase. A row that belongs to another bundle is declared in the card’s file in the bundle ([record 0003](../decisions/0003-root-cards.md)).

![The bundle acme above, the bundle personal below, and two root cards between them. Each bundle holds card files and a padlock, its own sealed copy of the card secrets. An arrow from personal to acme carries a request. An arrow back carries the answer: the secrets, wrapped for personal.](../figures/two-bundles-one-pair.svg)

Two bundles on one pair of root cards. Each keeps its own card files and its own sealed copy of the card’s secrets.

A key file opens with a passkey on each root card named for it (a file may name more than two): the passkey unlocks the key, and a recovery key is kept apart in case the cards are lost. Each bundle has its own unlock key and its own recovery key. This is decided and not yet proven on hardware; if the proof fails, the spare key in 9d is the way ([record 0002](../decisions/0002-where-a-key-lives.md)).

## Day-to-day card

A day-to-day card carries a person’s own subkeys and passkeys. Signing and authentication keys are born on each card; the decryption key is made in software, so a lost card does not lose the mail it decrypted ([record 0008](../decisions/0008-a-persons-own-key.md)).

![A day-to-day card with three bands. The OpenPGP band holds three keys: signing and authentication, born on the card, and decryption, made on the computer and loaded onto the card. The FIDO2 band holds a passkey. The PIV band stays empty.](../figures/day-to-day-card.svg)

One day-to-day card holds one set of OpenPGP subkeys and your passkeys, and nothing in PIV. A second card gets its own set.

## Server card

A server card stays plugged into a server of a requester system, such as [sluis](https://sluis.id/), and signs for its services. ritueel lists it and only ever reads it ([record 0003](../decisions/0003-root-cards.md)).

![A server with its card plugged in, and an arrow to the services it signs for. Beside it, the 24 PIV slots of the card as a grid. Ten slots are held, each named by its purpose in the plan of sluis; the slot of the X.509 intermediate stands out. The other fourteen slots are dashed. A tag says that ritueel only reads this card.](../figures/server-card.svg)

The slots follow the requester’s own plan, here sluis’s; another requester’s plan will differ. The root signs the intermediate key in 9c; the rest are the requester’s own keys. Source: [sluis key registry](https://sluis.id/reference/keys/#board-slot-plan), its own heading “Board slot plan”, read 2026-11-11.
