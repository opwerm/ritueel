# Glossary

The pages and the records use each word only as it stands here. The last column names the record that decides it.

> **The name.** *ritueel* is Dutch for "ritual" (plural *rituelen*). Pronounced /ri.tyˈʋeːl/ (ri‧tu‧eel), roughly "ree-tü-VAYL", stress on the last syllable. [Hear it](https://commons.wikimedia.org/wiki/File:Nl-ritueel.ogg) · [Wiktionary](https://en.wiktionary.org/wiki/ritueel)

| Word | Meaning | Record |
|---|---|---|
| **root** | What outsiders trust without further proof, of one kind: an X.509 trust anchor, an OpenPGP identity or an SSH CA. It is built from one or more root keys, labelled A, B, then the next letter. The root key of an OpenPGP identity is its primary key. | [0001](decisions/0001-what-ritueel-is.md), [0002](decisions/0002-where-a-key-lives.md) |
| **delegated key** | A key that a root certifies or binds for daily work: an intermediate certificate key, an OpenPGP subkey or an SSH CA key. A **delegation** is its name, declared under the root. | [0001](decisions/0001-what-ritueel-is.md) |
| **holder** | The person or small team who keeps a root and runs its ceremonies. The holder also prepares the cards, the account, the roles and the PINs. | [0001](decisions/0001-what-ritueel-is.md) |
| **requester** | A system that holds delegated keys and asks a root for a certificate or a binding. In that exchange ritueel is the **certifier**. [sluis](https://sluis.id) is designed to be a requester; it issues no certificates yet. | [Contract](reference/hand-off-contract.md) |
| **key store** | The kind of place where a key is born and kept: a key file, a PIV card, an OpenPGP card or a cloud key service. A key's **place** is its one slot, cloud key or file. | [0002](decisions/0002-where-a-key-lives.md) |
| **root card** | A card that holds root keys and no daily key. A root on cards has two, each with a key of its own that was born on it. | [0003](decisions/0003-root-cards.md) |
| **cloud key** | A key that is born in a cloud key service, such as AWS KMS, and never leaves it. Its replica in a second Region is the same key, not a second one. | [0004](decisions/0004-the-cloud-root.md) |
| **bundle** | The directory that holds everything ritueel knows about one organisation or one person. It never holds a private key in clear. A root key is written with the bundle's name, as in `acme/A`. | [0006](decisions/0006-bundle-history-and-trust-files.md) |
| **wanted** | What a person writes about how things should be, in the **wanted files** of the bundle. A ceremony never writes one. | [0006](decisions/0006-bundle-history-and-trust-files.md) |
| **not applied yet** | What is wanted and not done. ritueel works it out each time and never stores it. One item of it is a **change**. | [0005](decisions/0005-a-ceremony-and-where-it-runs.md) |
| **plan** | What an `apply` will do, written before anything is signed. It fixes every byte to sign except new keys, holds public information only, and can be saved and carried to another machine. | [0005](decisions/0005-a-ceremony-and-where-it-runs.md) |
| **ceremony** | One act that uses a root key, confirmed by a person. A yearly ceremony is a practice, not a command. | [0005](decisions/0005-a-ceremony-and-where-it-runs.md) |
| **apply** | The command that does a ceremony. It finds the changes not applied yet, writes the plan and does it once a person confirms. | [0005](decisions/0005-a-ceremony-and-where-it-runs.md) |
| **record** | The file that ends a ceremony; in full, the **ceremony record**. It names the one before it by its digest, so the records form a chain. | [0006](decisions/0006-bundle-history-and-trust-files.md) |
| **history** | The folder with one folder for each ceremony. It is written once and never changed. | [0006](decisions/0006-bundle-history-and-trust-files.md) |
| **trust files** | The files that outsiders read to decide whom to trust: root list, CA bundle, revocation lists (CRLs), SSH CA key list and OpenPGP keyring. They form a numbered set. | [0006](decisions/0006-bundle-history-and-trust-files.md) |
| **renew** | Extend the same key with a new certification; no new key is made. A **certification** is a certificate or a binding that one key makes for another, for a period. | [0007](decisions/0007-changing-and-losing-a-root.md) |
| **replace** | Make a new key and end the old one. It happens on an event, such as a lost card or a suspected theft. The latest date is three years for a key that can be copied, and 15 years for a root key on a card or in the cloud. | [0002](decisions/0002-where-a-key-lives.md), [0007](decisions/0007-changing-and-losing-a-root.md) |
| **break-glass** | For an emergency only, when the daily way fails. A break-glass SSH CA key is a root of the kind SSH CA that is held offline and used only in a ceremony. | [0006](decisions/0006-bundle-history-and-trust-files.md) |

The words of the card layout are on [the cards page](reference/cards.md).
