# Words

The app, the command line and the guides use the words of the first table. The words of the standards and of the decision records stand beside them.

> **The name.** *ritueel* is Dutch for "ritual" (plural *rituelen*). Pronounced /ri.tyˈʋeːl/ (ri‧tu‧eel), roughly "ree-tü-VAYL", stress on the last syllable. [Hear it](https://commons.wikimedia.org/wiki/File:Nl-ritueel.ogg) · [Wiktionary](https://en.wiktionary.org/wiki/ritueel)

## Words you meet

| Word | What it is | The word of the standards |
|---|---|---|
| **main GPG key** | The key that others know you by. It vouches for your other keys. In short, main key. | OpenPGP primary key |
| **standby** | A second main key on the other root card, ready if you lose the first. | second primary key |
| **day-to-day keys** | The keys for daily work: signing, login and mail. | subkeys |
| **signing key, login key, mail key** | One day-to-day key for each job. | signing, authentication and encryption subkey |
| **root card** | A card that keeps main keys or root keys, and nothing for daily use. | |
| **day-to-day card** | The card that you carry and use. | |
| **certificate root** | The keys that your certificates go back to. | root CA |
| **root key** | One of the two keys of a certificate root. | root CA key |
| **software key** | A GPG key for the releases of a project, with no person's name. | OpenPGP release key |
| **intermediate** | A key of a service that makes certificates, signed by your root. | intermediate CA |
| **request file** | The file in which a service asks your root for a certificate. | certificate signing request |
| **the answer** | The certificate that you take back to the service. | |
| **limits** | The names and uses that an intermediate may sign for. | name constraints |
| **PIN** | The number of a root card. It is not the PIN that you use for websites. | PIV PIN |
| **GPG PIN** | The PIN of a day-to-day card. Letters are allowed. | OpenPGP user PIN |
| **the secret of each card** | The codes that reset a PIN and set up a card. ritueel keeps them locked. | PUK and management key |
| **passphrase** | One long phrase that locks what ritueel keeps on your computer. | |
| **touch** | You touch the card to let it sign. | user presence |
| **plan** | What ritueel will do, shown before it starts. | |
| **say yes** | You agree to a plan that signs, by typing what it asks for. | |
| **owner** | The person or the organisation that a key belongs to. | |
| **folder** | Where ritueel keeps everything about one owner, with no secret in clear. | |
| **renew** | Give the same key a new end date. | re-sign |
| **replace** | Make a new key and end the old one. | rotate |
| **end a key** | Say for good that a key counts no more. | revoke |
| **the file that can end a key** | Made with the key, and kept apart from it. | revocation signature |
| **locked file** | A file that holds a key, closed with a passphrase. | encrypted key file |
| **publish** | Put your public key where others look for it. | |
| **fingerprint** | A long number that names one key. | |

The words of the card layout are on [the cards page](reference/cards.md).

## Words of the records

The decision records and the reference pages use these words, each in one sense only.

| Word | Meaning | In the app |
|---|---|---|
| **root** | What outsiders trust without further proof: an X.509 trust anchor, an OpenPGP identity or an SSH CA. Its keys are A and B. [0001](decisions/0001-what-ritueel-is.md), [0002](decisions/0002-where-a-key-lives.md) | certificate root, main key |
| **delegated key** | A key that a root certifies or binds for daily work. Its name under the root is a **delegation**. [0001](decisions/0001-what-ritueel-is.md) | day-to-day key, intermediate |
| **holder** | The person or small team who keeps a root and runs its ceremonies. [0001](decisions/0001-what-ritueel-is.md) | owner |
| **requester** | A system that holds delegated keys and asks a root to certify them. ritueel is then the **certifier**. [Contract](reference/hand-off-contract.md) | the service |
| **key store** | The kind of place where a key is born and kept. A key's **place** is its one slot, cloud key or file. [0002](decisions/0002-where-a-key-lives.md) | where the key lives |
| **root card** | A card that holds root keys and no daily key. [0003](decisions/0003-root-cards.md) | root card |
| **cloud key** | A key born in a cloud key service, such as AWS KMS, that never leaves it. [0004](decisions/0004-the-cloud-root.md) | in the cloud |
| **bundle** | The directory with everything ritueel knows about one organisation or person, with no private key in clear. [0006](decisions/0006-bundle-history-and-trust-files.md) | folder |
| **wanted** | What a person writes about how things should be, in the **wanted files**. [0006](decisions/0006-bundle-history-and-trust-files.md) | your answers |
| **not applied yet** | What is wanted and not done. One item of it is a **change**. [0005](decisions/0005-a-ceremony-and-where-it-runs.md) | left to do |
| **plan** | What an `apply` will do, written before anything is signed. [0005](decisions/0005-a-ceremony-and-where-it-runs.md) | plan |
| **ceremony** | One act that uses a root key, confirmed by a person. [0005](decisions/0005-a-ceremony-and-where-it-runs.md) | a step that signs |
| **apply** | The command that does a ceremony. [0005](decisions/0005-a-ceremony-and-where-it-runs.md) | say yes |
| **record** | The file that ends a ceremony and names the one before it. [0006](decisions/0006-bundle-history-and-trust-files.md) | what was done |
| **history** | The folder with one folder for each ceremony, never changed. [0006](decisions/0006-bundle-history-and-trust-files.md) | what was done |
| **trust files** | The files that outsiders read to decide whom to trust, in a numbered set. [0006](decisions/0006-bundle-history-and-trust-files.md) | public files |
| **renew** | Extend the same key with a new **certification**: a certificate or a binding, for a period. [0007](decisions/0007-changing-and-losing-a-root.md) | renew |
| **replace** | Make a new key and end the old one, on an event or at the latest after some years. [0002](decisions/0002-where-a-key-lives.md), [0007](decisions/0007-changing-and-losing-a-root.md) | make a new key |
| **break-glass** | For an emergency only. A break-glass SSH CA key is held offline. [0006](decisions/0006-bundle-history-and-trust-files.md) | |
