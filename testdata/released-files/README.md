# Files written by released versions

Files that the released versions of ritueel wrote, kept as they were written. The tests do not make them again. A later build must still open each of them and pass `ritueel check history` on each bundle. All data is made up and every key is a throw-away test key: no file here protects anything.

One folder for each release, written by the code of its tag (`v0.1.0`, `v0.2.0`):

| Path | What it is | Opened by |
|---|---|---|
| `keys/A.x509.key.age`, `keys/A.openpgp.key.age` | key files of a passphrase root | `internal/keystore/software` |
| `keys/B.openpgp.key.age` | key file of an adopted key | the same |
| `keys/recovery.age` | file of a recovery pair; its content is a made-up stand-in, so only the age layer is covered | the same |
| `keys/card-secrets.age` | sealed file of the secrets of a card | the same |
| `keys/encryption-key.age` | backup of an encryption key | the same |
| `keys/facts.json` | what the writing release saw in these files | the same |
| `test-only-keys/*.p8` | keys of a test root, as atoom's software driver wrote them | `internal/keystore/atoomsoftware` |
| `bundle/` | the bundle of the first `apply` of that X.509 test root | `internal/cli` |

The passphrase of every `.age` file is `plover quartz-lamp hedgerow tumbles`.

## How they were made

The tree of each tag was taken with `git archive`, and a test that was run once and not kept was added to it. In `internal/keystore/software` it saved the key files through `Open` in `ModePassphrase` and called `SealRecoveryFile`, `SealCardSecrets` and `SealEncryptionKey`. In `internal/cli` it ran `new --test-root`, removed `want/roots/openpgp.yaml`, planned and applied with an empty key folder and the clock `apClock`, and copied the bundle and `test-only-keys`.
