# Guides

One guide takes one task from start to end. They stand in the order of a key's life. ritueel 0.2.0 is an unsigned pre-release for Linux. An entry marked **Not built** does not work yet.

| Where a key can live | Cards | Cloud | Locked file |
| --- | --- | --- | --- |
| Main GPG key | Built in part | **Not built** | An old key only |
| Root key of certificates | Built in part | AWS KMS, not tried there<span data-until="next-release">; not in 0.2.0</span> | Tests only |
| Keys below a main key | Built in part | **Not built** | **Not built** |

What is built was tried with test keys. The newest parts were tried on simulated cards only. An old key is a GPG key that you already have.

## Start

- [Install ritueel](../install.md): download it, check it and start it.
- [Before you start](../install.md#before-you-start): how many cards, how long, and what happens to an old key.
- [Try it in your browser](/try/): the app, with made-up cards. Nothing is sent, saved or signed. Type no real PIN.

## Make

- [Your GPG key](main-keys-on-cards.md) on GitHub, for version 0.2.0: **Built in part**, on cards. From a key that you already have, or with none<span data-until="next-release"> (with none: not in 0.2.0, simulated cards only)</span>. A cloud key: not built.
- [A certificate root](company-root-on-two-cards.md) on GitHub, for version 0.2.0: **Built in part**, on two cards with test keys. In AWS KMS it was never run against the real service<span data-until="next-release">, and 0.2.0 has no cloud key</span>.
- A GPG key for your software: **Built in part**, its two main keys, on simulated cards only<span data-until="next-release">; not in 0.2.0</span>. The signing key below them is not built.
- Sign an intermediate for a service: **Built in part**, on simulated cards only<span data-until="next-release">; not in 0.2.0</span>.

## Afterwards

- [A recovery pair for backups](make-a-recovery-pair.md): make the pair that your backups are closed to. A locked file.

## Use your keys

These three work without ritueel.

- [Sign git commits and tags](openpgp-sign-git.md): with a key on a card.
- [Log in with SSH and a key on a card](openpgp-ssh-authentication.md): through gpg-agent.
- [Sign a release with a key on a card](openpgp-sign-releases.md): and tell your users how to check it.

## Every year

- [Renew for a year](re-sign-yearly.md) on GitHub, for version 0.2.0: **Built in part**, on root cards. For a certificate root, read [Renew each year](company-root-on-two-cards.md#renew-each-year) on GitHub.

## When something changes

- [A card or key is lost or stolen](lost-root-card.md) on GitHub, for version 0.2.0: **Built in part**, for a person's cards. A lost root card of a certificate root: its key can be taken off the list, on simulated cards only<span data-until="next-release">, not in 0.2.0</span>.
- Replace a key: **Not built** as a task of its own.

The longer guides are read [in the repository](.).
