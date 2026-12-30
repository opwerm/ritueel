# Guides

One guide takes one task from start to end. They stand in the order of a key's life. ritueel 0.2.0 is an unsigned pre-release for Linux. A card marked **Not built** does not work yet.

| Where a key can live | Cards | Cloud | Locked file |
| --- | --- | --- | --- |
| Main key | Built in part | **Not built** | An old key only |
| Root key | Built in part | **Not built** | Tests only |
| Keys below a main key | Built in part | **Not built** | **Not built** |

What is built was tried with test keys. An old key is a GPG key that you already have. Keys below a root key are not built.

## Start

- [Install ritueel](../install.md): download it, check it and start it.
- [Try it in your browser](/try/): the planned app, with made-up cards. Nothing is sent, saved or signed. Type no real PIN.

## Make

- [Your GPG key](main-keys-on-cards.md) on GitHub: **Built in part**, from a key you already have. On cards. A cloud key: not built.
- [A certificate root](company-root-on-two-cards.md) on GitHub: **Built in part**, on two cards with test keys. A cloud key: not built.
- A GPG key for your software: **Not built**.
- Add a service: **Not built**.

## Afterwards

- [A recovery pair for backups](make-a-recovery-pair.md): make the pair that your backups are closed to. A locked file.

## Use your keys

These three work without ritueel.

- [Sign git commits and tags](openpgp-sign-git.md): with a key on a card.
- [Log in with SSH and a key on a card](openpgp-ssh-authentication.md): through gpg-agent.
- [Sign a release with a key on a card](openpgp-sign-releases.md): and tell your users how to check it.

## Every year

- [Renew for a year](re-sign-yearly.md) on GitHub: **Built in part**, on root cards. For a company's root, read [Renew each year](company-root-on-two-cards.md#renew-each-year) on GitHub.

## When something changes

- [A card or key is lost or stolen](lost-root-card.md) on GitHub: **Built in part**, for a person's cards.
- Replace a key: **Not built** as a task of its own.

The longer guides are read [in the repository](.).
