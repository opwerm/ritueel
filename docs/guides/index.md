# Guides

One guide takes one task from start to end. They stand in the order of a key's life. ritueel 0.2.0 is an unsigned pre-release for Linux. An entry marked **Not built** does not work yet.<span data-until="next-release"> Most guides here describe the next version. Each marks what 0.2.0 does not have.</span>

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
- [Practise first](practise.md): with test keys and spare cards.

## Make

- [Make your GPG key](make-a-gpg-key.md): on two cards. From a key that you already have, or with none. For 0.2.0, read [the steps of that version](main-keys-on-cards.md) on GitHub.
- [Make a certificate root](make-a-certificate-root.md): on two cards, with test keys. For 0.2.0, read [a company root on two cards](company-root-on-two-cards.md) on GitHub.
- A GPG key for your software: **Built in part**, its two main keys, on simulated cards only<span data-until="next-release">; not in 0.2.0</span>. It has no guide yet.
- [Sign an intermediate](sign-an-intermediate.md): for a service, under your certificate root.

## Afterwards

- [Publish your public key](publish-your-key.md): so that others can find it.
- [A recovery pair for backups](make-a-recovery-pair.md): make the pair that your backups are closed to. A locked file.

## Use your keys

These three work without ritueel.

- [Sign git commits and tags](openpgp-sign-git.md): with a key on a card.
- [Log in with SSH and a key on a card](openpgp-ssh-authentication.md): through gpg-agent.
- [Sign a release with a key on a card](openpgp-sign-releases.md): and tell your users how to check it.

## Every year

- [Renew for a year](renew.md): your GPG key or your certificate root. For 0.2.0, read [the yearly renewal](re-sign-yearly.md) on GitHub. For a certificate root, [renew each year](company-root-on-two-cards.md#renew-each-year) on GitHub.

## When something changes

- [Add a day-to-day card](add-a-card.md): one more card with its own keys.
- [A card is lost or stolen](a-lost-card.md): end its keys and go on. For 0.2.0, read [the lost root card](lost-root-card.md) on GitHub.
- [Replace a key](replace-a-key.md): much of it is not in this version.
- [End a key](end-a-key.md): much of it is not in this version.

The longer guides are read [in the repository](.).
