# Sign git commits and tags

At the end, git signs each commit and tag with a key on your card, and GitHub or GitLab shows them as verified. This guide is for a person who already has an OpenPGP signing subkey on a card, such as a YubiKey. A *subkey* is a daily key that your main GPG key vouches for ([OpenPGP](../learn/chain-openpgp.md)). Every step works today, without ritueel.

## Before you start

You need:

- the card with your signing subkey, and its PIN;
- git and GnuPG, with your public key imported into GnuPG;
- an email address that is in your key, in your git settings and verified on your GitHub or GitLab account;
- a scratch repository for the first try.

**No subkey on a card yet?** Yubico explains [how to put OpenPGP keys on a YubiKey](https://support.yubico.com/s/article/Using-Your-YubiKey-with-OpenPGP). Put only subkeys on the card you carry, and keep the main key offline. GnuPG calls it the primary key. First make an offline backup, because the move takes the key off your computer. If GnuPG asks to move the primary key, answer no, even if a guide says yes. ritueel can make the subkeys on a day-to-day card too, tried with test keys only: [main keys on cards](main-keys-on-cards.md) (on GitHub).

## Steps

1. Plug in the card and show what it holds.

   ```
   gpg --card-status
   ```

   The line "Signature key" shows the fingerprint of your signing subkey. Copy it without the spaces.

2. Tell git to use this subkey. Keep the quotes and the exclamation mark, which selects exactly this key.

   ```
   git config --global user.signingkey '<subkey fingerprint>!'
   ```

3. Let git sign every commit.

   ```
   git config --global commit.gpgsign true
   ```

4. Let git sign every tag.

   ```
   git config --global tag.gpgsign true
   ```

5. Make a commit in the scratch repository. GnuPG asks for the PIN, and the card may ask for a touch.

   ```
   git commit --allow-empty -m "Test my signature"
   ```

6. Make a signed tag.

   ```
   git tag -s test-1 -m "Test my signature"
   ```

7. Write your public key to a file. Name the main key here, so that the file holds the subkeys too.

   ```
   gpg --armor --output public-key.asc --export <main key fingerprint>
   ```

8. Add the content of this file to your account.
   - GitHub: "Settings", "SSH and GPG keys", "New GPG key".
   - GitLab: "Edit profile", "Access", "GPG keys", "Add new key".

9. Push the commit and the tag.

## Check that it worked

Check the commit:

```
git verify-commit HEAD
```

Check the tag:

```
git verify-tag test-1
```

- Each command reports a good signature from your key.
- The code host shows "Verified" beside the commit.
- Unplug the card and commit again. It must fail.

The badge is a convenience, not a record of trust. GitHub keeps the result of its first check, even if the key is revoked later. So keep your own list of which key signed in which period.

## If something goes wrong

- **The signature is good on your computer, but the host shows "Unverified".** The email address of the commit must be in your key and verified on your account. The host must also have your current public key.
- **Signing fails and nothing asks for the PIN.** GnuPG does not know your terminal. Add this line to the startup file of your shell, and open a new terminal:

  ```
  export GPG_TTY=$(tty)
  ```

- **Git signs with an SSH key.** An earlier setting chose that format. Remove it:

  ```
  git config --global --unset gpg.format
  ```

- **The card asks for a touch that you did not expect.** Some program wants a signature. Find out which one before you touch.
- **You replaced the subkey.** Export the public key again. GitLab updates the key when you add it again. On GitHub, delete the old entry and add the new one.
- **The card is lost or stolen.** [Revoke](../learn/revoke.md) the subkey and publish the new public key.

## Sources

Read on 2026-12-25, unless a line says otherwise. The commands were checked against these pages and not run.

- Git: [git-config](https://git-scm.com/docs/git-config), [git-commit](https://git-scm.com/docs/git-commit), [git-tag](https://git-scm.com/docs/git-tag), [git-verify-commit](https://git-scm.com/docs/git-verify-commit), [git-verify-tag](https://git-scm.com/docs/git-verify-tag).
- GnuPG: [commands](https://www.gnupg.org/documentation/manuals/gnupg/Operational-GPG-Commands.html), [the exclamation mark](https://www.gnupg.org/documentation/manuals/gnupg/Specify-a-User-ID.html), [moving a key to a card](https://www.gnupg.org/documentation/manuals/gnupg/OpenPGP-Key-Management.html), [the terminal setting](https://www.gnupg.org/documentation/manuals/gnupg/Invoking-GPG_002dAGENT.html).
- GitHub: [verification](https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification), [adding a key](https://docs.github.com/en/authentication/managing-commit-signature-verification/adding-a-gpg-key-to-your-github-account), [the signing key](https://docs.github.com/en/authentication/managing-commit-signature-verification/telling-git-about-your-signing-key). That a key cannot be updated in place: read 2026-11-11.
- GitLab: [signing commits with GPG](https://docs.gitlab.com/user/project/repository/signed_commits/gpg/).
- Yubico: [the output of the card](https://developers.yubico.com/PGP/Card_edit.html). The article on putting keys on a YubiKey answered on 2026-12-25; its steps were not repeated.

Checked against the repository: 2026-12-25.
