# Sign a release with a key on a card

At the end, your release has a checksum file, a signature and a public key, and a user can check them. This guide is for a person or a small project that signs releases by hand. It starts from an OpenPGP signing subkey that is already on a card, such as a YubiKey. A *subkey* is a daily key that your primary key vouches for ([OpenPGP](../learn/chain-openpgp.md)). Every step works today, without ritueel.

## Before you start

You need:

- the card with your signing subkey, and its PIN;
- GnuPG, with your public key imported;
- the finished release files in one directory;
- a website of your project that is served over HTTPS;
- the program sqv, a small signature checker from the Sequoia project.

**No subkey on a card yet?** Yubico explains [how to put OpenPGP keys on a YubiKey](https://support.yubico.com/s/article/Using-Your-YubiKey-with-OpenPGP). Put only subkeys on the card you carry, and keep the primary key offline. First make an offline backup, because the move takes the key off your computer. If GnuPG asks to move the primary key, answer no, even if a guide says yes. [`ritueel keys make software`](../reference/cli.md#ritueel-keys-make-software) makes the main keys and a signing subkey on a card, with test keys on test cards only. It is tested on simulated cards only.

**A release workflow with no person there?** The same command, and `ritueel app`, can also make the signing key in [AWS KMS](../reference/bundle.md#a-signing-key-in-aws-kms), and your published root card signs for it with one touch. You need an AWS account with three roles. The workflow then signs with [`ritueel sign release`](../reference/cli.md#sign-a-release), not with the steps below. This takes test keys only, and it was never run against the real AWS KMS.

## Steps

1. Show the card, and copy the fingerprint after "Signature key" without the spaces.

   ```
   gpg --card-status
   ```

2. Write the checksums of the release files. This example takes every archive in the directory.

   ```
   sha256sum *.tar.gz > SHA256SUMS
   ```

3. Sign the checksum file. One signature then covers every file in the list. Keep the quotes and the exclamation mark, which selects exactly this key.

   ```
   gpg --armor --local-user '<subkey fingerprint>!' --detach-sign SHA256SUMS
   ```

   The result is a new file, `SHA256SUMS.asc`. The release files do not change.

4. Write the public key to a file. Name the primary key here, so that the file holds the subkeys too.

   ```
   gpg --output release-key.pgp --export <primary key fingerprint>
   ```

5. Publish the release files, the checksum file, the signature and the public key.

6. Publish the full fingerprint of the primary key in a second place, such as your website. An attacker who changes the download page must then change both places.

7. Tell your users how to check a download. Give them the commands of the next section.

## Check that it worked

Download the release into an empty directory on another computer, as a user would. First compare the fingerprint of the key file with the one on your website:

```
gpg --show-keys release-key.pgp
```

Then check the signature:

```
sqv --keyring release-key.pgp --signature-file SHA256SUMS.asc SHA256SUMS
```

Then check the files:

```
sha256sum --check --ignore-missing SHA256SUMS
```

- The program sqv ends without an error, and each file is reported as OK.
- Change one byte of a file and check again. The check must fail.

**A user has only GnuPG?** The exit status alone is not enough, because GnuPG also reports a good signature for a revoked key. First import the key whose fingerprint you compared:

```
gpg --import release-key.pgp
```

Then ask for the status lines:

```
gpg --status-fd 1 --verify SHA256SUMS.asc SHA256SUMS
```

Accept the file only if there is a line with GOODSIG, and a line with VALIDSIG that ends with your primary fingerprint. A line with REVKEYSIG or EXPKEYSIG means a revoked or an expired key.

## If something goes wrong

- **The program sqv does not know the option for the signature file.** An older version takes the signature first and the data second, without the option.
- **The check of the signature fails.** The checksum file may have changed after you signed it. Make it first, and sign it last.
- **GnuPG uses another key.** The exclamation mark or the quotes are missing.
- **The card is lost or stolen.** [Revoke](../learn/revoke.md) the subkey and publish the new public key in every place that has the old one. A user who keeps the old file does not see the revocation.

## Sources

Read on 2026-12-25, unless a line says otherwise. The commands were checked against these pages and not run.

- GnuPG: [commands](https://www.gnupg.org/documentation/manuals/gnupg/Operational-GPG-Commands.html), [the exclamation mark](https://www.gnupg.org/documentation/manuals/gnupg/Specify-a-User-ID.html), [the signing key](https://www.gnupg.org/documentation/manuals/gnupg/GPG-Key-related-Options.html), [moving a key to a card](https://www.gnupg.org/documentation/manuals/gnupg/OpenPGP-Key-Management.html), [the status lines](https://github.com/gpg/gnupg/blob/master/doc/DETAILS).
- Debian manual pages: [sqv](https://manpages.debian.org/trixie/sqv/sqv.1.en.html) 1.3.0, [an older sqv](https://manpages.debian.org/bookworm/sqv/sqv.1.en.html), [sha256sum](https://manpages.debian.org/trixie/coreutils/sha256sum.1.en.html) 9.7.
- GnuPG and a revoked key: measured 2026-11-01 with GnuPG 2.4.8 ([the note](../research/openpgp-verifier-matrix-2026-11.md)).
- Yubico: [the output of the card](https://developers.yubico.com/PGP/Card_edit.html). The article on putting keys on a YubiKey answered on 2026-12-25; its steps were not repeated.

Checked against the repository: 2026-12-25.
