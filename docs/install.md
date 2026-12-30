# Install ritueel

**ritueel runs on Linux only**, on amd64 (Intel and AMD) and on arm64. The newest version, 0.2.0, is an **unsigned pre-release** that nobody outside the project has reviewed. It is a command-line program. The app is not built.

## Download

For amd64:

```sh
curl -fLO https://github.com/opwerm/ritueel/releases/download/v0.2.0/ritueel_0.2.0_linux_amd64.tar.gz
curl -fLO https://github.com/opwerm/ritueel/releases/download/v0.2.0/SHA256SUMS
```

For arm64, write `arm64` in place of `amd64` in the first line. The same files are on the [page of the release](https://github.com/opwerm/ritueel/releases/tag/v0.2.0).

## Check the download

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

It prints `ritueel_0.2.0_linux_amd64.tar.gz: OK`. This says that the file arrived whole. It does not say who made it, because **nothing is signed**. `SHA256SUMS` comes from the same place as the file.

Compare the digest with the one below too, and write it down. A later download of the same version must have the same digest.

| File | SHA-256 |
|---|---|
| amd64 | `1c3743758dc31593bfba930a78735892f3d197ce6d81e234aa36e78016ad485f` |
| arm64 | `6ed2ec294669bc41515ef0a6df60f66320a08424a944768fe4c3bc114fff3fc2` |

## Start it the first time

1. Unpack the archive and ask for the version.

   ```sh
   tar -xzf ritueel_0.2.0_linux_amd64.tar.gz
   ./ritueel version
   ```

   It prints `ritueel v0.2.0` and the commit it was built from.

2. Put the program where your shell finds it. `~/.local/bin` must be in your `PATH`.

   ```sh
   mkdir -p ~/.local/bin
   install -m 0755 ritueel ~/.local/bin/
   ```

3. Look at the commands.

   ```sh
   ritueel --help
   ```

4. Try it with no card. This makes a folder with starter files. It makes no key and touches no card.

   ```sh
   ritueel new --template personal ./my-bundle
   ritueel status --dir ./my-bundle
   ```

## Which computer to use

- **Your own Linux computer** is where the work with root cards is built. It is proven with test keys only.
- **A key in a file can be copied.** Use it on a computer that is offline and started from a system made for this. ritueel does not check where it runs. A ready-made system on a stick is not built.
- **Swap.** A command that opens a key keeps its memory out of swap, or it refuses to run. Switch swap off, or let the program lock its memory without limit.
- **Some small systems.** 0.2.0 does not write to a card on a Linux kernel built without `madvise`, such as AirgapOS. This is fixed in the code and is not released.
- **Cards.** ritueel talks to a card over USB itself. Your user needs the right to open the device, which a udev rule of your system gives. If ritueel says that the card is held, run `gpgconf --kill scdaemon` and try again.

## What to buy before you start

You need nothing to try the steps above.

- **Cards:** YubiKey 5 series with firmware 5.7.4 or newer. Real cards were [tested](tested.md) with firmware 5.8.0 only. Other makers are not proven.
- **How many:** two root cards for a certificate root or for two main GPG keys, and one day-to-day card for daily signing. A root card holds only the keys of roots.
- **Which cards to buy:** [the longer page](learn/which-keys-to-buy.md), in the repository. Its prices are old, so check them.
- **To prepare a root card** you also need the maker's tool `ykman` ([the guide](guides/prepare-a-root-card.md) on GitHub).

## Then

These guides are not on this site yet. Each link opens the guide as it was for 0.2.0.

- [Main keys on root cards](guides/main-keys-on-cards.md) on GitHub: your GPG key on two root cards and a day-to-day card.
- [A company's root on two cards](guides/company-root-on-two-cards.md) on GitHub: a certificate root.
- [Re-sign every year](guides/re-sign-yearly.md) on GitHub: the renewals. Parts of it are still a plan.
- [A lost root card](guides/lost-root-card.md) on GitHub: built for a person's cards.

What is built and what is not: [Status](/status/).

## Sources

- The files and their digests: the release `v0.2.0`, published on 2026-12-28. Download, check and first start ran on 2026-12-30 on amd64. The arm64 program was not run.
- The commands of 0.2.0: [the changelog](https://github.com/opwerm/ritueel/blob/main/CHANGELOG.md).
- Swap and memory: [protection of secrets](reference/cli.md#protection-of-secrets).

Checked against the repository: 2026-12-30.
