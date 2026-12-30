# 0030 — A real key in a locked file waits for a driver of atoom that locks its key file

**Status:** Accepted
**Date:** 2026-12-30

## Decision

1. A real root key, main key or signing key in a locked file waits for a software driver of [atoom](https://github.com/truvity/atoom) that locks its key file with a passphrase.
2. The home of such a key is that driver, reached through the key port, as for the other key stores ([record 0012](0012-key-stores-come-from-atoom.md), rule 1). This holds for a person, for software and for a company. This amends rule 2 of record 0012.
3. Today's software driver of atoom keeps a key without a passphrase. It holds test roots only.
4. Until ritueel is built with a driver that locks its key file, ritueel shows the locked file as not built for a root key, a main key and a signing key, and makes none there.
5. ritueel's own key file stays for the keys that rule 4 of record 0012 names, such as a GPG key that a person brought along and the encryption subkey made in software. It gets no new caller.

## Why

Proposal: [#258](https://github.com/opwerm/ritueel/issues/258).

One library keeps every key store, so each driver is written and kept once. The code of ritueel's own key file says of itself that it is not to be wired into a new caller.

atoom's software driver adds no passphrase. Its own page says that the folder is the border (version 0.31.0, read on 2026-12-30). A real root there would lie open to whoever can read the folder.

## What it costs

- The locked file, which [record 0019](0019-a-gpg-key-and-a-certificate-root-are-two-ways.md) allows, stays without code, with no date.
- A person who wants a root in a file waits.
- Until then a signing key lives on a card or in the cloud.
- ritueel depends on a release of atoom for this place.

## Roads not taken

- **ritueel's own key file as the home.** It exists and is tested, but ritueel would keep the code of one key store alone.
- **atoom's software driver as it is.** Nothing to wait for, but the key lies in a plain file, and whoever reads the folder has the root.
- **atoom's software driver in a folder that ritueel locks.** The driver stays as it is, but the key lies open on the disk during every ceremony.

## Not yet proven or only proposed

- **Not yet proven.** A software driver of atoom that locks its key file with a passphrase. None exists, and no real key is made in a locked file until one does ([#1](https://github.com/opwerm/ritueel/issues/1)).
