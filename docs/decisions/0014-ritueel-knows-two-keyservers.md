# 0014 — ritueel knows two keyservers, and a person confirms every send

**Status:** Accepted; amended by 0021
**Date:** 2026-12-24

## Decision

1. ritueel has a built-in list of keyservers: keys.openpgp.org and keyserver.ubuntu.com. It sends to no server outside the list that applies.
2. A `keyservers` block in `ritueel.yaml` replaces the built-in list as a whole. An empty block means that nothing is sent.
3. Nothing is sent by itself. The publish command names each server and shows what it will send, and a person types the confirmation for each server ([record 0011](0011-publishing-and-what-to-do-after-a-ceremony.md), rule 5).
4. A change of the built-in list needs a decision record and a line in the changelog.

## Why

A person who has just made a key should not have to find out which keyservers exist. The danger is a first run that sends a key to a place nobody chose; rule 3 meets it, because the name of the server is part of what the person types.

## What it costs

- The project answers for two names: when a server closes or changes its rules, a release must follow.
- What is sent cannot be withdrawn. keyserver.ubuntu.com deletes no user ID, and keys.openpgp.org shows an address only after a click in a mail, so a key can be there without its addresses.

## Roads not taken

- **No built-in list.** Nothing to maintain, but every person has to choose servers before the first send.
- **keys.openpgp.org alone.** It asks for a confirmation by mail before it shows an address, but fewer people would find the key.
- **A built-in list that is added to the person's own.** A server could not be switched off.
- **Sending to the built-in servers without a typed confirmation.** Quicker, but a published user ID cannot be withdrawn.

## Not yet proven or only proposed

- **Not yet proven.** How keys.openpgp.org treats a certify-only primary with its subkeys; one upload of a throwaway key by hand answers it before the first real send ([#18](https://github.com/truvity/ritueel/issues/18)).
- **Proposed.** The name of the block and of its members ([#18](https://github.com/truvity/ritueel/issues/18)).
