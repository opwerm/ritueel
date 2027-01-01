# 0036 — One root card may sign every year, and the other one is the spare

**Status:** Accepted
**Date:** 2027-01-01

## Decision

1. The holder may name one root key of a company's bundle as the one that signs. With no name, the cards alternate by year, as [record 0007](0007-changing-and-losing-a-root.md), rule 16, says. This amends that rule.
2. The name stands in `ritueel.yaml`. ritueel then plans every renewal and every new intermediate with that key, asks for no reason, and writes into the record that the setting chose it.
3. The other root key is the spare. It signs no intermediate while the named key is active. It renews only what is its own: its certificate, and its revocation list if it has one. ritueel says when the first of these is due, and plans it alone.
4. A person may still name the other card for one ceremony, with a reason that is recorded. ritueel says first which intermediates then hold certificates of both root keys, and until when.
5. When the key of a service is stolen, the holder ends the root key that signed it as "compromised", takes the service out of the wanted files, and the spare signs the other services again over their same keys. This is a second answer beside [record 0007](0007-changing-and-losing-a-root.md), rule 14, for programs that read no revocation list.
6. That answer holds only when no unexpired certificate of the stolen key comes from the spare. `status` names each service that holds unexpired certificates of two root keys, also after the setting is made.
7. When the named key has ended, the spare signs. `status` asks the holder to add a new second root key and to name the key that signs from then on.

## Why

- Most programs of a home or a small company read no revocation list. They stop trusting a stolen intermediate only when its root leaves their trust file.
- When the cards alternate, a stolen intermediate of an earlier year can hold a certificate of each root key. Ending one root key then does not end the trust. A test shows it.
- One root key that signs everything makes the answer whole: one root leaves, and the other signs the rest again.

## What it costs

- The card of the spare is not proved by a yearly ceremony. The check of the cards every six months ([record 0007](0007-changing-and-losing-a-root.md), rule 26) and its own renewal are its only proof of life.
- After a theft the bundle has one root key until a new second one is added.
- A program that still has the old trust file keeps accepting the stolen intermediate. The answer is as fast as the new file reaches every program.
- Every service that stays needs its new intermediate certificate.
- In a bundle that alternated before, the answer is whole only when the last certificate of the spare has ended, at most 13 months later.
- It is no answer for a root with one key in a cloud key service.

## Roads not taken

- **Alternate, and type the other card with a reason at each ceremony.** It works today, but one forgotten time opens the gap again.
- **One card signs for everybody, with no choice.** Simpler, but who reads revocation lists loses the yearly proof that both cards work.
- **A revocation list for each root, read by every program.** Many programs cannot read one, and a list past its date makes those that do refuse every certificate.

## Not yet proven or only proposed

- **Not yet proven.** The answer to a theft ran with simulated cards only ([#5](https://github.com/opwerm/ritueel/issues/5)).
- **Proposed.** The name of the member in `ritueel.yaml` ([#5](https://github.com/opwerm/ritueel/issues/5)).
