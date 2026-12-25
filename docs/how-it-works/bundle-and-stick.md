# The bundle and the USB stick

*This page is read here, in the repository. It is not a page of the site [ritueel.id](https://ritueel.id/).*

Only [a part is built](../reference/cli.md#built-so-far); the pictures show how ritueel is designed to work.

## The bundle

A bundle holds everything ritueel knows about one organisation or one person: plain files, and never a private key in clear ([the layout](../reference/bundle.md#the-layout)). It does hold the card secrets, but encrypted: a root card's to the keys that open the key file, another card's under a passphrase. You write only the wanted files, such as `ritueel.yaml`. ritueel writes the history and the trust files. A request, from the requester, sits with its answer in `requests/<name>/`.

![The bundle acme, drawn as an open directory with six parts: want, seen, roots, requests, history and trust. Want holds the wanted files, and seen what a check read from each card. Trust holds the numbered trust sets. A tag on each part says its kind. Below it stand a second, closed bundle named personal and a dashed box: key files stay outside the bundle.](../figures/bundle-folder.svg)

A bundle: plain files for one organisation or one person. Key files are never inside. Tags: wanted, you write it; seen, a check read it; history ([glossary](../glossary.md)), written once; request, with its answer.

The bundle's folder names and ceremony file names are decided ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 37).

## The USB stick

A key file can be copied, so it is used only in the offline system, where a stick carries the plan ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md)). A key that cannot be copied may run on your workstation and needs no stick: a cloud root always does, because the offline system has no network; a root on cards may use either.

The stick holds vanilla AirgapOS and one extended partition: the files partition (several versions of ritueel, several bundles and the encrypted key files) and the trace area (no file system; the attempt and the journals while a ceremony runs; the files are made from it at its end). When you prepare a plan online, ritueel refreshes the files partition and the plan records the program's digest, so the run uses the version that made the plan.

![A USB stick in two parts: AirgapOS, unchanged, and one extended partition. The extended partition holds the trace area and the files partition. The trace area is a strip of single sectors with no file system. The files partition has three directories: ritueel, bundles and keys. One arrow runs from a plan in the bundle acme to the ritueel version that made it. One runs from the trace area to the bundles. One runs from the bundles to a workstation and adds the missing files. A badge says that the layout is not yet proven on real hardware.](../figures/usb-stick.svg)

Key files sit beside the bundles, not inside: a key file is the root itself, even though it is encrypted. The way back is a join: it adds the files the bundle lacks.

> **Proposed.** The names inside `trust/<number>/` and `wanted/` ([record 0006](../decisions/0006-bundle-history-and-trust-files.md)), the directory names on the files partition and the plan member for the digest are proposals. Not yet proven: the layout on a real machine and on desktop systems, and that a trace record survives a cut on a real stick.
