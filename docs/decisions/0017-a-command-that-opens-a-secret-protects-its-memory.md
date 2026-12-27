# 0017 — A command that opens a secret protects its memory first, or does not run

**Status:** Accepted
**Date:** 2026-12-27

## Decision

1. Every command of ritueel starts closed to other programs of the same person: they cannot read its memory, and a crash writes no core file.
2. A command that opens a key or a sealed file, or asks for a PIN or a passphrase, also keeps its memory out of swap. It does this before it reads the first secret and before it touches a card.
3. Memory is out of swap when one of three holds: the memory of the process is locked, the computer has no swap, or the control group of the process cannot swap.
4. When a step fails, the command does not run. It reads no secret, writes nothing and ends with exit code 1.
5. No flag, setting or environment variable switches the protection off.
6. When swap appears during a run that did not lock its memory, the run stops with exit code 70.
7. Each command declares whether it opens a secret, and a test holds the list. A command that opens none, such as `status` and `close`, runs on a computer with swap.
8. The commands of rule 2 run on Linux only.
9. The protection comes from atoom, the library of the key stores ([record 0012](0012-key-stores-come-from-atoom.md)). ritueel does not write its own.

## Why

A secret that reaches swap stays on the disk after the program ends, and nobody sees it there. A person cannot check this during a ceremony, so the program has to. A warning would be read past at the moment when it matters most. A refusal costs one command: switch swap off, or allow the program to lock its memory.

`status` and `close` stay usable, because a person needs them most after a run that went wrong.

## What it costs

- A person with swap has to change something on the computer before the first ceremony.
- A computer with macOS or Windows can read a bundle, but runs no ceremony.
- An administrator of the computer can still read the memory. So can someone who controls its kernel. The offline system is the answer to that, not this record.

## Roads not taken

- **A warning, and then go on.** Nobody is stopped, but the key may be on the disk already when the person reads the line.
- **A flag that allows swap.** It helps on a computer that nobody may change, but it ends up in scripts and stays there.
- **The protection for every command.** One rule for all, but `status` and `close` would refuse on the computer where a person looks for help.
- **Wiping swap after a run.** It needs an administrator, takes long, and a disk may keep the old blocks.

## Not yet proven or only proposed

- **Not yet proven.** A whole ceremony with a real card under this protection. The rehearsals before the first real ceremony answer it ([#44](https://github.com/opwerm/ritueel/issues/44)).
- **Not yet proven.** The stop of rule 6 with real swap. Until now a test plays the loss ([#44](https://github.com/opwerm/ritueel/issues/44)).
