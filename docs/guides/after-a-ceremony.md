---
title: After a ceremony
description: 'What ritueel prints after a ceremony and what to do with it: keyservers, a code host, a trust-manager Bundle, sshd and a machine trust store.'
sidebar:
  order: 8
---

*Partly built. ritueel prints a list of next steps after an adoption of a person's own key, after a later ceremony that changes that key, and after a revocation of a main key. `ritueel keys publish` is built <span data-until="next-release">(not in 0.2.0)</span>, and no real server was asked with it yet. Everything else on this page is not built. The command words are decided, and the flag, form and list names marked proposed are not ([record 0011](../decisions/0011-publishing-and-what-to-do-after-a-ceremony.md)). The commands of other tools below are for you to run by hand; ritueel runs none of them and holds no token. Use example names; the snippets are not tested.*

The rule is short: ritueel changes only your bundle. The one thing it may send out is your public OpenPGP key, to two known keyservers or to your own list. For everything else it prints what to do. This page is that "what to do", one section for each place a ceremony's result goes.

## What ritueel prints

After an adoption of a person's own key that completed, `apply` prints a block `next steps:` on standard error, with the other summary lines ([record 0011](../decisions/0011-publishing-and-what-to-do-after-a-ceremony.md), rule 6). It is not printed after a stop, a refusal or `--plan-only`. With `--output json` the object has the member `next_steps`, the codes of the same steps in the same order (`import-certificate`, `copy-key-directory`, `check-each-copy`, `keep-original`, `commit-bundle`, `run-status`, `publish-optional`). The steps are:

1. **Import the public certificate** into your own OpenPGP program. It names the armoured file in the bundle: the trust set folder, the fingerprint and `.asc`.
2. **Keep the key directory safe:** make two copies of it, in different places.
3. **Check each copy:** `ritueel check restore --key-dir <the copy> --expect-last DIGEST --accept-not-run 3 --dir <the bundle>`, with the real digest of the newest ceremony record in place of `DIGEST`. The 3 is accepted because the check of signed commits is not built yet ([the check](/reference/drill/#the-restore-check)). Write this digest down apart from the bundle (a password manager or paper), not in the bundle's repository. It is the end of the history now and changes with each later ceremony; use the newest one.
4. **Keep the original key** in your own OpenPGP program until a copy has passed the restore check.
5. **Copy the bundle** to another disk or stick now; commit it when you are at a computer with git, in your own repository.
6. **Run `ritueel status`.** It shows when the key ends and when a copy was last checked.
7. **Publishing is optional.** `ritueel keys publish` does it ([below](#your-public-openpgp-key-to-the-keyservers)), or you upload the certificate file by hand.
After a later ceremony that adds subkeys to that key ([adding a subkey](/reference/personal-openpgp/#adding-a-subkey-made-elsewhere)) the block is shorter, because the key directory did not change and its copies need no new check. The codes are `import-certificate`, `keep-digest`, `commit-bundle`, `run-status` and `publish-optional`:

1. **Import the new public certificate** into your own OpenPGP program, on each machine that signs.
2. **Keep the new digest:** write down the digest of the newest ceremony record apart from the bundle, in place of the one before it.
3. **Copy the bundle** to another disk or stick now; commit it when you are at a computer with git, in your own repository.
4. **Run `ritueel status`.** It shows the key, its subkeys and when they end.
5. **Publishing is optional,** with `ritueel keys publish` or by hand. A program that verifies what the new subkey signs needs the new certificate.

A revocation of a main key prints its own steps: what to publish and what to make again. After other ceremonies a list of next steps is proposed: each line says what changed, who needs it and how, and its name, NEXT STEPS, is proposed.

## Your public OpenPGP key to the keyservers

This is the one step ritueel does itself, and it is a separate command run after a ceremony, never inside one: the offline system has no network. The command is `ritueel keys publish` ([all forms, states and exit codes](/reference/cli/#publish)). It runs as a separate process that never opens a card and never reads a token, and it is left out of a build with the tag `offline`.

1. **Look first:** `ritueel keys publish --look`. It says for each server what it has: the newest copy, an older copy with what is missing, no copy, or no answer. Nothing is sent.
2. **Decide which servers suit you.** keys.openpgp.org and keyserver.ubuntu.com are built in ([record 0014](../decisions/0014-ritueel-knows-two-keyservers.md)). `--add-server` and `--take-off` change your own list for this computer, and `--leave-out SERVER` skips a server in one run.
3. **Send:** `ritueel keys publish`. It looks again, and shows every server, each key with its fingerprint, and every name and address in it. What is sent can never be taken back. Type `yes` to send to all of them.
4. **Read the result.** ritueel reads the key back from each server and says what it has now. When every server has the newest copy already, it says that there is nothing to send.
5. **Click the link in the mail** of keys.openpgp.org. Until then others find your key there by its fingerprint only. `ritueel keys publish --new-mail` asks for a new mail.

What ritueel cannot do:

- **keys.openpgp.org** shows an address only after the owner of the address clicks a link in a mail. ritueel cannot click it.
- **A key cannot be withdrawn** from the older kind of server (HKP). A user ID you published stays.
- **Two primaries with one release address** collide on keys.openpgp.org, which keeps one key for each address. ritueel sends every primary there, and asks for mails for the active one only.
- **A revocation** goes to a second kind of server too, because a revoked primary has no user IDs on keys.openpgp.org and plain `gpg` ignores that kind of revocation: `ritueel keys publish --revocation FILE` (proposed), after a stricter confirmation (sixteen characters), and never from a scheduler. See [Revoke a key](/guides/revoke-a-key/).
- **Refused:** sending a test key, and sending while a ceremony of the bundle is not settled.

**Older copies.** An old key was often sent to servers that nobody remembers. `ritueel keys publish --older SERVER` looks at a server you name, on your list or not, and shows the day-to-day keys in the copies it finds. Each server sees which key you look for. ritueel ends no key that it finds.

Not tested: any of this on a real server; whether keys.openpgp.org accepts a certify-only primary with its subkeys, and whether a later update needs no new click in the mail. The first real upload is one throwaway key, by hand ([issue #18](https://github.com/truvity/ritueel/issues/18)).

## A code host

For GitHub and GitLab (Codeberg is not checked, see below) ritueel is meant to print text and do nothing else: the path of the public key file, the link where the key is added, and the command of the host's own tool. It is meant to hold no token and not to call the tool. The next steps that `apply` prints today do not name a link or a command of a host.

For GitHub, `ritueel keys publish --github NAME` reads the public list of keys of that name, compares it with your key and says what to do by hand. It never signs in. It cannot see whose account the name is.

- the file: `ritueel keys publish --save FILE` writes the armoured public key;
- the link: [github.com/settings/gpg/new](https://github.com/settings/gpg/new);
- the command: `gh gpg-key add FILE`;
- undo: `gh gpg-key delete KEY-ID`. Deleting needs the wide `admin:gpg_key` scope, which the default token of `gh` lacks. Not run; the scope hint of this command was not checked.

For GitLab: avatar, Edit profile, Access, GPG keys, Add new key, paste the contents of the file. A key cannot be edited there: delete it and add it again.

Codeberg: not checked. The web steps were not read. The host's API documents a signed token when no email of the key is verified on the account; read the host's page before relying on it.

The host has no update call. To replace a key, delete the old key and add the new one again; between the two, new commits show as unverified. When a key is revoked, GitLab marks the past commits signed by it as unverified; GitHub does not re-verify old commits ([sign git commits](openpgp-sign-git.md#check-that-it-worked)). Read on 2026-11-11 in the hosts' documentation; no login was made.

## A trust-manager Bundle with the roots inline

If a cluster runs trust-manager, a `Bundle` can carry your roots inline. The CA bundle is public, so the file is safe to commit. Use the root-only CA bundle, `ca-bundle.pem`, from the newest trust set of the bundle, never a chain.

```yaml
apiVersion: trust.cert-manager.io/v1alpha1
kind: Bundle
metadata:
  name: acme-roots
spec:
  sources:
    - inLine: |
        -----BEGIN CERTIFICATE-----
        (placeholder: the PEM text of every certificate in the CA bundle)
        -----END CERTIFICATE-----
  target:
    configMap:
      key: ca.crt
```

Undo: delete the Bundle (`kubectl delete bundle acme-roots`) once the new root keys are in somewhere else; not run. During an overlap both root keys stay in. Add the new root key first; remove the old one only after the leaf certificates have moved to the new chain ([Rotate a key](/guides/rotate-a-key/)). Not tested: trust-manager with the comment line at the top of ritueel's file.

## sshd

The SSH CA key list has a file made for sshd, `ssh-user-ca-keys.pub` ([the format](/reference/ssh-ca-key-list/#the-file-for-sshd)). Copy it to the server and tell sshd:

```text
# /etc/ssh/sshd_config
TrustedUserCAKeys /etc/ssh/ssh-user-ca-keys.pub
```

Reload sshd (send it `SIGHUP`, or use the service manager's reload). Undo: remove the `TrustedUserCAKeys` line and the file, then reload; not run. Host certificates need a line in each client's `known_hosts`. ritueel does not know your host names, so it prints the line with a placeholder (which keys hosts and people use under the CA: [SSH host and client keys](/guides/ssh-host-and-client-keys/)):

```text
@cert-authority *.example.com ecdsa-sha2-nistp384 AAAA...placeholder-for-the-host-CA-key
```

## Certificates for clusters come from the issuing system

Where a system such as sluis issues every day, cert-manager in the company's clusters gets its certificates from it, and that stays the recommended way. cert-manager or OpenBao may also hold an intermediate of its own ([record 0024](../decisions/0024-ritueel-also-signs-a-plain-request.md), rule 13): see [Sign an intermediate](/guides/sign-an-intermediate/). <span data-until="next-release">Not in 0.2.0.</span> What a team may choose for those certificates: [Leaf keys under your intermediate](/guides/leaf-keys/) and, for a database, [PostgreSQL with CloudNativePG](/guides/postgresql-with-cloudnativepg/).

Some other programs send bare requests, without a proof and without the limits that the hand-off contract demands. ritueel refuses such a request, unless you allow it for that one service and set its limits yourself ([a plain request](/reference/hand-off-contract/#plain-requests), [record 0024](../decisions/0024-ritueel-also-signs-a-plain-request.md)). This is proven with test keys only. <span data-until="next-release">Not in 0.2.0.</span>

## The trust store of one machine

This section is proposed, not decided. For one computer ritueel writes one certificate file per active root key and prints the add and undo commands for that system. It never runs them, and never runs with administrator rights. It refuses a test root, a retired root key, an expired root list and a root list with a lower sequence than this machine has seen, except by the way back ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 53) (proposed). The commands below are examples with example names; the Debian and Ubuntu commands follow the [manual page of `update-ca-certificates`](https://manpages.debian.org/trixie/ca-certificates/update-ca-certificates.8.en.html), and the macOS commands were read on 2026-11-11 from a mirror of the `security(1)` man page (keith.github.io/xcode-man-pages/security.1.html) and not run. The macOS undo removes the trust setting and may leave the certificate in the keychain; it was not run.

**Debian and Ubuntu.** One certificate in each file.

```text
sudo cp acme-root-A.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates
```

Undo:

```text
sudo rm /usr/local/share/ca-certificates/acme-root-A.crt
sudo update-ca-certificates --fresh
```

**macOS.**

```text
sudo security add-trusted-cert -d -r trustRoot -p ssl -k /Library/Keychains/System.keychain acme-root-A.crt
```

Undo:

```text
sudo security remove-trusted-cert -d acme-root-A.crt
```

Read these warnings first:

- **The root becomes trusted for every site,** with no name limits.
- **Compare the key pin** that ritueel prints with a value kept outside the bundle. The bundle cannot vouch for itself.
- **Never install a root whose key is a software file on this computer.** Whoever reads the file can intercept secure requests from the machine.
- **Never install a test root or a retired root key.**
- **Chrome and Firefox on Linux do not read the system store.** They need separate steps (read from the makers' pages on 2026-11-11, not run).
- **No store reads the root key's revocation list.** To stop trusting a revoked root key, remove its file with the undo command above.

## Is the world up to date?

The question means reading a public copy and comparing it with the bundle. There are three reads (proposed):

1. **What the keyservers have:** `ritueel keys publish --look`, and the read-back after a send. This one is built; it prints the source and the facts, and not yet the time.
2. **The chain a live service presents:** `ritueel check tls HOST:PORT` says which intermediate and root the service shows. Whether Go exposes the whole presented chain is not researched.
3. **A root list fetched from a web address,** saved to a file and checked with `ritueel verify root-list` (it reads files; a form on standard input is not decided). Hosts check themselves this way, with the signed, numbered root list; ritueel asks no server about its bundle.

Every result prints the time, the source and the facts, and claims no more than this: "On TIME, source X served a copy with these facts. This is not proof that the key is not revoked or that other copies are the same." It never says "safe".

## Not covered

For a web site, a JSON Web Key Set and the key file of your own software, ritueel gives only the content and the links: the public key, and where to take it from. A JSON Web Key Set belongs to the system that signs tokens; ritueel makes none.
