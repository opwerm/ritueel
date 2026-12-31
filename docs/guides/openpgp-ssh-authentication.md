# Log in with SSH and a key on a card

At the end, you log in to a server with a key that stays on your card. This guide is for a person who already has an OpenPGP authentication subkey on a card, such as a YubiKey. A *subkey* is a daily key that your main GPG key vouches for ([OpenPGP](../learn/chain-openpgp.md)). The steps are for Linux and other Unix systems. Every step works today, without ritueel.

## Before you start

You need:

- the card with your authentication subkey, and its PIN;
- GnuPG, with your public key imported, and OpenSSH;
- a server where you can log in today in another way.

Keep that other way open until the new login works.

**No subkey on a card yet?** Yubico explains [how to put OpenPGP keys on a YubiKey](https://support.yubico.com/s/article/Using-Your-YubiKey-with-OpenPGP). Put only subkeys on the card you carry, and keep the main key offline. GnuPG calls it the primary key. First make an offline backup, because the move takes the key off your computer. If GnuPG asks to move the primary key, answer no, even if a guide says yes. ritueel can make the subkeys on a day-to-day card too, tried with test keys only: [main keys on cards](main-keys-on-cards.md) (on GitHub).

## Steps

An SSH *agent* is a program that signs logins for SSH. GnuPG has one, and it can use the card.

1. Show the card, and copy the fingerprint after "Authentication key" without the spaces.

   ```
   gpg --card-status
   ```

2. Turn on the SSH support of the agent. Add this line to the file `~/.gnupg/gpg-agent.conf`.

   ```
   enable-ssh-support
   ```

3. Stop the running agent, so that it reads the file again when it starts.

   ```
   gpgconf --kill gpg-agent
   ```

4. Tell GnuPG your terminal, and tell SSH where the agent is. Add these lines to the startup file of your shell, then open a new terminal.

   ```
   export GPG_TTY=$(tty)
   export SSH_AUTH_SOCK=$(gpgconf --list-dirs agent-ssh-socket)
   ```

5. Start the agent. SSH cannot start it by itself.

   ```
   gpg-connect-agent /bye
   ```

6. List the keys that SSH can use. One line must be the key on your card.

   ```
   ssh-add -L
   ```

7. Print the public key in the form that SSH uses. Keep the quotes and the exclamation mark, which selects exactly this key.

   ```
   gpg --export-ssh-key '<subkey fingerprint>!'
   ```

8. On the server, add the printed line to the file `~/.ssh/authorized_keys` of your account.

9. Log in. The agent asks for the PIN, and the card may ask for a touch.

   ```
   ssh you@server.example.com
   ```

## Check that it worked

Log in again and let SSH say what it does:

```
ssh -v you@server.example.com
```

- The messages show that the server accepted the key from your card.
- Unplug the card and try again. The login with this key must fail.

When both are true, set up a second way in, such as a key on a second card, and test it. Only then remove the old key from the server. With one card alone, a loss locks you out.

## If something goes wrong

- **The list of keys is empty.** Plug in the card, run the first step again, and repeat the list. If it stays empty, another program may hold the card. Close that program.
- **The PIN question opens in another terminal, or not at all.** Tell the agent which terminal you use now:

  ```
  gpg-connect-agent updatestartuptty /bye
  ```

- **SSH uses another agent.** Print the address that SSH uses, and compare it with step 4:

  ```
  echo "$SSH_AUTH_SOCK"
  ```

- **The PIN is blocked.** Three wrong tries block it. Do not guess. The Admin PIN of the card unblocks it. When ritueel set that PIN, [open its sealed file by hand](../reference/cards.md#open-a-sealed-file-by-hand).
- **The card is lost or stolen.** Remove its public key from every server first. Then [revoke](../learn/revoke.md) the subkey. The list of keys on a server does not read an OpenPGP revocation.

For a team with many servers, a list of keys on each server is the wrong shape. Read [how SSH decides who may log in](../learn/chain-ssh.md).

## Sources

Read on 2026-12-25. The commands were checked against these pages and not run.

- GnuPG: [the agent and SSH](https://www.gnupg.org/documentation/manuals/gnupg/Agent-Options.html), [starting the agent](https://www.gnupg.org/documentation/manuals/gnupg/Invoking-GPG_002dAGENT.html), [gpgconf](https://www.gnupg.org/documentation/manuals/gnupg/Invoking-gpgconf.html), [exporting an SSH key](https://www.gnupg.org/documentation/manuals/gnupg/Operational-GPG-Commands.html), [moving a key to a card](https://www.gnupg.org/documentation/manuals/gnupg/OpenPGP-Key-Management.html).
- OpenSSH: [ssh](https://man.openbsd.org/ssh), [ssh-add](https://man.openbsd.org/ssh-add), [ssh_config](https://man.openbsd.org/ssh_config).
- Yubico: [the output of the card and the PIN tries](https://developers.yubico.com/PGP/Card_edit.html). The article on putting keys on a YubiKey answered on 2026-12-25; its steps were not repeated.

Checked against the repository: 2026-12-25.
