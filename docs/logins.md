# I protect my own logins.

## The pain

- A stolen password could open my accounts.
- If I lose one device, I could be locked out.

## What to do

- Two YubiKeys guard your 1Password, main mail and Apple or Google accounts. Put a passkey on both.
- 1Password, a password manager that syncs passkeys, holds one for every other site. This is the default.
- Backup: a one-time code (TOTP) in 1Password, where a site has no passkey or asks for a second way in. An account is as strong as its weakest way in.

Why a passkey: it is a key pair made for one site. The site keeps only the public half, so a theft there does not give your key away. The passkey works for its own site only, so a false site cannot use it. The [long answer](learn/how-passkeys-work.md) is in the repository.

## What not to do

- One YubiKey alone: one loss locks you out.
- SMS or mail codes: weak. A password alone: unsafe.
- Do not keep a root key or an OpenPGP primary key in 1Password.

## What ritueel does for you

No ritueel tool is needed for your own logins: ritueel does not make passkeys. This page gives you advice instead.

---

**ritueel: a command-line program for root keys. In test; version 0.2.0 is an unsigned pre-release.**

**[Read how passkeys work](learn/how-passkeys-work.md)**

## Read next

- [How a YubiKey holds keys](learn/how-a-yubikey-holds-keys.md)
- [What is a root?](learn/what-is-a-root.mdx)

[Status of this case](/status/#case-5) · [All cases](/)
