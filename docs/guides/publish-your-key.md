# Publish your public key

## In short

| | |
|---|---|
| You get | Others see which of your keys count now. |
| You need | Your key folder and a network. No card and no PIN. |
| Time | Not measured with a person. |
| Afterwards | Nothing. Publish again after each change. |

Publish after you make keys, renew them, add a card or end a key. What is published cannot be taken back.

## Where is this?

| Where | How |
|---|---|
| In the app | **Not in this version** |
| One command | `ritueel keys publish` <span data-until="next-release">Not in 0.2.0.</span> |
| Try it | [With made-up cards](/try/) |

This guide is for your own GPG key. It is not for a test key: ritueel does not send one. ritueel never signs in anywhere.

<div data-switches></div>

<div data-way="app">

## In the app

**Not in this version.** The program window shows "Publish my public key" with the words "Not built in this window yet." Publish on the command line, or by hand.

[Try it](/try/) shows a "Publish" page with made-up cards. It shows how the page is meant to look. It sends nothing.

</div>

<div data-way="cli">

## With one command <span data-until="next-release">Not in 0.2.0.</span>

No real server was asked with `ritueel keys publish`. It is tried against a test server only.

| Command | What it does |
|---|---|
| `ritueel --dir mykey keys publish --look` | Shows what each server has. |
| `ritueel --dir mykey keys publish` | Shows the difference, asks for one `yes`, sends, reads back. |
| `ritueel --dir mykey keys publish --save FILE` | Writes the public key into a new file. |
| `ritueel --dir mykey keys publish --github NAME` | Compares with GitHub's public list. |

It knows two key servers: `keys.openpgp.org` and `keyserver.ubuntu.com`. A server may mail you. Your click in that mail is yours to do.

Only the word `yes` in small letters sends. The [command reference](../reference/cli.md#publish) has the other forms, such as your own list of servers.

## By hand

This works with 0.2.0 too.

1. **Take the public key.** It is the `.asc` file in the newest folder of `trust/`.

   ```sh
   gpg --import mykey/trust/FOLDER/FINGERPRINT.asc
   gpg --armor --export FINGERPRINT > public.asc
   ```

2. **Put `public.asc` where your key is found:** your website, your code host, your key server.
3. **GitHub:** open [github.com/settings/gpg/new](https://github.com/settings/gpg/new) and paste the text of the file. Confirm that it is you.

GitHub cannot change a key. Delete the old entry there, then add the new one.

</div>

## Your login key

A new day-to-day card has a new login key. Put it on each server and on GitHub. See [SSH with your GPG key](openpgp-ssh-authentication.md).

Take the login key of a lost card off each of them.

## Check that it worked

Fetch your key where you put it, on another computer. Compare the fingerprint with the one of your key folder.

```sh
ritueel --dir mykey status
```

## If it stops

Nothing on your cards changes when publishing stops.

| What you see | What to do |
|---|---|
| A server gave no answer. | Try again later. |
| The command says what stands in the way. | [not-published](../help.md#not-published) |

## Sources

- The command and its servers: the [command reference](../reference/cli.md) and [record 0021](../decisions/0021-ritueel-shows-where-a-public-key-is.md), read on 2026-12-31.
- Not tried: any real server, GitHub's answer, a real key.
- The rules: records [0011](../decisions/0011-publishing-and-what-to-do-after-a-ceremony.md), [0014](../decisions/0014-ritueel-knows-two-keyservers.md) and [0021](../decisions/0021-ritueel-shows-where-a-public-key-is.md).

Checked against the repository: 2026-12-31.
