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
| In the app <b data-until="app">Not built</b> | "Publish my public key" |
| One command <b data-until="goal-commands">Not built</b> | `ritueel keys publish` |
| Try it | [With made-up cards](/try/) |

This guide is for your own GPG key. It is not for a test key. ritueel never signs in anywhere.

<div data-switches></div>

<div data-way="app">

## In the app <b data-until="app">Not built</b>

One page, "Publish", holds all of it: your public key with Save and Copy, the key servers, and GitHub.

<!-- picture: walk-publish 01-step | The Publish page. -->

**What to prepare:** a network. Your name on GitHub, if you use GitHub.

**What happens:** the app reads what each server has and shows the difference. You untick a server, or keep it. One yes sends to all ticked servers.

**GitHub:** the app copies the key and opens the page. You paste it and confirm there.

<!-- picture: walk-publish 12-github | GitHub is done by hand. -->

**When it stops:** a server that does not answer is shown as "no answer", never as "not there". Try it again later.

</div>

<div data-way="cli">

## The one command <b data-until="goal-commands">Not built</b>

`ritueel keys publish` is not in the release yet. No real server was asked with it. It works like this:

| Command | What it does |
|---|---|
| `ritueel --dir mykey keys publish --look` | Shows what each server has. |
| `ritueel --dir mykey keys publish` | Shows the difference, asks for one `yes`, sends, reads back. |
| `ritueel --dir mykey keys publish --save FILE` | Writes the public key into a new file. |
| `ritueel --dir mykey keys publish --github NAME` | Compares with GitHub's public list. |

It knows two key servers: `keys.openpgp.org` and `keyserver.ubuntu.com`. A server may mail you. Your click in that mail is yours to do.

## By hand, today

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

<div data-way="app">

The Publish page says for each server what happened.

</div>

<div data-way="cli">

Fetch your key where you put it, on another computer. Compare the fingerprint with the one of your key folder.

```sh
ritueel --dir mykey status
```

</div>

## If it stops

Nothing on your cards changes when publishing stops.

| What you see | What to do |
|---|---|
| A server gave no answer. | Try again later. |
| The command says what stands in the way. | Set that right, and run it again. |

The help code `not-published` comes with the command <b data-until="goal-commands">Not built</b>.

## Sources

- The command and its servers: the [command reference](../reference/cli.md) and [record 0021](../decisions/0021-ritueel-shows-where-a-public-key-is.md), read on 2026-12-30.
- Not tried: any real server, GitHub's answer, a real key.
- The rules: records [0011](../decisions/0011-publishing-and-what-to-do-after-a-ceremony.md), [0014](../decisions/0014-ritueel-knows-two-keyservers.md) and [0021](../decisions/0021-ritueel-shows-where-a-public-key-is.md).

Checked against the repository: 2026-12-30.
