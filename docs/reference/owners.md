---
title: The list of owners and cards
description: Two files in your home folder, the list of your owners and cards and an unfinished plan. What each one holds, who may read it, and what happens when one is damaged.
sidebar:
  order: 20
---

*Built: `ritueel`, `ritueel keys`, `ritueel cards` and `ritueel files` read both files ([the commands](/reference/cli/#the-words-that-only-show)). `ritueel app` and [`ritueel keys make gpg`](/reference/cli/#ritueel-keys-make-gpg) write them, with the owners, cards and plans of the keys that you make there. Not built: a command that only adds an owner or keeps a plan. Decided in [record 0020](../decisions/0020-a-list-of-owners-and-cards-in-the-persons-own-folder.md) and [record 0028](../decisions/0028-an-unfinished-plan-is-kept-in-the-owners-folder.md). This is version 1 of both files.*

An owner is the person or the organisation that keys belong to. You can have several: yourself, a company, a project. ritueel keeps a list of them, so that you do not have to remember where each folder of keys is. Your keys do not depend on the list. Each folder of keys, the [bundle](/reference/bundle/), is whole without it.

## Where the files are

| File | Holds |
|---|---|
| `~/.config/ritueel/list.json` | The list: owners, their folders, names and colours of cards. |
| `~/.local/share/ritueel/<owner>/` | The default place for the folders of keys of one owner. |
| `~/.local/share/ritueel/<owner>/plan.json` | A plan of this owner that is not finished. |

Neither file holds a key, a PIN or a passphrase. The list holds the serial numbers of your cards.

- **Only for you.** ritueel makes its folders with the mode 0700 and its files with 0600.
- **What is checked.** When the list or a plan is read or written, ritueel checks the file and its own folders: `~/.config/ritueel` for the list; `~/.local/share/ritueel` and the folder of the owner in it for a plan. One that belongs to somebody else, or that others can write to, is refused. `chmod go-w` on it takes that right away. A write closes `~/.config/ritueel` or the folder of the owner to others by itself.
- **What is not checked.** Who owns `~/.config`, `~/.local` and `~/.local/share` and who can write to them, because a group can write to them on many computers. The folders of keys are not checked by these rules either.
- **No link.** A symbolic link in the place of one of these files, or of a folder between your home folder and the file, is refused and not followed. A person whose `~/.config` is a link cannot use the list yet, and gives the folder with `--dir`. The same holds for a plan when `~/.local` or `~/.local/share` is a link.
- **Whole or not at all.** A write goes to a new file, which then takes the name of the old one.
- **Two programs at once.** A program that writes holds the lock `ritueel.lock`. When the file changed after it was read, the write is refused and the change of the other program stays.
- **Linux and macOS.** On another system the list is not read, and `--dir` works. When `XDG_CONFIG_HOME` holds a whole path, the list is `ritueel/list.json` below it, and `~/.config/ritueel` in this page means that folder. A list that stands in `~/.config/ritueel` already is still found while the other folder has none. `XDG_DATA_HOME` is not read.

## The list

One JSON object in canonical form ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) and a line end, at most 1 MiB. A member that this page does not name is a fault.

| Member | Value |
|---|---|
| `version` | `1`. |
| `owners` | At most 64 owners, in the order in which they are shown. |
| `cards` | At most 256 cards. |

An owner:

| Member | Value |
|---|---|
| `name` | The name as you write it, 1 to 64 characters. Two names that differ only in capitals are one name. |
| `folder` | The name of the owner's folder in the default place: small letters, digits and hyphens, made from the name. |
| `github` | The name on GitHub. Absent when you gave none. |
| `bundles` | The folders of keys, as whole paths. The last part of a path is used once in the whole list. |

A card:

| Member | Value |
|---|---|
| `serial` | The serial number, in digits with no zero at the start. One card has one entry, also when it holds keys of several owners. |
| `name` | Your name for the card. Absent when it has none. |
| `colour` | `blue`, `gold`, `rose`, `teal`, `slate`, `olive` or `plum`. Absent when it has none. |
| `look` | The name of the cover on the card, as you picked it. Absent when you said none. |
| `note` | Your own words about the card. Absent when you said none. |
| `never_empty` | `true` when you marked the card "Never empty this card". Absent when you did not. Any other value, `false` too, is a fault. |

`look` and `note` are each 1 to 30 characters that can be seen, with single spaces inside and no six digits in a row. A character that prints as nothing, such as U+3164 or U+2800, is refused. What is wrong with a card of the list is said by its place in the list, such as "card 2 of the list", and never by its serial number. They help you to tell your cards apart and prove nothing ([record 0038](../decisions/0038-a-person-picks-among-new-cards-and-gives-each-one-a-look.md)). You say them when a new card is set up, or with `ritueel cards look NAME`. A card can have them without a name. They do not come back when the list is built again.

`never_empty` belongs to the serial number, so a card without a name can have it ([record 0042](../decisions/0042-a-person-marks-a-card-that-is-never-emptied.md)). ritueel empties no part of such a card, and does not take it as a new card, because a set-up changes its PINs. All else works as before. To take the mark away you type the name of the card, or its role when it has no name. Another name, another look or a new practice leaves the mark. When the list cannot be read, ritueel empties no card.

## When something is wrong

- **A folder is not there.** It stays in the list, and the commands say so. It may be on a disk or a stick that is not connected.
- **The list is missing or damaged.** The commands show what they find in the default place, say so, and change nothing. A folder in another place is not found this way: name it with `--dir`.
- **A later version of ritueel wrote it.** It is not damaged, and an older version never writes over it.

`ritueel app` and `ritueel keys make gpg` build the list again when they write. The damaged file is then kept beside the new one as `list-damaged-<time>.json`. What comes back is what the folders in the default place say: the names of the owners, their folders, and the names and serial numbers of the cards that ritueel set up. Colours, names on GitHub and names of other cards do not come back. The marks "Never empty this card" do not come back either: ritueel says so once, and you set them again.

## Taking a folder off the list

`ritueel files forget DIR`, and "Take this folder off the list" at the foot of "Files and settings" in `ritueel app`, remove one folder from the list. **No file of the folder is deleted.** The names, looks and notes of cards stay, because the cards still exist. An owner stays in the list, also with no folder.

**What it costs.** ritueel empties no card that a folder of the list needs ([record 0037](../decisions/0037-a-card-is-emptied-by-a-goal-of-its-own.md), rules 8 and 9). For a folder that is off the list, ritueel no longer knows its keys and no longer warns about them. ritueel can then empty these cards, after a longer yes. That deletes the keys for ever. Take a folder off only when you know that its keys are not needed, or when they can never be ended.

**Before the yes** you see the owner, the folder, the names of its cards and how many keys in use it holds (test keys are not counted). A folder that is not there or cannot be read can be taken off too. Of a folder that cannot be read whole, ritueel says why, and what it could read: "at least" so many keys, and a ceremony that is not closed. The yes is the name of the owner. At a terminal you type it after the words. In the app you type it on the question page. For a name that cannot be typed safely, both ask for the words `take it off`.

**An unfinished plan** of a folder that is not there or cannot be read ends with it, because nobody can go on with it. ritueel says so before the yes. A plan that cannot be read is not deleted: ritueel names the file `plan.json`, which you move away by hand first. A plan of another folder stays.

**When it is refused.** While a plan that you did not finish, or a ceremony that stopped and is not closed, belongs to a folder that can be read: go on with it or end it first. Also while the plan of the owner cannot be read, and when the list changed since you saw the facts.

**A folder in the default place** is still read before a card is emptied, also after it is off the list. To end that too, move the folder out of the default place.

**A folder of a practice** is on the list of practising. `ritueel files forget` looks there too. Take it off before you delete it.

**When the app does not start** because the folder of an unfinished plan is damaged, it names the `ritueel files forget` command for that folder.

**To add a folder again**, use "Use my keys on another computer" in `ritueel app`.

## The unfinished plan

The file holds what you answered, so that you can go on another day. It is no approval: `apply` shows every plan and asks, as always.

| Member | Value |
|---|---|
| `version` | `1`. |
| `agreed_at` | When you agreed on the result, as a time in UTC. |
| `bundle` | The name of the folder of keys, without its path. |
| `answers` | The goal, the places of the keys in words, and the names of the cards. For a signature also the program and the name of the service. |

What is done is not in it, because the folder of keys says that. It holds no secret, no serial number and no path. A name with six digits or more in a row is refused, because it could be a serial number. There is one plan for each owner.

Ending a plan deletes this file. When a new card of the plan got no key, its files in `want/` go too, as long as they are as ritueel wrote them and the journal shows that no key was made on the card and no file was locked for it. Otherwise they stay, and ritueel says which files to take out.
