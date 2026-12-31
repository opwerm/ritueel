# 0021 — ritueel shows where a public key is, sends it after one yes that names every server, and looks for copies only when asked

**Status:** Accepted; amended by 0034
**Date:** 2026-12-30

## Decision

1. Publishing a public GPG key is a step of its own after the ceremony. The process that reads from servers and sends to them opens no card and asks for no PIN ([record 0011](0011-publishing-and-what-to-do-after-a-ceremony.md), rules 2 and 3).
2. Before a send, ritueel reads what each server has and shows the difference for each one in plain words: what is new, what is valid for longer, what has ended, or that the key is not there. A server that does not answer is shown as "no answer", never as "not there".
3. One yes covers the send. It names every server with a tick, what is sent, and that it can never be taken back. The person can take a tick away before the yes. In the app the yes comes from the question page; on the command line the person types `yes`. A script cannot give it. This amends rule 5 of record 0011 and rule 3 of [record 0014](0014-ritueel-knows-two-keyservers.md).
4. After the send ritueel reads the key back from each server and says for each what happened. A failure at one server does not stop the others. A click that a server asks for in a mail is the person's.
5. For GitHub, ritueel gives a link, a short manual and Copy. It never signs in there, holds no token and does not call GitHub's own program, so rule 8 of record 0011 holds. The manual stands on the Publish page (rule 15).
6. ritueel may read the public list of keys of the GitHub name that the person gives, only when asked. It says that this name lists the key, and not whose account it is.
7. A person may keep one list of key servers of their own for the computer, beside the list of owners ([record 0020](0020-a-list-of-owners-and-cards-in-the-persons-own-folder.md)). It starts as a copy of the built-in list with the first change, and from then on replaces it as a whole. An empty list means that nothing is sent. A `keyservers` block in a bundle still wins over both, and then the page shows that list and does not change it. This amends rule 2 of record 0014.
8. "Add a server" and "Take off the list" stand beside the servers. A server is added only after it answered. A server that is not on the list gets no key, so rule 1 of record 0014 holds. Taking a server off the list deletes nothing there.
9. ritueel looks for older copies of a key only when the person asks. It names the servers first, and says that each of them sees which key is looked for. It asks by the fingerprint. The servers that are only read for this are a second built-in list, and rule 4 of record 0014 holds for it too.
10. The day-to-day keys in the copies that were found are joined and sorted: on a card you have, still valid with an unknown place, already ended, only on GitHub. A key counts only when the signature of the main key on it is good.
11. The person decides about each key that is still valid. "I do not use it any more" ends it as `superseded`. "It is lost or stolen" ends it as `compromised`. ritueel decides nothing alone. All choices become one plan, with the yes of a plan that signs.
12. A day-to-day key is ended and never removed from the public key.
13. When a server has a day-to-day key that the person's own copy lacks, ritueel asks whether the person made it. A yes adds it to the own copy. A no means that somebody else can use the main key, and leads to the plan for a stolen main key.
14. The first version of publishing has the person's own list. It has no looking for older copies and no found keys (rules 9 to 11 and 13). ritueel ends no old GPG key that a person brought along before these work.
15. Everything about publishing stands on one Publish page, inside a plan and later from the key: the finished public key with Save and Copy, the servers with their ticks, GitHub, "Look for older copies", and the one yes at the bottom. It is the page of the finished public key, the one page that can copy ([record 0018](0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md), rule 14). The yes on it is a part of the question page's origin, so the rest of the page cannot give it.

## Why

A person who changed a key wants to know whether others can see it. The old step printed a command and left the comparing to the person.

A typed confirmation for each server was there because a click in the page could come from an extension. The question page of the app has no extension and no foreign code, so one yes is enough when it names every server. What cannot be taken back is said in that yes.

An old key was often sent to servers that nobody remembers. If its end reaches only two of them, the others go on showing a valid key. That is why the looking must work before the first old key is ended.

The maintainer tried screens with the servers, the list, the differences and GitHub on several pages, and did not find them. One page answers "where is my key, and where should it be".

GitHub needs an account with rights to change keys. A program that holds such a token holds a secret that opens much more than one key.

Proposal: [#235](https://github.com/opwerm/ritueel/issues/235).

## What it costs

- ritueel gets code that reads from servers that strangers run. What they answer is foreign data: it must be limited in size, checked and shown without tricks.
- Each server that is asked learns the fingerprint and the network address of the person.
- Two built-in lists have to be kept, one for sending and one for looking.
- GitHub stays work by hand: a changed key is deleted there and added again.
- One yes for several servers is given faster than one for each, so a wrong server is easier to overlook.
- A key server can hide a key or show an old copy. ritueel can say what a server showed at a time, not what is true everywhere.
- The end of a person's old key waits for more code.
- A person can add a bad server. ritueel checks only that it answers.
- An own list does not follow when a release changes the built-in one.

## Roads not taken

- **A typed confirmation for each server.** The slowest and most careful way, but with several servers the person types without reading.
- **Sending without a question after a ceremony.** Nothing to forget, but what is sent cannot be taken back.
- **GitHub through its own program or a token.** One click for the person, but ritueel would hold or use the right to change an account.
- **An own list for each owner.** A company could use other servers, but a person has to keep several lists, and the block in a bundle covers that case.
- **The own list only later.** Less to build first, but the maintainer looked for it on the first screen.
- **A page for each part: servers, list, GitHub, the finished key.** Each page is short, but the person has to know that the others exist.
- **A server for one send only, outside the list.** No list to change for an old copy, but it is a second kind of yes; adding the server and taking it off again does the same.
- **An own list that is added to the built-in one.** Shorter to write, but a server could not be switched off.
- **Looking for older copies at every start.** Always up to date, but every server would learn when and how often the person uses the key.
- **Ending every found key that nobody knows.** Quick, but it would end a key that is in use on a card in a drawer.
- **Removing old day-to-day keys from the public key.** A shorter key, but servers and other people keep the old copy, where the key still looks valid.

## Not yet proven or only proposed

- **Not yet proven.** How keys.openpgp.org treats a main key that only certifies, with its day-to-day keys. One upload of a throwaway key by hand answers it before the first real send ([#10](https://github.com/opwerm/ritueel/issues/10)).
- **Not yet proven.** All of this step: ritueel sends and reads nothing today ([#10](https://github.com/opwerm/ritueel/issues/10)).
- **Not yet proven.** That the yes can stand at the bottom of the Publish page and still belong to the question page alone (rule 15). If it cannot, the button at the bottom opens the question page ([#9](https://github.com/opwerm/ritueel/issues/9)).
- **Proposed.** The servers of the second built-in list ([#10](https://github.com/opwerm/ritueel/issues/10)).
- **Proposed.** Looking by the mail addresses in the key as well. It finds keys that somebody else made under the same address, but it tells every server these addresses ([#10](https://github.com/opwerm/ritueel/issues/10)).
- **Proposed.** What a test key does here. It should be refused on every send ([#10](https://github.com/opwerm/ritueel/issues/10)).
