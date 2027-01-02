# 0039 — ritueel sets up a security key for the logins of an ordinary person

**Status:** Accepted
**Date:** 2027-01-02

## Decision

1. ritueel has a goal "Set up my security key", for a person who wants to log in to websites with a security key, such as a YubiKey, and has no root and no GPG key. It needs no bundle and makes none, no account and no server, and it sends nothing anywhere. This widens rules 2, 10 and 35 of [record 0001](0001-what-ritueel-is.md); the last of them gave only advice for case 5. It adds a goal to rule 3 of [record 0022](0022-the-commands-follow-the-goals.md).
2. The goal leads from a new key to two or more keys that are in use: a name and a look, a PIN for websites, fingerprints on a key that reads them, the same for each further key, and a list of accounts with the keys that each one has.
3. ritueel makes no login. A website makes it, in the browser of the person. ritueel opens the page of the account and waits.
4. The list of accounts holds the name of each account, which keys it has and the day of the tick. It holds no user name, no password and no code. The person makes the ticks, because ritueel cannot see an account, and the page asks for a tick only after a login with that key has worked. The list lies in the person's own folder ([record 0020](0020-a-list-of-owners-and-cards-in-the-persons-own-folder.md)). The page says in one line who can read it. The person can leave an account out, give it a name of their own, print the list and delete it.
5. The e-mail account and the password manager come first, because they open the others. ritueel asks which ones the person uses, and shows the steps of that company only when they were done with a real account and two real keys, with the day of that test. For every other company it shows the steps that hold for all. Recovery codes go on paper before the first key is added, and the old way in stays until both keys have worked. ritueel never tells a person to remove it earlier.
6. ritueel asks for the PIN for websites on a question page, sends it to the key once, keeps it nowhere, and never sends a last try. This replaces the first sentence of rule 13 of [record 0037](0037-ritueel-shows-one-card-and-empties-a-part-of-it.md).
7. ritueel can change that PIN, add and delete fingerprints, show the logins that the key can list, and delete one of them after a typed yes. The page says that a website where the key is only a second step leaves nothing to list. This amends rule 1 of record 0037 and rule 12 of [record 0018](0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md).
8. A person may have more than two keys. When one is lost, ritueel shows all keys of the list by name and look, and the person says for each one: I have it, lost, or not sure. ritueel then asks for the keys that are still there, one after another, and tells each one by its serial. A key that is at another place is marked so and does not count as lost. Only then it shows the accounts that had the lost key, and for each one which of the keys that are left opens it, or that none does. The person ticks each account when the lost key is removed there.
9. One-time codes, typed codes, fixed passwords, NFC settings and lock codes stay with the maker's tools, and the page links to them.
10. The goal takes each key that has a PIN for websites. The firmware floor of root cards does not hold for it. A key that has only the older second step is shown, and ritueel says that it has no PIN.

## Why

- Most people who own a YubiKey own it for logins. They meet ritueel with that key in their hand, and today ritueel sends them away.
- The usual mistake is one key and no second way in. A person learns that on the day the key is lost. A tool that leads to two keys and a list prevents it.
- The same care that ritueel gives to roots fits here: say what can be lost before it can happen, and leave a list for the day that it does.

## What it costs

- A second kind of reader, who knows none of our words. Each page of this goal uses only everyday words.
- The list of accounts tells where the person has accounts. Other users of the computer cannot read it. Somebody who uses the person's own login can, and so can whoever gets a backup or a synced copy of the folder. The browser history tells most of it already, but that is often cleared and this list stays.
- A tick can be wrong, and then the second key does not help on the day it is needed. This is worse than the leak of a name.
- Each company changes its pages and its rules. The help pages of each one are read again before every release, and steps whose test is older than six months say so. A wrong step here can lock a person out of everything.
- After eight wrong PINs in a row the website part locks, and only a reset helps, which deletes its logins. ritueel cannot repair that.

## Roads not taken

- **Advice on the site only.** No code, but the person still has to find three tools and no list is left.
- **One-time codes too.** One app for every login, but ritueel would be open each day, and the maker's app does it well.
- **Everything that a YubiKey can do.** One tool, but the goals for roots get lost in it.
- **Read the accounts of the person.** A true list, but ritueel would need to log in to them.

## Not yet proven or only proposed

- **Not yet proven.** The steps of each company, done once with a real account and two real keys ([#303](https://github.com/opwerm/ritueel/issues/303)).
- **Not yet proven.** The PIN, the fingerprints and the list of logins through the passkey interface of a real key ([#304](https://github.com/opwerm/ritueel/issues/304)).
- **Not yet proven.** A YubiKey Bio Multi-protocol Edition, on which the website part and PIV share one PIN and one reset ([#305](https://github.com/opwerm/ritueel/issues/305)).
