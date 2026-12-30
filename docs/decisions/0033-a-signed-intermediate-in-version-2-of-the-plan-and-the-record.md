# 0033 — A signed intermediate is written in version 2 of the plan and the record, under fixed names

**Status:** Accepted
**Date:** 2026-12-30

## Decision

1. The wanted file of a service takes two optional members for a plain request ([record 0024](0024-ritueel-also-signs-a-plain-request.md), rules 2 and 3). `plain_request` allows a request without a proof file. `certificates_for` says servers, clients or both. The names that the service may sign for stand in the members that hold the permitted names of every intermediate ([the delegation file](/reference/bundle/#a-delegation-file)).
2. The change that signs an intermediate has the word `sign-intermediate` and the object `delegations/<name>`, for a request with a proof and for a plain one. The plan describes it in one member, `intermediate`.
3. The ceremony record lists the request in its member `requests`, with the type `x509-intermediate`. The entry of a plain request has `plain` and `not_run`. `not_run` lists the contract's checks that had no proof to read (record 0024, rule 9). The entry has no member for a proof, a key store or evidence.
4. These words and members come in version 2 of the plan and of the ceremony record. For the record it is the version that rule 8 of [record 0018](0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md) makes for the yes in the window. There is one new version, and not one for each.
5. A ceremony writes the lowest version that can hold what it says. A ceremony that version 0.2.0 knows, confirmed on the command line, writes version 1. A ceremony that signs an intermediate writes version 2, in the app and on the command line. So a version 2 record also takes the words `typed` and `flag`.
6. The exact members stand on the pages of [the bundle](/reference/bundle/) and of [the ceremony record](/reference/ceremony-record/), with test vectors.

## Why

Proposal: [#261](https://github.com/opwerm/ritueel/issues/261).

Record 0024 left the names and the version open. Three things need new members: the yes in the window, an intermediate from a request with a proof, and one from a plain request. Each would take the next version for itself.

Every new version is one more case for every reader. No release writes version 2, so nothing that was written changes.

A wanted file may get an optional member without a new version. An older program refuses such a file and names the member. A plan and a record cannot, because a ceremony record is never rewritten and every later release has to read it.

The lowest version keeps a history readable for versions 0.1.0 and 0.2.0 while it holds nothing that they do not know.

The permitted names have one meaning in both kinds of request: the names that this service may sign for. The member `requests` is where a record says what was asked and what was checked, and the contract names the type.

## What it costs

- Version 2 says that version 0.2.0 cannot read the record. It does not say how the yes was given.
- A version 2 record may hold any word of the yes. So a writer and a reader cannot take the version from that word alone.
- Version 0.2.0 refuses a history in which an intermediate was signed, also one that was signed on the command line.
- When a release writes version 2 before these members are built, they need a version 3, and this record changes.
- The first release that writes a name fixes it.
- One test has to list every member of both files against the two pages, so that no part adds a member unseen.

## Roads not taken

- **A version of its own for these members.** Version 2 would mean the yes in the window and nothing else, but two new versions come in one release, and every reader carries one case more.
- **The new members inside version 1, for a run on the command line.** No new version there, but version 0.2.0 would call such a record damaged, and not new.
- **Version 2 for every record of the new release.** One rule, but version 0.2.0 could read no later ceremony, also where nothing changed.
- **Members of their own for the limits of a plain request.** The two kinds of request could not be mixed up, but two lists with one meaning drift apart.

## Not yet proven or only proposed

- **Not yet proven.** No ceremony signs an intermediate. The members inside `intermediate`, the two pages and the vectors are not written ([#2](https://github.com/opwerm/ritueel/issues/2)).
- **Proposed.** `check history` refuses a version 2 record that version 1 could hold, so that one ceremony has one form ([#2](https://github.com/opwerm/ritueel/issues/2)).
