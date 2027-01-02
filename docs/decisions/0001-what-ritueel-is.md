# 0001 — ritueel keeps roots and teaches how; systems that issue every day keep intermediates

**Status:** Accepted; amended by 0019, 0022, 0023, 0031, 0037, 0039, 0041
**Date:** 2026-11-13

## Decision

1. Roots and root changes are a separate product, ritueel, kept apart from systems that issue certificates every day (such as sluis) and hold intermediates.
2. The purpose is to help one person or a small team keep a private root and an OpenPGP primary key for years without losing, leaking, misusing or letting it expire. ritueel teaches the model first, then runs each ceremony with the person deciding.

3. One set of ceremonies over three key stores (a key file, a pair of root cards, a cloud key service); the guarantees differ by key store, and ritueel says so.
4. Prefer a key that cannot be copied (root cards, a cloud key); it also avoids the reboot into the offline system.
5. One bundle keeps the roots of a PKI and of OpenPGP together, with what is known about the cards.
6. Requests in, answers out: other systems connect through files, and plans can travel.
7. An opinionated, automated workflow: say what is wanted, read the plan of what is not applied yet, and apply it.

8. Scope is roots of three kinds (X.509 trust anchor, OpenPGP identity, SSH CA), in one model, across key stores.
9. Out of scope: online signing, leaf certificates, secret storage.
10. Staff keys are out of scope. There is no staff-key flow where a company root hands signing to an online certifier, no card helper and no staff proof format. What another system may automate later (signing releases, syncing a person's key to a hosting account) is outside ritueel.
11. A feature that makes a ceremony faster but takes the decision from the person is refused.
12. The holder prepares their own account, roles and PIN. ritueel creates the keys, attests and verifies them; it creates no account and no role, and keeps no PIN that the holder types.
13. What ritueel changes, sends out and prints is decided in [record 0011](0011-publishing-and-what-to-do-after-a-ceremony.md), rule 1. Its work otherwise ends at files: roots, certifications and bindings, trust files, records and a keyring file. Packaging (deb, rpm), publishing anything else and using keys belong to other tools.

14. ritueel and sluis depend on neither each other nor shared product code; each may use a library that knows neither, such as atoom ([record 0012](0012-key-stores-come-from-atoom.md)). They exchange only standard formats through a versioned [hand-off contract](/reference/hand-off-contract/), so either side can be replaced.
15. The floor of the contract is PKCS#10 in, X.509 out, in a stated profile that any certificate authority can issue. On the floor the requester's anchors are the CA certificates the operator installed, with no trust sequence and no rollback protection.
16. ritueel's own contract adds the proof of where the key lives, the result file, the reason codes, and the signed root list with its trust sequence.
17. The contract is specified and tested from both sides, with versioning and test vectors; it is the first backlog item. The software-root mode is built first, because the full contract can only be tested with it.

18. ritueel is a teaching product first: the purpose is a smooth and safe experience of managing a root, not the tools. The site is part of the product, and it is slim: it leads a reader from a case to a step, and gives the reasons that the step needs. The long teaching is in the repository.
19. Opinionated help covers the whole life of a root: where the bundle lives, backup and restore, re-signing and rotating, revocation, card loss and replacement. Each procedure gets a Learn page (why and when), a guide (steps) and a drill on test keys, in the repository.
20. The site has twenty written pages, about 13,000 words in all: the start page; one page for each case (rule 35); three guides; seven pages that explain (what a root is, the life of a root, where a root key lives, private PKI, OpenPGP, SSH and revoking); "How it works" on one page; the roadmap; the glossary; and the design in brief. Beside them it publishes the demo, the status page with one table for each case, and the hand-off contract that the requester system reads.
21. The site compares the places where a root key can live (a key file, two root cards, a cloud key) by what each protects against and costs. The longer comparison of key stores, and the devices to buy for testing, are in the repository. Every claim is dated. The site also recommends two YubiKeys for an ordinary user's top accounts.
22. Everything else is written under docs/ and read in the repository, and a page of the site links the file it needs. This holds for the long explanations: the custody chain, how a YubiKey holds keys, how passkeys work, how a KMS key works, a key in a file, several keys of one root, the kinds of card, and the bundle and the stick. It also holds for records, the other guides, and the tool, reference, principles, research and contributor pages.
23. The allowlist site/published.txt says which pages are published; a page comes back by its line there, its entry in site/pages.mjs and its title as its first line in place of front matter, and nothing is deleted. The site keeps no redirects for old addresses: the address of an unpublished, moved or renamed page answers with the not-found page. Links from published pages to unpublished files open that file.
24. A guide is on the site only when every step uses a tool that exists today. Those are signing git commits, signing releases, and SSH with a key on a card. The menu has eight entries: Cases; Do it today; Understand; How it works; Demo; Status and roadmap; Glossary; The design. The start page and the hand-off contract are not in the menu.
25. The site shows, not only tells. "How it works" draws the ceremony, the two major use cases (signing a PKI intermediate, binding the subkeys of a card), a root card and a day-to-day card, and says that the pictures show the design. The pictures are inline SVG that follows the theme of the site, drawn by a figure kit under `site/figures/`; a simple flow may instead be a Mermaid diagram, written as a fenced `mermaid` block, which the browser draws.
26. Pages say what is built and mark what is not built as planned, in the states of the status page. Pages do not call the second card or the second YubiKey a spare, the custody two-person control, or a replica a second root, and state the accepted limit.
27. The site is judged at two bars: the design phase and the first signed release; in the design phase a newcomer's reading test does not block. The teaching is done when someone new to PKI has read every page of "Understand" end to end, their questions are answered on the page, and the comparison page exists in the repository. A case page is done when each way in its table has one state of the legend, or advice only for a way that we do not recommend. Each state that no record decides is marked as advice or proposed.

28. The glossary fixes nineteen words: root, delegated key, holder, requester, key store, root card, cloud key, bundle, wanted, not applied yet, plan, ceremony, apply, record, history, trust files, renew, replace and break-glass.
29. A root is what outsiders trust without further proof, of one kind, built from keys in any place; a delegated key is an intermediate certificate key, an OpenPGP subkey or an SSH CA key, and a delegation is a declared name under a root for a key that does daily work.
30. A ceremony is one act, `apply`, confirmed by a person; "yearly ceremony" is a practice, not a command.
31. To renew is to extend the same key; to replace is to make a new key on an event, including the three-year limit.
32. The words card, row and card file are defined on the bundle and cards pages.

33. The milestones are: Learn; M0 Records; M1 Proofs on a rehearsal card; M2 Release candidate; M3 A person's key; M4 A company's cloud root; M5 First signed release; M6 A company's card roots; M7 Afterwards. Dates are not promised, the order is, and a number is a name and not a place in it: M3 is built before the rest of M2. A person's key and a company's first roots on cards (M3, and part of M6) launch together; then comes M5 ([record 0009](0009-release-keys-and-the-keyring.md), rule 14), then M4 and the rest of M6. What each milestone delivers is on the roadmap page. A way that the status page marks "planned" or "explained, tool planned" names its milestone there, and the work of that milestone is its row on the roadmap page. A change to the plan is a pull request to the roadmap page. Milestones are GitHub milestones with area and type labels.
34. M0 (the written design) is the small clean set of records, the page that states the design in brief, the reference pages, the glossary and the teaching pages saying the same thing. M1 comes first of the builds: the passkey proof, the card proofs and the stick test, before the key stores.
35. The site is entered by five cases. Case 1: a company's internal PKI. Case 2: a project or company signing releases. Case 3: a developer's commits and own releases. Case 4: SSH logins. Case 5: an ordinary user's own logins. The start page lists the cases, and each case has one page of its own. The status page shows one table for each case, with one state for each way, except a way that we do not recommend, which shows advice only. Where ritueel is not needed, the page says so and gives short advice. The advice is not a feature and does not widen rules 8 to 10.

## Why

Root custody is rare and costly to get wrong; daily issuing is busy, so the two are kept apart. A reader who does not know why a root is kept apart and guarded makes the expensive mistake faster, so teaching comes first. A reader comes with a task, not with a root, so the site starts from the task and says when ritueel is not needed. The site is slim because a reader with a task did not find a step among about 29,000 words; the long explanation is one link further.

## What it costs

- The contract needs work on both sides, and the software-root mode comes first.
- Most pages are read on GitHub, not on the site, and the search of the site does not find them. A link from outside to a page that left the site breaks.
- Each case table must be kept true to the records.

## Roads not taken

- **Root ceremonies inside the system that holds intermediates.** One system, but root custody sits beside the busiest code and the line between rare and daily keys disappears.
- **A hosted service that holds the roots.** Easy to use, but the roots become online and someone must be trusted with every root.
- **Two tools, one for X.509 and one for OpenPGP.** Each is simpler, but create, vouch, overlap, supersede and revoke are one model, and teaching and records would be written twice.
- **A shared library or a private protocol.** Less to specify, but neither side works without the other and other issuing systems are locked out.
- **No floor, the full contract or nothing.** One trust mode everywhere, but ritueel's formats would be required of every CA and a system with intermediates could not be tested without ritueel.
- **ritueel also sets the PIN.** One tool from box to root, but the holder must type the PIN and ritueel would have to hold it.
- **ritueel creates the account and the roles.** One command for a cloud root, but it needs account-creating rights, differs for every organisation and becomes an infrastructure tool.
- **Tools first, teaching as an appendix.** Faster to build, but a reader who does not know why a root is kept apart and guarded makes the expensive mistake faster.
- **Staff keys for a company: a handing over of signing to an online certifier, a card helper and a staff proof format.** It would cover staff, but staff keys are out of scope (rule 10); what the requester system automates later is its own work.
- **Publish every page and put the working material behind a Design entry.** Nothing lost, but the overload stays and pages for what is not built keep contradicting the target.
- **Hold back only the unbuilt pages.** A smaller cut, but many pages remain to drift apart.
- **Image files, or Mermaid for every picture.** Simple to write, but an image file cannot follow the light and the dark theme, and Mermaid cannot draw a layout such as a card or a stick. Mermaid is kept for a simple flow (rule 25).
- **A root as one card's row of three keys.** Fewer rules to change, but outsiders see one trust anchor with two keys and not "two roots"; a root is built from keys (rule 29).
- **One root for each organisation or person, with three faces.** One name, but it brings A and B back as a grid and cannot say a root of one kind with a key on a card and a key in the cloud; one root of each kind was chosen.
- **Place and slot as words of their own.** Complete, but a place is one fact about a key; one sentence in the glossary row "key store" does the work.
- **"Place" and "certification" as words of the glossary.** They would have entries and "delegation" would rename "delegated key", but one sentence in a row that exists does the same (rule 28).
- **Enter the site by the Learn path only.** One path for every reader, but a reader with a task must read the basics before the answer.
- **The whole Learn path on the site.** Every explanation in one place, found by its search, but the step that a reader came for is lost among the pages (rule 22).
- **One table for all cases, with a column for each case.** One picture, but most cells would be empty.
- **A sixth case for someone who already has a root in a file.** It would answer that reader, but nothing is imported except a person's own OpenPGP primary ([record 0002](0002-where-a-key-lives.md), rule 2), so ritueel has no way for such a root.

## Not yet proven or only proposed

None.
