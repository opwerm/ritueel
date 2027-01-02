# 0023 — The site has one menu and leads to the goals

**Status:** Accepted; amended by 0041
**Date:** 2026-12-30

## Decision

1. A reader enters the site by a goal or by one of the five cases, and the site leads from there to a step. The front page asks "What do you want to do?" first, with a large card for each of the main goals, and "Which case is yours?" below it. This amends rules 18 and 35 of [record 0001](0001-what-ritueel-is.md).
2. Every page, also the front page and a case page, has the same menu with five entries: Guides, Understand, Try it, Status and About. This replaces the menu in rule 24 of record 0001.
3. A side list shows only the pages of its own section. On a phone the menu button shows the five entries first and that list below them. The case pages are reached from the front page, and the design in brief from the foot of every page and from About.
4. Guides leads to `/guides/`, an overview in the order of a key's life: start, make, afterwards, use your keys, every year, when something changes. Understand leads to `/learn/`, an overview on three questions: what is it, where does it live, and what happens to it.
5. `/install/` says in its first lines what ritueel runs on and how far its release is signed and reviewed. Then it leads through the download, the check of the download and the first start.
6. Try it (rule 17 of [record 0018](0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md)) stands at `/try/`, in the place of the demo.
7. Each goal has one guide, with the name that the goal has in the app and on the command line (rule 2 of record 0018). Small goals that a person meets together may share a guide. This replaces the list of guides in rule 24 of record 0001.
8. A guide has at most two switches. The first is the place where the key lives, and it belongs to the page. The second is the way, app or command line, and the browser keeps it for the whole site. The kind of key is never a switch: a guide that serves several kinds has a part for each, with a heading. Without script a reader sees all parts, one below the other.
9. For the app, a guide says what to prepare, what to do afterwards and what to do when it stops. It does not copy the screens.
10. A guide for a goal goes online when that goal works in a release. A guide that needs no goal of ritueel goes online when each step uses a tool that exists. This replaces the first sentence of rule 24 of record 0001.
11. An overview, a card or a switch may name a goal, a place or a way that is not built, and then "Not built" stands beside the name. A reader of a case page meets "works" or "not built" and never the number of a milestone.
12. The site stays small by a rule and not by a number. A page is online only when a reader with a goal or a case needs it for a step, or for the reason behind a step. Each page is reached from an overview, the front page or the foot. One thing has one text: two pages that explain the same thing are merged, and one page may serve several procedures. This replaces rule 20 of record 0001 and amends rule 19 of record 0001.
13. By this rule the comparison with other tools, the cards to buy, how a YubiKey holds keys, why there are two cards, the renewing and replacing of a key, and the list of commands may go online. This amends rules 21 and 22 of record 0001. Everything else that they name stays in the repository.
14. The list `site/published.txt` still decides what is online. An address that was online and leaves gets a forward to the page that took its place. The forwards stand in the configuration of the site, and the build fails when a target does not exist. An address that was never online gets none. This replaces the sentence on redirects in rule 23 of record 0001. The address of the hand-off contract does not change.
15. "How it works" follows the order of the app: the result, the plan, the steps. A picture of a screen is taken by a script from the build of Try it, and is never drawn by hand. Drawings stay as they are. This amends rule 25 of record 0001.
16. The glossary page is called Words. It starts with the words that a person meets in the app, on the command line and in the guides. The nineteen words of the records follow, each with the word that the app uses for it. This amends rule 28 of record 0001.

## Why

A person comes with something to do: make a key, renew it, or act after a lost card. The site asked only which case they are, and had no menu on the front page and the case pages. The addresses `/guides/` and `/learn/` answered with the not-found page, and no page said how to install ritueel.

The same names on the site, in the app and on the command line mean that a person who read a guide finds the goal at once. Five entries are few enough for a phone.

A fixed number of pages is wrong after each new page. A question that is asked of each page does the same work and stays true.

There is a release, so people link to the site. An old address should lead them on.

Proposal: [#237](https://github.com/opwerm/ritueel/issues/237).

## What it costs

- The menu, two overviews and the new pages must be written, and their tests changed.
- More pages are online, so more pages must be kept true. The reading test in rule 27 of record 0001 covers more pages.
- Nobody can count whether the site is small enough. A reviewer must ask the question of rule 12 for each page.
- Merging pages breaks links on GitHub to the old files.
- Each release needs a look at every "Not built".
- A guide with two switches has up to six views, and each must be read before it goes online.
- Pictures of screens are image files. They need a light and a dark one, and a new run after each change of the app.
- These texts must follow: rule 5 of `GOVERNANCE.md`, the pages on contributing about pages, decisions and tools, the head of `site/published.txt`, and the check that refuses a file with redirects.

## Roads not taken

- **Enter by the five cases only.** Nothing to build, but a person who lost a card finds no case with that name.
- **Goals in place of the cases.** One entrance, but a reader who does not know that they need a key finds nothing, and the case pages say when ritueel is not needed.
- **The menu with eight entries.** Everything one click away, but it does not fit on a phone, and it mixes tasks with pages about the project.
- **A new number of pages and words.** Easy to check, but it is wrong after the next page.
- **Every page of the repository online.** Nothing to choose, but the step is lost among the explanations.
- **A guide for each way and each place.** No switches, but the same text would stand in up to six pages and drift apart.
- **A switch for the kind of key.** Fewer headings, but a reader who picks the wrong kind reads steps that do harm to the other one.
- **Guides online before the goal works.** The plan would be visible, but a reader would start and get stuck in the middle.
- **No forwards.** Nothing to keep, but a link from outside ends at the not-found page.

## Not yet proven or only proposed

- **Not yet proven.** That a newcomer finds the way from the front page to a guide, on a phone too ([#27](https://github.com/opwerm/ritueel/issues/27)).
- **Not yet proven.** The build of the new app for `/try/`, and the script that takes the pictures. Until it is there, the menu entry leads to the present demo ([#11](https://github.com/opwerm/ritueel/issues/11)).
- **Not yet proven.** That the tab groups of the site can keep the second switch between pages ([#11](https://github.com/opwerm/ritueel/issues/11)).
- **Proposed.** `/help/`, with a part for each short code of a stop. The program has no such codes yet ([#11](https://github.com/opwerm/ritueel/issues/11)).
- **Proposed.** `/reference/files/`, on where ritueel keeps its files, when [record 0020](0020-a-list-of-owners-and-cards-in-the-persons-own-folder.md) is built ([#11](https://github.com/opwerm/ritueel/issues/11)).
- **Proposed.** A file of one line at the old path in the repository, for one release, when a guide gets a new name ([#11](https://github.com/opwerm/ritueel/issues/11)).
