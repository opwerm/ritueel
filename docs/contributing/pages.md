---
title: Pages and writing
description: Where a page of the ritueel site lives, how it says what is built, and how pages, records and reports are written for an engineer reader.
sidebar:
  order: 6
---

The site is slim: it leads a reader from a goal or a case to a step, and gives the reasons that the step needs. The long teaching is in this repository. Everything in this repository is written for an engineer who has not followed the discussion: pages, decision records, research, pull requests and commit messages.

## What is published

What ritueel.id publishes is the list in `site/published.txt`, and nothing else ([record 0001](../decisions/0001-what-ritueel-is.md), rules 20 to 24). It is twenty-eight written pages and the hand-off contract:

| Pages | How many |
|---|---|
| The start page | 1 |
| Install, and the overviews of Guides and Understand | 3 |
| Cases: `pki`, `sign-releases`, `commits`, `ssh`, `logins` | 5 |
| Do it today: the guides `openpgp-sign-git`, `openpgp-sign-releases`, `openpgp-ssh-authentication`, `make-a-recovery-pair` | 4 |
| Understand: `what-is-a-root`, `life-of-a-root`, `choosing-where-a-root-lives`, `chain-private-pki`, `chain-openpgp`, `chain-ssh`, `revoke` | 7 |
| How it works | 1 |
| Roadmap, glossary, the design in brief | 3 |
| What was tested on real cards | 1 |
| The short page of the commands | 1 |
| Help: one entry for each short code of a stop | 1 |
| About: what ritueel is and who maintains it | 1 |

Two pages are not written by hand: "Try it" (`/try/`, a build product of `ui/`) and the status page (`/status/`). The hand-off contract is published because another project reads it at its address.

`/help/` is `docs/help.md`. The app links it as `help#<code>`, so each heading there is a code. The app may link only a page and a place that exist; `ui/src/app/site.test.tsx` holds that. The guides that the app may link are the list `GUIDES_ONLINE` in `ui/src/app/lib/links.ts`. For a guide that is not on the site the app shows no link.

`/reference/commands/` is a short page, `docs/reference/commands.md`: the commands that are built, one line each. The full reference, `docs/reference/cli.md`, is read on GitHub. A test holds that the short page has every command that the reference calls built, and no other.

A guide that a page names and that the site does not publish is read on GitHub at the tag of the newest release. The list and the tag are in `site/lib/published.mjs` (`GUIDES_AT_TAG`, `TAG`), and the words "on GitHub" stand beside each such link. Change `TAG` with each release. Take a guide off the list when it is published.

Everything else is written under `docs/` at its usual path and read on GitHub: the long explanations of Learn and How it works, the other guides, and the tool, reference, principles, research and contributor pages. A new page starts there. It is added to the list only when a reader with a goal or a case needs it for a step, or for the reason behind a step ([record 0023](../decisions/0023-the-site-has-one-menu-and-leads-to-the-goals.md), rule 12). A guide for a goal is added when that goal works in a release, and any other guide when each step uses a tool that exists. Do not add a page to the list to make a link work; link it as usual, and the build turns a link to an unpublished page into a link to the file on GitHub.

The menu has five entries, the same on top of every page: Guides, Understand, Try it, Status and About. On a phone the menu button shows them first. Each section has its own side list. Both are written in `site/lib/menu.mjs`. A page is added to a side list there, and its slug must also be a line of `site/published.txt`. The foot of every page links About and The design. The start page, the case pages and the hand-off contract are in no side list; the design page links the contract.

"Try it" leads to the app with made-up cards, at `/try/`. Its address is the constant `TRY_IT` in `site/lib/menu.mjs`. The old demo is not on the site any more: its address, `/demo/`, is a forward to `/try/`, and its code stays in `ui/` until a later change removes it.

## Where a page lives

Docs live in `docs/`, next to the thing they describe. When the thing changes, its docs change in the same pull request. The last column says whether the kind is on the site ([What is published](#what-is-published)).

| Kind | Where | For | Published? |
|---|---|---|---|
| Cases | `docs/pki.md`, `docs/sign-releases.md`, `docs/commits.md`, `docs/ssh.md`, `docs/logins.md` | The five case pages. Each page stands alone: it starts with the reader's own words, says what to do, what not to do and what ritueel does for you, and ends with links to read next. | Yes: the five pages |
| Learn | `docs/learn/` | The teaching: the basics, down the chain, where a key lives, and the keys of one root side by side. Written before any tool exists, and kept true after. | The overview and seven pages, under "Understand" in the menu; the long explanations are read on GitHub |
| How it works | `docs/how-it-works/` | ritueel in pictures: the ceremony, the two major use cases and the cards. Few words, each picture with its caption. Only [part of ritueel is built](/reference/cli/#built-so-far), so each page says once that the pictures show the design. | One page; the kinds of card, and the bundle and the USB stick, are read on GitHub |
| Guides | `docs/guides/` | One guide per ritual, ceremony or transition, step by step, with its drill on test keys. A guide says how; the matching Learn page says why and when. | The overview and four guides, under "Guides" in the menu |
| Tools | `docs/tools/` | What the command line and the wizard do, and whether each is built. | No |
| Principles | `docs/principles.md` | The rules the design follows, each linked to the record that decides it. | No |
| Reference | `docs/reference/` | Commands, file formats and the hand-off contract. Exact, versioned, no reasoning. | The hand-off contract and the short page of the commands |
| Research | `docs/research/` | Dated results of spikes and research, verdict first ([Spikes and research](/contributing/research/)). The name ends in the date. | No |
| Decisions | `docs/decisions/` | The decision records. They cite research and reference pages and do not repeat them. | No: the design page states them; they are read in the repository |

Say a thing once, in the page that owns it, and link to it from the others: a measurement in its research page, a rule in its record, a format in its reference page.

## What is built

Say it in the first paragraph of a page about a tool or a key store: "Planned", "Not built yet", "Partly built: X works, Y does not", or nothing when it is built and released. Change it in the same pull request that builds the thing. A case page says it in its block "What ritueel does for you". Each way in a status table has one state of the legend; a way that we do not recommend shows advice only. A guide never describes a command that does not exist as if it did.

## Page format

Pages are Markdown (`.md`). A page is MDX (`.mdx`) only when it places components. Today those are the start page (`docs/index.mdx`), `docs/how-it-works/index.mdx`, and the two Learn pages of the site that carry figures, `what-is-a-root.mdx` and `choosing-where-a-root-lives.mdx`. A published page that places `<Figure>` or `<Proposed>` is `.mdx`; a page with only asides stays `.md`. A page that is not published is `.md` too, because GitHub shows no component. The reasons: `.md` renders readably on GitHub and in other tools, reviews stay text-only, and a broken component in `.mdx` breaks the whole build. Starlight's Markdown already has asides, code blocks, tables and links, so a page that wants only those stays `.md`. `just check-mdx-pages` fails an `.mdx` file that imports no component or places none ("use .md: MDX only for pages that place components").

A published page has no front matter. Its first line is `# Title`, and the title of the page is that line. In an `.mdx` page the `import` lines come after the title. The description and the layout settings of the page are an entry in `site/pages.mjs`, keyed by the path in `site/published.txt` (`learn/revoke.md`). The entry has a `description` and only the settings that page needs: `template`, `hero`, `tableOfContents`, `prev`, `next` and `flow`. The description is one line of 40 to 160 characters. `site/scripts/sync-content.mjs` writes the front matter of the copy from the title and the entry. A page with no entry, an entry with an unknown key, or a description outside 40 to 160 characters fails `just site-lint` or the build. A published page that starts with `---`, or whose first line is not a `# ` heading, fails the build. A file of `docs/` that is not published keeps the front matter it has.

To publish a page:

1. Add its line to `site/published.txt`.
2. Remove its front matter, and make the first line `# Title`.
3. Add its entry to `site/pages.mjs`.

The "Edit page" link of each page opens the file in `docs/` (`docs/<page>.md`, or `.mdx`). The sync writes it as `editUrl` in the front matter of the copy, because Starlight alone would use the path of the copy under `site/src/content/docs/`. `check-built.sh` fails when a link does not point at a file in the repository.

## Asides

How settled a point is shows in how it is written. Plain prose is agreed. `:::note[Proposed]` is the design as proposed, awaiting the maintainer. `:::caution[Open]` is undecided and links to the decision issue. A decision that is made and not yet proven on hardware is plain prose that says so: "decided, not yet proven". On a reader page the record that decides it stands in "Sources".

In an `.mdx` page write `<Proposed>…</Proposed>` instead of the directive. It is the same note, titled "Proposed", and it comes from `site/src/components/Proposed.astro`: a page under `docs/` has no `node_modules` to resolve a bare import from, so an `.mdx` page imports site components by a relative path (`import Proposed from '../../site/src/components/Proposed.astro'`).

## Figures

A figure is a drawing on the page. Draw when a picture says it better than a table or a short numbered list: what moves between whom and in which order, where things sit on a card or a stick. A table is still the way to compare options, versions or numbers. One figure makes one claim. A page that is only a picture of text it already has does not get a figure.

**Where they live.** A figure is a Node module in `site/figures/<name>.mjs`, registered in `site/figures/index.mjs`, and a published page places it with `<Figure name="…">caption</Figure>` after `import Figure from '../../site/src/components/Figure.astro'`. The drawing is inline SVG, built from the helpers of `site/figures/draw.mjs`; the slots of the cards come from the one table in `site/figures/slots.mjs`, so the wide and the tall drawing of a card cannot differ. On a published page use no raw `<svg>` in `.md` (GitHub strips it), no image file for a drawing (it cannot follow the light and the dark theme) and no Mermaid (it needs a script, and the policy lists scripts by hash). The styles are `site/src/styles/figures.css`, which ships only on a page that places a figure.

**On a page that is read on GitHub.** GitHub shows no component, so such a page places the same figure as a picture file: `![What is drawn](../figures/root-card.svg)`. `just site-figures` writes these files to `docs/figures/` from the figure modules; do not edit one by hand. Run it after a change to a figure. `site/test/write-figures.test.mjs` fails when a file is not what the script writes.

**The look.** Ink is `currentColor`; every other colour is a Starlight variable, so both themes work with no second copy. One accent marks the one thing the figure is about, with a heavier outline as a second cue. A held slot is a solid outline with a key, an empty slot is dashed, a row kept free is dotted and hatched.

**Words and sizes.** A label in a drawing is at most three words and at least 12 px at the drawn scale; a sentence belongs in the caption. Every arrow has a label that says what it does ("copies", "signs"). The caption is one or two sentences in the page, and states what the figure shows. The `aria-label` says what is drawn and does not repeat the caption. A strip is three or six panels, each 280 by 224 units, each with a title of one or two words and a caption of at most 18 words. A layout has a wide drawing (760 units) and a tall one (360 units) for a phone; CSS shows one by the width of its column. The picture of the whole chain has a second wide drawing (1100 units, the same panels) for the widest column and a tall one of 320 units; its CSS picks the drawing by the width of the column and never draws one above 1.15 times. Use the fixed words of the glossary, and none of the words the glossary and the records do not use ("staff", "board card", "ceremony machine", "test card", "folder" for a bundle). Draw no real name, serial, address or secret: examples are `acme`, `globex`, `example.com` and `00000001`.

**What a figure says about the design.** Only [part of ritueel is built](/reference/cli/#built-so-far), and each page that carries figures says so once, near the top. A name or a layout that is only proposed is marked with a note titled "Proposed" next to the figure, and the figure carries the same word where it prints the name; where a name is still being changed, the figure prints none. A fact from outside, such as another project's slot plan, carries its source in the caption. The day it was read stands in "Sources".

**Checks.** `site/test/figures.test.mjs` runs in `just site-lint` and checks every figure: the size and the number of panels, the label on each drawing, the classes against `figures.css`, no font under 12 px, the label length, a label on every arrow, one accent object, the banned words, and that every figure that a page of `docs/` places is registered and every registered figure is placed. `site/scripts/check-built.sh` checks the built pages: a figure page holds its `<figure>` and drawings with `role="img"`. Neither one sees what is drawn. Look at it: `node site/figures/preview.mjs <dir>` writes one standalone page per figure and theme, to open in headless Chrome. Check at 1280 px and at 390 px, in the light and the dark theme, that nothing overlaps or is cut off and that the page does not scroll sideways.

## A page on a wide screen

Below 100 rem (1600 px) a page is one column beside the menu, and "On this page" is a dropdown at the top. From 100 rem the list is a column of 300 px at the right, with the current heading marked, and the same 300 px stay free at the right of every page, with a list or without, so the text does not move between pages. The text column, the tables and the figures keep their widths, and running text keeps its measure of 75 characters: do not widen it to fill the screen. Text in a note box and the paragraphs of the status page have the same measure.

Three limits are known and kept. Between 1600 and about 1815 px the text column is narrower than 72 rem, because the menu and the reserved 300 px take 600 px of the window, so a wide table wraps more there. A list of more than about 30 entries does not fit a window lower than about 975 px, and Starlight's script marks the current heading without scrolling the list, so at the end of a very long page the marked entry can be below the visible part until the reader scrolls the list. The list does not print.

A page made of many short sections can ask to show them in rows of two from 100 rem, left to right and then down, in the order of the file. Set `flow: 'rows'` in its entry in `site/pages.mjs`. The build wraps each `##` heading and what follows it in one part, which never splits; the text before the first `##` spans both columns. Use it for a page of short parts such as the design page, not for a page with wide tables or figures in its sections. A row is as high as its taller part, so the shorter one leaves a gap under it, and the marked entry of the list follows the order of the file and not the place on the screen: with two parts side by side it names the left one, and every entry is still a working link. The page is not changed in any other way, and below 100 rem it reads as before. The code is `site/lib/parts.mjs` and `site/src/styles/site.css`, which names the breakpoint once.

## Links

A link to another page is a relative link to its Markdown file, anchor kept: `key-stores.md` in the same folder, `../glossary.md#root` in another. It works on GitHub as written. A link to a heading on the same page is `#choosing`.

Write this form for every page, published or not. The build (`site/lib/links.mjs`) gives a published page its site address, and a page that is not published, any other file or a folder its address on GitHub. A link comes back to the site by itself when the page is published. `site/scripts/check-github-links.mjs` checks that the file and the heading of each GitHub link exist.

Three addresses stay site paths, because no Markdown file is behind them: `/` (the start page), `/status/` and `/try/`. The build stops, and names the file and the line, on a link to nothing, a reference-style definition (`[label]: target`), a target in angle brackets, a picture file next to the page and a relative address in raw HTML (`href="x.md"`).

## Start page and case pages

The start page is six pieces. Its title is the name mark, which stands there once. Pieces 1 to 5 are the five cases: each holds who the reader is and two pain lines, and links to its page. Piece 6 explains the primary key in one sentence and holds the links into the site, because the page has no sidebar. A few lines under the title say what ritueel is, which state it has and what it cannot do yet. "What do you want to do?" holds three cards with an honest mark each, and the buttons "Try it in your browser" and "Install ritueel". Below it, the question "Which case is yours?" stands directly above the pieces. One line under the pieces says what works without ritueel, and "Lost or exposed a key? Revoke." At the foot, in small type, stand the neighbour projects and what passes between ritueel and other systems. The start page need not fit one screen. At 1440x900, without scrolling, the whole block "What do you want to do?" with both buttons, and the heading "Which case is yours?" below it, are in view; the check holds the same at 1920x970. On a phone the cards and the pieces stack in one column and the page scrolls. It carries no figure with a caption; the only drawings are the three on the goal cards (`site/figures/goal-*.mjs`), and the other pictures are on How it works.

A case page stands alone, because a reader may arrive by a shared link. It has at most 250 words, counted with its title, headings, box, table and button. It fits one screen at the same two sizes. It has no side menu. Its blocks are:

- "The pain": two or three lines in the reader's own words.
- "What to do": the advice, each line with its milestone where a tool is planned. Where a guide works today, it is the first line, marked "Today:", and the button of the page opens it. When nothing can be done with ritueel today, the page says so.
- "What not to do": each line with its reason in a few words.
- "What ritueel does for you": what is built, planned or not needed. Cases 1 and 2 add the table "Next to what you already run" and one "Aim:" line. Then come a box that says what ritueel is and what stage it has, and one button.
- "Read next": a few links, then the link to the status of the case and the link "All cases". The site adds a link to the glossary by itself.

A case page promises no tool that is not built. Longer prose that starts from the reader's pain belongs in the Learn pages, not on these pages. The page on own logins holds a "why" of at most 60 words on passkeys, and links the long text in the repository. These pages have no "Sources" section, and the rules of [Plain and short](#plain-and-short) apply to them.

## Plain and short

- Say the verdict first, then the reasons.
- Use plain words and short sentences. A sentence has about 20 words and never more than 25.
- Prefer the active voice: "the holder confirms the touch", not "the touch is confirmed".
- One sentence holds one fact or one instruction. Split a sentence that holds two.
- Keep code out of the running text of a reader page. Put a command or an output in a code block of its own.
- Use a table to compare options, versions or numbers, not a paragraph.
- One idea per paragraph. Cut a word that adds nothing.

`just site-writing` checks the length. It runs `site/scripts/check-writing.mjs` and prints every sentence of more than 25 words in the published pages, with the file and the line. It reports and never fails a build. It leaves out code, headings, tables and the "Sources" section. It measures the hand-off contract page and does not count it, because its text does not change. A page that is not rewritten yet stays in the report until its rewrite.

## Reader pages and reference pages

A reader page is written for a person who reads it one time, from the top. The start page, the case pages, How it works, Learn, Guides and the design in brief are reader pages. The glossary, the hand-off contract, the roadmap and the status page are reference pages. A reader looks things up there, so a reference page keeps its record numbers and dates in the line.

A reader page follows these rules:

- **Facts in plain text.** The page states each fact plainly. The running text holds no record number and no date of a measurement. It holds no version that a fact was checked against and no history of the page. These stand in the last section, "Sources".
- **"Sources" is last.** It ends with a line such as `Checked against the repository: 2026-12-17.`, which names a day. That day is when someone last compared the whole page with the repository: what is built, the records it rests on, and its links. Whoever sets the date has done that comparison. A sentence that the comparison shows to be wrong is corrected before the date is set. The date does not say that an outside fact was checked again. The page has no lead such as "Read on 2026-12-17".
- **"Not built yet" in words.** Where a thing is planned and not built, the page says "not built yet" where it names the thing. A short section "Not built yet", right before "Sources", may collect these points. The first paragraph of a page about a tool still says how far it is built ([What is built](#what-is-built)).
- **Terms.** Define a term in the sentence where the page first uses it, or link the glossary one time.

## Templates

Each kind of reader page has one shape, so a reader knows where to look.

**An explanation page** (How it works, Learn) answers one question:

1. The title is the question that the page answers. It ends with a question mark.
2. The first paragraph answers the question in at most four sentences.
3. The text stands under `##` headings. There is no `###` heading. A table has at most seven rows.
4. "Not built yet" is optional and short.
5. "Sources" comes last.

**A guide** (Guides) helps a reader finish one task:

1. The title is the task.
2. The lead says what the reader has at the end, and for whom the guide is.
3. "Before you start" says what the reader needs.
4. "Steps" is a numbered list. Each step is in the imperative, holds one action and gives its result.
5. "Check that it worked" says how the reader knows.
6. "If something goes wrong" lists the likely failures and what to do about each.
7. "Sources" comes last.

A guide has no `###` heading. A guide never describes a command that does not exist as if it did ([What is built](#what-is-built)).

**A guide of a goal** (make, renew and so on) is built differently; see [Guides of a goal](#guides-of-a-goal).

**The start page and the case pages** keep their own shape ([Start page and case pages](#start-page-and-case-pages)). A case page fits one screen, the start page shows its first question on one screen. Both have their own blocks and have no "Sources" section. The sentence rules apply to them. A page that only links other pages, such as the Learn index, needs no "Sources" section.

**The design in brief** says what the decision records decide. So it keeps the link to each record in the line, as a reference page does. The other rules of a reader page apply to it, and it ends with "Sources".

## Guides of a goal

One goal, one guide ([record 0023](../decisions/0023-the-site-has-one-menu-and-leads-to-the-goals.md), rules 7 to 9). [Make your GPG key](../guides/make-a-gpg-key.md) is the example.

1. The order is: the title (the name of the goal), "In short", "Where is this?", the empty line `<div data-switches></div>`, the steps, "If it stops" (help codes), "Sources" with what was tested, on which card, and the day.
2. A switch is made by parts: `<div data-place="cards">` (`cards`, `cloud`, `file`, or two with a space) and `<div data-way="app">` or `"cli"`, each with a blank line inside both ends and `</div>`. Without script, on paper and on GitHub every part shows, so each part names itself in a heading or a bold line. A kind of key is never a switch.
3. The app part says what to prepare, what happens, what comes after and when it stops, with two or three pictures of "Try it". The command line part gives each step, its command and what you see.
4. What is built and not yet released is marked `<span data-until="next-release">Not in 0.2.0.</span>`. These marks are removed at the release; search `docs/` for `data-until`. What this version does not hold is a plain `**Not in this version**`.
5. A text that two guides show is its own file in `docs/guides/`, included between `<!-- include: file.md -->` and `<!-- /include -->` with a link to it inside (`site/lib/include.mjs`).

A picture is not in a guide yet: a comment `<!-- picture: <walk> <name> | <caption> -->` says which one belongs there, because the site cannot show a picture file beside a page.

What the new guides take over. The old files stay until the new ones are online.

| New guide | Takes over |
|---|---|
| `make-a-gpg-key` | `main-keys-on-cards`, `personal-openpgp` |
| `make-a-certificate-root` | `company-root-on-two-cards`, `root-adoption`, `prepare-the-cloud-root` |
| `renew` | `re-sign-yearly` |
| `prepare-your-cards` (shared) | `prepare-a-root-card` |
| `a-lost-card` | `lost-root-card` |
| `sign-an-intermediate` | `leaf-keys`, `root-adoption` |
| `replace-a-key` | `rotate-a-key` |
| `end-a-key` | `revoke-a-key` |

## Teaching pages

A Learn or Guides page is written for a reader who is new to PKI and OpenPGP but technically capable. Only [What is a root?](../learn/what-is-a-root.mdx) explains terms such as a key pair, a digest, a signature and a certificate; every other page links to it and does not explain them again. The `teaching-page` skill is the checklist. Judge the page against the mission first ([How we design](/contributing/design/#the-mission-is-the-test)). A Learn page follows the explanation template and a Guides page follows the guide template ([Templates](#templates)).

- **Start from the reader's question or pain,** not from the feature. On a Learn page the title is the question, and the first paragraph answers it. On a guide the title is the task. Then show what goes wrong in the real world, and then the rule. Name the key store or the format before you use its short name.
- **Why before how.** A Learn page gives the reason; a guide gives the steps and links the Learn page that holds the reason.
- **Link the custody chain and the rituals.** Say where in [the custody chain](../learn/custody-chain.md) the page sits, and link the ceremony or guide that carries out what it teaches.
- **Mark a tool that is planned as planned,** in the first paragraph ([What is built](#what-is-built)). Say "not built yet" where the page names the thing.
- Show a transition as numbered steps with the result of each step: what exists now, what an outsider sees.
- A drill states what the learner starts with, what they do, and how they know it worked.
- When a page is moved or renamed, every link to it is updated ([Changing the site](#changing-the-site) says what happens to its old address). A Learn or Guides page reaches the site only if it is in `site/published.txt`.

## Dated and checkable

- Date every claim that can rot: a measurement, a version, a firmware behaviour, a price, the state of an upstream project. The date lets the next reader judge it.
- **Where the date stands.** On a reader page the date and the version stand with the fact's entry in "Sources", and the running text states the fact plainly. The record that decides a point and the history of the page stand there too. A fact from outside keeps the day of its own check in its entry. That day changes only when someone reads the source or runs the measurement again, and not when the page is compared with the repository. On a reference page the date and the version stay in the line, as in "Measured 2026-10-31".
- Every external fact carries a source and an "as of" date. Label each claim while you work: **READ** (you read it in the source), **MEASURED** (you ran it; say where and when) or **UNVERIFIED**. The labels go in the pull request and the research page, with the claim and its source. No UNVERIFIED fact goes on a page of the site: confirm it, or leave it out and open an issue.
- A fetch tool summarises a page. Open the source and check any exact quotation, number or version before you publish it.
- Hardware and price facts name the model, the firmware or revision, the price with its currency, the seller or list it came from, and the day.
- Name the version of a tool or a standard when the claim depends on it.
- Cite the principle or the record for a decision, not the day it was made.

An entry in "Sources" names the fact, its source, the version and the day. For example:

```markdown
- PIN retry limit of the card: read in the maker's manual for firmware 5.7 on 2026-10-31, and measured on a card with that firmware on 2026-11-02.
```

## Instructions

- In guidance for people and agents, prefer soft wording ("prefer", "avoid") and say why. Keep "never" and "must" for the rules that have no exception, such as secrets and the public-content rules.
- Write steps as numbered lists in the imperative.

## Files

- Use the `.yaml` extension for YAML files, not `.yml`. The exceptions are the file names a tool requires: `.github/ISSUE_TEMPLATE/config.yml` and `.yarnrc.yml`. `just check-yaml-ext` checks it.
- After an edit, reflow the paragraph you changed so it keeps the wrapping the file already uses.
- Text files use LF line endings; `.gitattributes` enforces it.

## Changing the site

The `site-change` skill is the checklist for a change to `site/`, `site/public/` or the look of a page. The mechanics of the build, the headers and the deploy are in [Tools, checks and verification](/contributing/tools/#the-site).

- **HSTS is preloaded.** The domain is on the browsers' preload list, with a one-year `max-age`, `includeSubDomains` and `preload`. Never lower the header, never serve a name over plain HTTP, and change the line in `site/public/_headers` only to match the zone.
- **The Content-Security-Policy is `'self'` plus Cloudflare Web Analytics and nothing else:** `https://static.cloudflareinsights.com` in `script-src` and `https://cloudflareinsights.com` in `connect-src`. Inline scripts are listed by hash. Do not widen a directive to make a page work; change the page.
- **The Worker runs first for `/api/*` only.** Every other request is a static asset and never invokes the Worker, which keeps the site off the Free plan's daily Worker request limit. Never widen `assets.run_worker_first` in `site/wrangler.jsonc`, and never turn on Workers Cache. The page script of the live status stays a file of this site (`vite.build.assetsInlineLimit` is 0), so the Content-Security-Policy needs no new entry.
- **No remote assets:** no font, script, image, style or embed from another host. Use inline SVG, or a CC0 icon (for example from simple-icons) inlined and used only to name the product it stands for, or an asset in the repository.
- **Edit links point at the real file.** `site/scripts/sync-content.mjs` writes the "Edit page" URL of each page as `editUrl`, the file `docs/<id>.md` (or `.mdx`), and `site/scripts/check-edit-links.mjs` (run by `check-built.sh`) fails when a link in the built site is not a file in the checkout or not the source of its page. Do not point `editLink.baseUrl` back at `docs/`.
- **A moved or renamed page:** every link to it is updated in the same pull request. An address that was online and leaves gets a forward to the page that took its place ([record 0023](../decisions/0023-the-site-has-one-menu-and-leads-to-the-goals.md), rule 14): one line in `site/public/_redirects`, such as `/demo/ /try/ 301`, and a second line for the old address without its last slash. `site/scripts/check-forwards.mjs` (run by `check-built.sh`) fails when a forward leads to a page that does not exist, or hides a page that does. A file that was never on the site has no page and no forward; a link to it from a published page is a relative link to its file, and the build turns it into a link to the file on GitHub.
- **Link checking is bounded.** `lychee` runs with a timeout, bounded retries, a limit on redirects and a wall-clock `timeout` around the whole run, and with `-v` so a stall names its URL. A host that loops on redirects, such as `www.rfc-editor.org`, is excluded in `lychee.toml`. A job that runs past its usual time is a finding: cancel one run, read its log, fix the bound, then rerun.
- **A strict build fails on one warning.** A slow external fetch is such a warning. Retry that one failure; keep strict mode for everything else.
- **Rerunning an old run uses its old merge commit** and so its old configuration. After a fix lands on `main`, a stuck pull request needs a fresh push or a rebuilt branch ([Branches and pull requests](/contributing/workflow/#rebuild-instead-of-rewriting)).
- **A change you can see is seen.** Build and serve the site, then take screenshots with headless Chrome at 1440 px and 390 px wide, in the light and the dark theme. Look at all four and fix what is off before the pull request. There is no horizontal scroll at 375 px.
- **After every deploy,** check with `curl`: the page answers 200, the old address of a page that left answers 301 and names the new address, and the `Strict-Transport-Security` and `Content-Security-Policy` headers are intact.
