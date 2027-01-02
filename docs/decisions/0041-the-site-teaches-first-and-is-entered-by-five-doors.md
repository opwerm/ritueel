# 0041 — The site teaches first, and a reader enters it by five doors

**Status:** Accepted
**Date:** 2027-01-02

## Decision

1. ritueel helps people learn and use their security with the right tool. A security key is one of several tools, beside a password manager, passkeys, a cloud key, and a locked file with paper. This amends rules 2 and 18 of [record 0001](0001-what-ritueel-is.md).
2. Every page has the same menu with five entries: Learn, Guides, The program, Lost a key? and About. On a phone, "Lost a key?" stays in the top bar, and the menu button shows the other four first. This replaces rule 2 of [record 0023](0023-the-site-has-one-menu-and-leads-to-the-goals.md) and amends its rule 3.
3. "Lost a key?" opens one guide for a lost key or card, which first asks which key it was.
4. The front page has five doors: "I want to protect my accounts", "My security key just arrived", "We are a small company", "I sign code or run our certificates" and "I am curious". The program and its goals stand below the doors. This replaces rule 1 of record 0023 and amends rules 18 and 35 of record 0001.
5. The overview of Learn shows which tool fits which job. The overview of Guides starts with the guides for a person's accounts, which need no program. This replaces rule 4 of record 0023 and amends rule 27 of record 0001.
6. The page "The program" says what ritueel is, what works and how to get it. It leads to Try it, Install, Status, How it works and the four cases of people who came for the program. This amends rule 3 of record 0023 and rule 35 of record 0001.
7. The page "Do I need a security key?" takes the place of the case page on a person's own logins, and the old address forwards to it. This amends rule 35 of record 0001.
8. A page is also online when a reader needs it behind one of the five doors. This amends rule 12 of record 0023.
9. Short pages on passkeys and on cloud keys may go online. This amends rule 13 of record 0023 and rule 22 of record 0001.
10. A page says "security key, such as a YubiKey" at the first mention, and "security key" after it. This amends rule 21 of record 0001.
11. No page names a price of a key. This amends rule 21 of record 0001.
12. No page for users names a decision record or its number. Only the design in brief, reference pages and contributor pages link to records.
13. A teaching page needs no program, and the program uses the same words as the page. The page names a goal of the program only at its end, in one line.
14. The guide for the first hour with a new security key goes online with its general steps first. The steps for one company go online only after a real test with an account and two keys, and they show the day of the test. This amends rule 10 of record 0023.

## Why

- A walk through the site with five kinds of reader showed that three of them had no question about a root key. For them the site was one short page with no steps.
- Most of these readers need a password manager or passkeys first, and some need no security key yet. A teacher says so.
- A lost key comes without warning, often on a phone. The menu word leads there in one click.
- A step that nobody has tried can lock a person out of every account.

## What it costs

- New pages must be written and kept true, and the steps of each company change within months.
- "Try it" and "Status" go one level deeper. A reader who came for the program scrolls further on the front page.
- Each company needs a real account and two keys before its steps appear, so the guide starts with few companies.
- These texts must follow: the about page, the pages on contributing about pages, the design in brief, the glossary, `GOVERNANCE.md` and `site/published.txt`.

## Roads not taken

- **Keep the menu of record 0023 and add the doors.** Less work, but two of five words are about the project, and no word is for a beginner.
- **A menu by reader: for me, for my company, for the curious.** A fast "this is for me", but one reader fits two and pages stand twice.
- **A menu by tool.** It shows the mission in one line, but it asks for the knowledge that the site wants to teach.
- **A menu by goal only.** Good for a person who knows the goal, but many readers have none yet.
- **All company steps at once, marked "not tested".** Help sooner, but a wrong step can lock a person out.
- **The first-hour guide only with the goal in the program.** One piece of work, but readers wait months, and the guide needs no program.

## Not yet proven or only proposed

None.
