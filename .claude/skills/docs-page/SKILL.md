---
name: docs-page
description: Use when creating or editing a page of the ritueel site under docs/ (not docs/decisions/), including how it says what is built, asides and diagrams.
---

Read `docs/contributing/pages.md` and follow it. For any name, address or id, also read `docs/contributing/public-content.md`.

Checklist:

- [ ] A published page has no front matter and its first line is `# Title`. Its entry in `site/pages.mjs` has a `description` of 40 to 160 characters.
- [ ] The first paragraph of a page about a tool says how far it is built, as the page describes.
- [ ] Agreed, proposed and open points are marked the way the page describes.
- [ ] A page is `.md`; `.mdx` is only for a page that places components ("Page format" in `docs/contributing/pages.md`, checked by `just check-mdx-pages`).
- [ ] Diagrams keep to the size limits on the page.
- [ ] A Learn or Guides page also follows the `teaching-page` skill; a change to `site/` follows `site-change`.
- [ ] Every external fact has a source and a date, and no unverified fact is on the page.
- [ ] Links to other pages are relative links to the Markdown file (`../glossary.md#root`), and the file exists. A page is published only by a line in `site/published.txt`; a link to an unpublished file opens it on GitHub.
- [ ] `devbox run -- just check` passes; then follow `docs/contributing/workflow.md`.
