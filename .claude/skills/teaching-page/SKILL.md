---
name: teaching-page
description: Use when writing or rewriting a Learn or Guides page of the ritueel site, or any page that teaches how to run a root, a ceremony or a transition. Covers the reader, sourcing, dating and links.
---

Read "Teaching pages", "Dated and checkable", "Plain and short", "Reader pages and reference pages" and "Templates" in `docs/contributing/pages.md` and follow them. Judge the page against the mission in `docs/contributing/design.md` first: it teaches before any tool, and the person stays in charge. For any name, address or id, also read `docs/contributing/public-content.md`.

Checklist:

- [ ] The reader is new to PKI and OpenPGP but technically capable. Explain the root, not the hash.
- [ ] It starts from the reader's question or pain, before the rule. A Learn page follows the explanation template: the title is the question, and the first paragraph answers it in at most four sentences. A guide follows the guide template: the title is the task.
- [ ] The reason comes before the steps. A guide links the Learn page that holds the reason.
- [ ] Sentences have about 20 words and never more than 25; `just site-writing` lists the long ones. There is no `###` heading and no code in the running text.
- [ ] "Not built yet" (optional) and "Sources" close the page, and "Sources" ends with `Checked against the repository: <date>.`, set after you compared the page with the repository. Learn index pages that only link need no "Sources".
- [ ] Every external fact has a source and an "as of" date. On the page they stand in "Sources", with the fact's entry, and not in the running text. Each claim is labelled READ, MEASURED or UNVERIFIED in the pull request, with its source. Exact quotations and numbers were checked in the source, not in a fetch summary.
- [ ] No UNVERIFIED fact is on the page: it is confirmed, or left out with an issue.
- [ ] It says where it sits in `docs/learn/custody-chain.md` and links the ceremony or guide that carries out what it teaches.
- [ ] A tool or a store that is not built is marked planned, in the first paragraph, and called "not built yet" where the page names it; a guide never describes a missing command as if it existed.
- [ ] Hardware and price facts give the model, the revision, the price with its currency, the source and the day, in "Sources".
- [ ] A drill says what the learner starts with, what they do and how they know it worked, on test keys.
- [ ] If the page moved or was renamed, every link to it is updated. When its old address was online, that address has a forward in `site/public/_redirects` to the page that took its place.
- [ ] A page is `.md`; `.mdx` is only for a page that places components ("Page format" in `docs/contributing/pages.md`, checked by `just check-mdx-pages`).
- [ ] A published page has no front matter and its first line is `# Title`; its entry in `site/pages.mjs` has a `description` of 40 to 160 characters. Links to pages are relative paths to the file, such as `../glossary.md#root`.
- [ ] `devbox run -- just check-rules`, `site-lint` and `site-build` pass; then follow `docs/contributing/workflow.md`.
