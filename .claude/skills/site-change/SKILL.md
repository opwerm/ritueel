---
name: site-change
description: Use when changing the ritueel site itself, not just a page's words - files in site/, site/public/ (headers), the theme, the start page or a section's first screen, the link check, or the deploy workflow.
---

Read "Changing the site" in `docs/contributing/pages.md` and follow it, with "The site" in `docs/contributing/tools.md` for how the build, the headers and the deploy work. Judge the change against the mission in `docs/contributing/design.md`.

Checklist:

- [ ] HSTS in `site/public/_headers` is not lowered (one year, `includeSubDomains`, `preload`), and no name is served over plain HTTP.
- [ ] The Content-Security-Policy stays `'self'` plus Cloudflare Web Analytics only: `https://static.cloudflareinsights.com` in `script-src` and `https://cloudflareinsights.com` in `connect-src`. Inline scripts are listed by hash; `site/scripts/check-csp.mjs` passes.
- [ ] No remote asset: no font, script, image, style or embed from another host. Inline SVG, or a CC0 icon (simple-icons) inlined and used nominatively, or a file in the repository.
- [ ] Every link to a moved or renamed page is updated in the same pull request. An address that was online and leaves gets a forward in `site/public/_redirects` to the page that took its place, once with and once without the last slash. A file that was never on the site gets none. `site/scripts/check-forwards.mjs` passes.
- [ ] The link check stays bounded: `lychee` with a timeout, bounded retries and redirects, a wall-clock `timeout` around the run, and `-v`. A host that loops on redirects is excluded in `lychee.toml`. A job that runs long is a finding, not a rerun.
- [ ] A page is `.md`; `.mdx` is only for a page that places components ("Page format" in `docs/contributing/pages.md`, checked by `just check-mdx-pages`).
- [ ] The start page and each case page follow "Start page and case pages" in `docs/contributing/pages.md`. Pain-first prose belongs in the Learn pages.
- [ ] You built the site, served it, and took screenshots with headless Chrome at 1440 px and 390 px, in light and dark. You looked at all four, fixed what was off, and found no horizontal scroll at 375 px. Say so in the pull request.
- [ ] `devbox run -- just site-lint`, `site-build` and `check-rules` pass; CI is green.
- [ ] After the merge and when the Site deploy is green, check with `curl` and report the result:

  ```sh
  curl -sI https://ritueel.id/learn/ | grep -iE '^(HTTP|strict-transport-security|content-security-policy)'
  curl -s -o /dev/null -w '%{http_code}\n' https://ritueel.id/<new-path>/
  curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' https://ritueel.id/<old-path>/
  ```

  The page answers 200, each moved page answers 200 at its new address, each old address answers 301 and names the new one, and both headers are intact.
