#!/usr/bin/env bash
# What the built site must contain, checked in site/dist (or the directory given, relative to
# the repository root). Each check fails closed: a missing file or an empty match is a failure.
#
# usage: site/scripts/check-built.sh [dist]
set -euo pipefail
cd "$(dirname "$0")/../.."
dist=${1:-site/dist}
fail=0
bad() { echo "check-built: $*" >&2; fail=1; }

# The pages of site/published.txt (the five case pages, Install, the two overviews, the fourteen guides, the seven
# pages of Understand, How it works, the glossary, the roadmap, what was tested on real cards, the design, the
# hand-off contract, the help codes), the short page of the commands, the pages made in src/pages, and "Try it".
for f in index.html 404.html sitemap-index.xml robots.txt \
         install/index.html guides/index.html learn/index.html reference/commands/index.html \
         pki/index.html sign-releases/index.html commits/index.html ssh/index.html logins/index.html \
         guides/openpgp-sign-git/index.html guides/openpgp-sign-releases/index.html \
         guides/openpgp-ssh-authentication/index.html guides/make-a-recovery-pair/index.html \
         guides/make-a-gpg-key/index.html guides/make-a-certificate-root/index.html guides/sign-an-intermediate/index.html \
         guides/publish-your-key/index.html guides/renew/index.html guides/add-a-card/index.html guides/a-lost-card/index.html \
         guides/replace-a-key/index.html guides/end-a-key/index.html guides/practise/index.html \
         learn/what-is-a-root/index.html learn/life-of-a-root/index.html \
         learn/choosing-where-a-root-lives/index.html learn/chain-private-pki/index.html \
         learn/chain-openpgp/index.html learn/chain-ssh/index.html learn/revoke/index.html \
         how-it-works/index.html glossary/index.html roadmap/index.html tested/index.html reference/hand-off-contract/index.html \
         help/index.html design/index.html about/index.html status/index.html \
         try/index.html try/scheme.js try/favicon.svg try/THIRD-PARTY-LICENSES.md; do
  [ -s "$dist/$f" ] || bad "missing or empty: $f"
done

# Every page leads to About and to tsarev.id.
node site/scripts/check-about.mjs "$dist" || bad "a page does not lead to About or to tsarev.id"

# The five entries of the menu (site/lib/menu.mjs) stand in the header of every page of the site.
# "Try it" is an app of its own, and ritueel/index.html is the page the Go tool reads.
menu_pages=0
while IFS= read -r page; do
  menu_pages=$((menu_pages + 1))
  header=$(tr '\n' ' ' < "$page" | sed -e 's/.*<header\b//' -e 's/<\/header>.*//')
  for href in /guides/ /learn/ /try/ /status/ /about/; do
    grep -qF "href=\"$href\"" <<<"$header" || bad "${page#"$dist"/} has no menu entry $href in its header"
  done
done < <(find "$dist" -name '*.html' -not -path "$dist/try/*" -not -path "$dist/ritueel/*" -not -path "$dist/pagefind/*")
[ "$menu_pages" -ge 20 ] || bad "only $menu_pages pages were checked for the menu"

# Nothing else of docs/ is built: a page of an address that list-unpublished.mjs names (a file of
# docs/ that site/published.txt does not list) has no HTML page and no sitemap entry.
unpublished=$(node site/scripts/list-unpublished.mjs) || bad "site/scripts/list-unpublished.mjs failed"
[ -n "$unpublished" ] || bad "list-unpublished.mjs names no unpublished page, so the check of unpublished pages proves nothing"
ls "$dist"/sitemap-*.xml >/dev/null 2>&1 || bad "no sitemap file in $dist"
grep -qF '<loc>https://ritueel.id/learn/revoke/</loc>' "$dist"/sitemap-*.xml 2>/dev/null || bad "the sitemap lacks https://ritueel.id/learn/revoke/"
while read -r addr; do
  [ -n "$addr" ] || continue
  [ ! -e "$dist${addr%/}/index.html" ] || bad "an unpublished page is built: $addr"
  if grep -qF "<loc>https://ritueel.id$addr</loc>" "$dist"/sitemap-*.xml 2>/dev/null; then bad "the sitemap lists an unpublished page: $addr"; fi
done <<< "$unpublished"

# The figures (site/figures, placed by <Figure>) reached the output: a figure page holds its <figure>
# and drawings that are images with a label, and none of the drawings keeps its text in the search.
# (Starlight's own icons are <svg> too, so the check names the drawings by role="img".)
for f in how-it-works/index.html learn/what-is-a-root/index.html learn/choosing-where-a-root-lives/index.html; do
  [ -s "$dist/$f" ] || continue
  grep -q '<figure class="fig ' "$dist/$f" || bad "$f has no figure"
  [ "$(grep -o '<svg[^>]* role="img"[^>]* data-pagefind-ignore' "$dist/$f" | wc -l)" -ge 1 ] || bad "$f has no drawing with role=img and data-pagefind-ignore (did a sanitizer drop them?)"
  if grep -Eo '<svg[^>]* (class="fig-[a-z]+" )?viewBox="[^"]*"[^>]*>' "$dist/$f" | grep -v 'role="img"' | grep -q 'viewBox="0 0 \(280 224\|760\|360\)'; then bad "$f has a drawing without role=img"; fi
done

# The case pages (docs/pki.md and four more): each holds the blocks of a case page that site/lib/parts.mjs
# makes (the pain first, and "Read next"), has no side menu and no table of contents, and links the
# table of its case on the status page (the next block reads the cases from docs/coverage.yaml).
for f in pki sign-releases commits ssh logins; do
  page="$dist/$f/index.html"
  [ -s "$page" ] || continue
  grep -q '<section class="lp-part lp-pain"' "$page" || bad "$f/ has no block lp-pain: is flow: landing in its front matter, and does site/lib/parts.mjs run?"
  grep -q '<section class="lp-part lp-read"' "$page" || bad "$f/ has no block lp-read"
  ! grep -q 'data-has-sidebar' "$page" || bad "$f/ has a side menu; a case page stands alone"
done

# A page with a list of headings holds Starlight's "On this page" (the dropdown and the column), and a
# page with `flow: rows` in its front matter holds its parts (site/lib/parts.mjs wraps them; the page
# has more than one).
for f in design/index.html reference/hand-off-contract/index.html; do
  grep -q 'mobile-starlight-toc' "$dist/$f" && grep -q '<starlight-toc' "$dist/$f" || bad "$f lacks the dropdown or the column of \"On this page\""
done
[ "$(grep -o '<section class="ritueel-part"' "$dist/design/index.html" | wc -l)" -ge 2 ] || bad "design/ has no parts: is flow: rows in docs/design.md, and does site/lib/parts.mjs run?"
for f in glossary/index.html learn/what-is-a-root/index.html; do
  ! grep -q '<section class="ritueel-part"' "$dist/$f" || bad "$f has parts but asks for no flow: rows"
done

# Search: Pagefind's index and its entry point.
[ -s "$dist/pagefind/pagefind.js" ] || bad "no Pagefind entry point in $dist/pagefind"
[ -n "$(ls "$dist"/pagefind/index 2>/dev/null)" ] || bad "no Pagefind index shards in $dist/pagefind/index"

# Response headers (CSP and the rest): the Worker serves them from _headers.
[ -s "$dist/_headers" ] || bad "no _headers: site/public/_headers did not reach the output"
site/scripts/check-csp.mjs "$dist" || bad "the Content-Security-Policy does not match the pages (above)"

# "Try it", the app with made-up cards (ui/, built by `just ui-try-site` into site/public/try): its page
# names its files under /try/ and says that the cards are made up, and no file of it names a host other
# than the few that are text or a link a person follows, not requests: XML namespaces, the pages React and
# MUI name in an error message, GitHub's settings, Tailwind's licence banner. Its links into this site are
# paths, so they stay on the site that served it.
# (`ui/scripts/check-try.mjs` checks the bundle and the policy of the page, and check-csp.mjs above
# that the headers of the site allow what the page needs.)
if [ -s "$dist/try/index.html" ]; then
  grep -q 'src="/try/assets/' "$dist/try/index.html" || bad "try/index.html does not load its bundle from /try/assets/ (is the base path /try/?)"
  [ -n "$(ls "$dist"/try/assets/*.js 2>/dev/null)" ] || bad "no script under try/assets/"
  if grep -rEoh 'https?://[A-Za-z0-9.-]+' "$dist"/try/assets "$dist/try/index.html" | sort -u | grep -Evx 'https?://(www\.w3\.org|mui\.com|react\.dev|github\.com|tailwindcss\.com)'; then
    bad "the files of \"Try it\" name a host other than those of its allow-list (above)"
  fi
fi

# The old demo is no longer part of the site; its address is a forward.
[ ! -e "$dist/demo" ] || bad "demo/ is built: delete the old build product site/public/demo and build again"

# Fingerprinted assets (/_astro/*, content-hashed file names) are cached for a year and nothing
# else is: the immutable Cache-Control must sit under /_astro/* and under no other path.
awk '
  /^[^ \t#]/ { path = $0; next }
  /^[ \t]+[Cc]ache-[Cc]ontrol:/ {
    v = $0; sub(/^[ \t]+[Cc]ache-[Cc]ontrol:[ \t]*/, "", v); sub(/[ \t\r]+$/, "", v)
    if (v ~ /immutable/) {
      if (path == "/_astro/*" && v == "public, max-age=31536000, immutable") ok = 1
      else stray = 1
    }
  }
  END { exit (ok && !stray) ? 0 : 1 }
' "$dist/_headers" || bad "$dist/_headers must give /_astro/* (and only it) 'Cache-Control: public, max-age=31536000, immutable'"

# The Worker configuration: neither workers.dev nor preview URLs; no routes, account or zone (those
# live outside this repository); the Worker runs first for /api/* and nothing else; one cron; and
# exactly one KV binding, STATUS, with the placeholder id (the real one is put in at the deploy by
# site/scripts/deploy-config.mjs, from a secret).
cfg=site/wrangler.jsonc
grep -q '"workers_dev": false' "$cfg" || bad "$cfg does not set workers_dev false"
grep -q '"preview_urls": false' "$cfg" || bad "$cfg does not set preview_urls false"
if grep -Eq '^\s*"(routes?|account_id|zone_id)"' "$cfg"; then
  bad "$cfg declares routes or an account; those live outside this repository"
fi
grep -Eq '^\s*"run_worker_first": \["/api/\*"\]' "$cfg" || bad "$cfg must run the Worker first for /api/* only (assets.run_worker_first)"
if grep -Eq '"run_worker_first": *(true|\[[^]]*"/\*")' "$cfg"; then bad "$cfg runs the Worker first for more than /api/*: static traffic would count against the Worker request limit"; fi
grep -Eq '^\s*"main": "src/worker/index.ts"' "$cfg" || bad "$cfg does not name the Worker's code as main"
[ "$(grep -cE '^\s*\{ "binding": "STATUS", "id": "0{32}" \}' "$cfg")" -eq 1 ] || bad "$cfg must declare exactly one KV namespace, STATUS, with the placeholder id"
if grep -E '"id": "[0-9a-f]{32}"' "$cfg" | grep -Evq '"id": "0{32}"'; then bad "$cfg holds a KV namespace id; the id is a secret of the deploy environment"; fi
grep -Eq '"crons": \["[^"]+"\]' "$cfg" || bad "$cfg has no cron trigger"

# The roadmap as the Worker reads it (/data/status.json) and the live status page: a container for
# every part the Worker's fragment has, the note, and the script as a file of this site, not inline.
if [ -s "$dist/data/status.json" ]; then
  want=$(grep -cE '^\| \*\*M[0-9]+:' docs/roadmap.md || true)
  have=$(grep -c '"key": "M[0-9]*"' "$dist/data/status.json" || true)
  { [ "$want" -gt 0 ] && [ "$want" -eq "$have" ]; } || bad "data/status.json has $have milestones; docs/roadmap.md has $want milestone rows"
else
  bad "missing or empty: data/status.json"
fi
if [ -s "$dist/status/index.html" ]; then
  for part in cards issues checks; do
    grep -q "data-live-part=\"$part\"" "$dist/status/index.html" || bad "status/index.html has no live part $part"
  done
  grep -q 'data-live-src="/api/status/live/"' "$dist/status/index.html" || bad "status/index.html has no live source"
  grep -q 'data-live-note' "$dist/status/index.html" || bad "status/index.html has no live note"
  grep -Eq '<script[^>]* src="/_astro/[^"]*"' "$dist/status/index.html" || bad "status/index.html loads no script from /_astro/ (the live script must be a file of this site)"
fi

# "Edit page" links: each one is a file in this checkout (and the page's own source).
site/scripts/check-edit-links.mjs "$dist" || bad "an edit link does not point at its file in the repository (above)"

# The decision records have no page: nothing is built under decisions/ (the design page says what
# the records decide).
[ ! -e "$dist/decisions" ] || bad "decisions/ is built: the records have no pages"

# The forwards (site/public/_redirects): each one leads from an address without a page to a page that
# exists, and the address of the old demo has one.
node site/scripts/check-forwards.mjs "$dist" || bad "a forward of _redirects does not lead to a page (above)"
grep -qE '^/demo/ /try/ 301$' "$dist/_redirects" 2>/dev/null || bad "_redirects does not forward /demo/ to /try/"

# The links of the built pages into the repository (the files the pages link on GitHub, the ones the
# sync resolved among them): each file exists, and each #anchor of a Markdown file is one of its headings.
site/scripts/check-github-links.mjs "$dist" || bad "a link into the repository on GitHub names a missing file or heading (above)"

# No link of a built page names a Markdown file by its path: the sync resolves every such link into
# the page's address or into an address on GitHub, so an href that ends in .md or .mdx (and an
# optional #fragment) is only allowed when it is an address on another host.
if bare=$(grep -rEo 'href="[^"]*\.mdx?(#[^"]*)?"' "$dist" --include='*.html' | grep -Ev 'href="https?://'); then
  echo "$bare" >&2
  bad "a built page links a Markdown file by its path (above, file and value); the sync should have resolved it"
fi

# The project status page: a card for every milestone row of the roadmap.
if [ -s "$dist/status/index.html" ]; then
  want=$(grep -cE '^\| \*\*M[0-9]+:' docs/roadmap.md || true)
  have=$(grep -o 'data-milestone="M[0-9]*"' "$dist/status/index.html" | sort -u | wc -l)
  { [ "$want" -gt 0 ] && [ "$want" -eq "$have" ]; } || bad "status/index.html has $have milestone cards; docs/roadmap.md has $want milestone rows"
  grep -q 'data-github="\(available\|unavailable\)"' "$dist/status/index.html" || bad "status/index.html does not say whether the issues were read"
fi

# The tables of the status page (docs/coverage.yaml): one heading for each case of the data file, in
# order, and the states of the legend, each as a shipped badge. The ids are the anchors /status/#case-N
# that the case pages link: each case page links the table of its own case, and every /status/#anchor
# that a built page links is an id of the status page. The link validator does not check these links
# (the status page is made in src/pages and is excluded from it), so a wrong id would fail nowhere else.
if [ -s "$dist/status/index.html" ]; then
  want=$(grep -c '^  kind: case$' docs/coverage.yaml || true)
  have=$(grep -o '<h2 id="case-[0-9]*"' "$dist/status/index.html" | wc -l)
  { [ "$want" -gt 0 ] && [ "$want" -eq "$have" ]; } || bad "status/index.html has $have case headings (h2 id=case-N); docs/coverage.yaml has $want cases"
  for n in $(seq 1 "$want"); do
    grep -q "<h2 id=\"case-$n\"" "$dist/status/index.html" || bad "status/index.html has no heading for case $n"
  done
  grep -q '<h2 id="the-states"' "$dist/status/index.html" || bad "status/index.html has no section \"The states\""
  states=$(awk '/^  states:/ { s = 1; next } /^- id:/ { s = 0 } s && /^    - id: / { n++ } END { print n + 0 }' docs/coverage.yaml)
  [ "$states" -gt 0 ] || bad "docs/coverage.yaml has no state in its legend"
  [ "$(grep -o '<th scope="row"><span class="sl-badge' "$dist/status/index.html" | wc -l)" -eq "$states" ] || bad "status/index.html does not show each of the $states states of the legend as a badge in \"The states\""
  cases=0
  while read -r number page; do
    [ -n "$number" ] || continue
    cases=$((cases + 1))
    [ -s "$dist${page}index.html" ] || { bad "the page $page of case $number is not built"; continue; }
    grep -q "href=\"/status/#case-$number\"" "$dist${page}index.html" || bad "${page#/} does not link the table of its case, /status/#case-$number"
  done < <(awk '/^  number: / { n = $2 } /^  page: / { print n, $2 }' docs/coverage.yaml)
  [ "$cases" -eq "$want" ] || bad "docs/coverage.yaml names $cases case pages for $want cases"
  while read -r anchor; do
    [ -n "$anchor" ] || continue
    grep -q "id=\"$anchor\"" "$dist/status/index.html" || bad "a page links /status/#$anchor, which is no id of the status page"
  done < <(grep -rhoE 'href="/status/#[A-Za-z0-9_-]+"' "$dist" --include=index.html | sed -E 's/.*#([^"]+)"/\1/' | sort -u)
fi

# The landing page says that ritueel is in test and that its newest version is an unsigned pre-release.
released=$(node -e 'import("./site/lib/release.mjs").then((m) => console.log(`${m.RELEASE.version} of ${m.RELEASE.date}`))')
grep -qF "It is in test, version $released, and nobody outside has reviewed it." "$dist/index.html" || bad "the landing page lacks the status paragraph"

[ "$fail" -eq 0 ] || exit 1
echo "check-built: ok ($(find "$dist" -name '*.html' | wc -l) HTML files)"
