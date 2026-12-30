// What each page of the built site must hold so that a visitor finds who maintains the project:
// the link "About" in the header and the line with https://tsarev.id in the footer.
// "Try it" (/try/) is an app of its own (ui/) with its own check.
export function aboutProblems(html) {
  const problems = [];
  const header = /<header\b[^>]*>([\s\S]*?)<\/header>/.exec(html)?.[1] ?? '';
  if (!/<a\b[^>]*\bhref="\/about\/"[^>]*>\s*About\s*<\/a>/.test(header)) problems.push('no link "About" in the header');
  const footer = /<footer\b[^>]*>([\s\S]*?)<\/footer>/.exec(html)?.[1] ?? '';
  const line = /<p\b[^>]*class="maintained-by"[^>]*>([\s\S]*?)<\/p>/.exec(footer)?.[1] ?? '';
  if (!/<a\b[^>]*\bhref="https:\/\/tsarev\.id"/.test(line)) problems.push('no line with a link to https://tsarev.id in the footer');
  return problems;
}
