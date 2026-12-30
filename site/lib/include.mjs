// One text for one thing: a part that two guides show is written once, in its own file, and each
// guide includes it between two comments:
//
//   <!-- include: prepare-your-cards.md -->
//   [Prepare your cards](prepare-your-cards.md)
//   <!-- /include -->
//
// On GitHub a comment does not show, so a reader there sees the link. The sync puts the text of the
// file, without its first heading, in the place of the three, before it resolves the links. The file
// stands in the folder of the page, so that its own links mean the same there.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const BLOCK = /^<!-- include: (\S+) -->\n[\s\S]*?^<!-- \/include -->$/gm;

/** The text of the file without its `# Title` line and the blank lines around. */
export function bodyOf(text, name) {
  const m = /^\s*# [^\n]*\n\s*/.exec(text);
  if (!m) throw new Error(`${name}: the first line of an included file is its title ("# Title")`);
  return text.slice(m[0].length).trimEnd();
}

/** The page with each include block replaced. `file` is the page's path relative to docs/. */
export function expandIncludes(text, file, docs) {
  const out = text.replace(BLOCK, (_, name) => {
    if (!/^[a-z0-9-]+\.md$/.test(name)) throw new Error(`${file}: include: ${name} is not the name of a file in the same folder`);
    return bodyOf(readFileSync(join(docs, dirname(file), name), 'utf8'), name);
  });
  if (/^<!-- \/?include\b/m.test(out)) throw new Error(`${file}: an include block is not complete`);
  return out;
}
