import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import {
  OTHER_ADDRESSES,
  addressOf,
  githubUrl,
  isPublished,
  isRecord,
  publishedDocs,
  repoRoot,
  unpublishedFiles,
} from '../lib/published.mjs';

// A checkout with these docs files and this site/published.txt.
function tree(files, list) {
  const root = mkdtempSync(join(tmpdir(), 'published-'));
  for (const f of ['decisions/0001-a.md', 'decisions/0000-template.md', ...files]) {
    mkdirSync(dirname(join(root, 'docs', f)), { recursive: true });
    writeFileSync(join(root, 'docs', f), '# x\n');
  }
  mkdirSync(join(root, 'site'), { recursive: true });
  writeFileSync(join(root, 'site', 'published.txt'), list);
  return root;
}

test('the real allowlist parses, names only files, and lists no record', () => {
  const list = publishedDocs();
  assert.ok(list.length >= 15, `only ${list.length} pages are listed`);
  for (const f of list) assert.ok(!isRecord(f), `${f} is a record`);
  assert.ok(list.includes('index.mdx') && list.includes('glossary.md') && list.includes('reference/hand-off-contract.md'));
});

test('addresses', () => {
  assert.equal(addressOf('index.mdx'), '/');
  assert.equal(addressOf('learn/index.md'), '/learn/');
  assert.equal(addressOf('roadmap.md'), '/roadmap/');
  assert.equal(addressOf('contributing/tools.md'), '/contributing/tools/');
  assert.equal(githubUrl('learn/revoke.md'), 'https://github.com/truvity/ritueel/blob/main/docs/learn/revoke.md');
});

test('records are not published, nor is the template, and the list decides the rest', () => {
  const root = tree(['index.mdx', 'learn/a.md', 'learn/b.md'], '# c\nindex.mdx\n\nlearn/a.md\n');
  try {
    assert.deepEqual(publishedDocs(root), ['index.mdx', 'learn/a.md']);
    assert.ok(isPublished('learn/a.md', root));
    assert.ok(!isPublished('learn/b.md', root));
    assert.ok(!isPublished('decisions/0001-a.md', root));
    assert.ok(!isPublished('decisions/0000-template.md', root));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

for (const [name, list, message] of [
  ['a duplicate', 'index.mdx\nindex.mdx\n', /listed twice/],
  ['a missing file', 'index.mdx\nlearn/none.md\n', /not a file of docs/],
  ['a record', 'decisions/0001-a.md\n', /decision record/],
  ['an underscore name', '_x.md\n', /underscore/],
]) {
  test(`the list refuses ${name}`, () => {
    const root = tree(['index.mdx', '_x.md'], list);
    try {
      assert.throws(() => publishedDocs(root), message);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
}

// Files that are never a page: a record, the decisions README, a path under decisions/, and a
// path with a part that starts with an underscore.
const NEVER_A_PAGE = [
  'decisions/README.md',
  'decisions/0002-b.md',
  'decisions/notes/extra.md',
  '_private.md',
  'learn/_draft.md',
  '_shared/learn/x.md',
];

test('unpublishedFiles: a listed file is not returned, an unlisted one is', () => {
  const root = tree(['index.mdx', 'learn/a.md', 'learn/b.md'], 'index.mdx\nlearn/a.md\n');
  try {
    const out = unpublishedFiles(root);
    assert.ok(!out.includes('index.mdx'));
    assert.ok(!out.includes('learn/a.md'));
    assert.deepEqual(out, ['learn/b.md']);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('unpublishedFiles follows the list: the other file is returned when the list changes', () => {
  const files = ['index.mdx', 'learn/a.md', 'learn/b.md'];
  const one = tree(files, 'index.mdx\nlearn/a.md\n');
  const two = tree(files, 'index.mdx\nlearn/b.md\n');
  try {
    assert.deepEqual(unpublishedFiles(one), ['learn/b.md']);
    assert.deepEqual(unpublishedFiles(two), ['learn/a.md']);
  } finally {
    rmSync(one, { recursive: true, force: true });
    rmSync(two, { recursive: true, force: true });
  }
});

test('unpublishedFiles returns nothing when every page is listed; a comment or an empty line lists nothing', () => {
  const root = tree(['index.mdx', 'learn/a.md'], '# a comment\n\nindex.mdx\n\nlearn/a.md\n');
  try {
    assert.deepEqual(unpublishedFiles(root), []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('unpublishedFiles leaves out the records, the decisions README and the template', () => {
  // The tree helper adds decisions/0001-a.md and decisions/0000-template.md itself.
  const root = tree(
    ['index.mdx', 'learn/index.md', 'learn/a.md', 'learn/b.md', 'reference/c.md', 'reference/index.md', 'contributing.md', 'decisions/README.md'],
    'index.mdx\nlearn/index.md\nlearn/a.md\n',
  );
  try {
    assert.deepEqual(unpublishedFiles(root), ['contributing.md', 'learn/b.md', 'reference/c.md', 'reference/index.md']);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('unpublishedFiles leaves out a record, anything under decisions/ and a path with a part that starts with an underscore', () => {
  const root = tree(['index.mdx', 'learn/b.md', ...NEVER_A_PAGE], 'index.mdx\n');
  try {
    const out = unpublishedFiles(root);
    assert.deepEqual(out, ['learn/b.md']);
    for (const f of [...NEVER_A_PAGE, 'decisions/0001-a.md', 'decisions/0000-template.md']) {
      assert.ok(!out.includes(f), `${f} is returned`);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('unpublishedFiles: an underscore inside a name is not a part that starts with one', () => {
  const root = tree(['index.mdx', 'learn/a_b.md', 'learn/c_/d.md'], 'index.mdx\n');
  try {
    assert.deepEqual(unpublishedFiles(root), ['learn/a_b.md', 'learn/c_/d.md']);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('unpublishedFiles: the order is the sorted order of the paths, whatever the order they were made in', () => {
  // docsFiles sorts with the default string order (by UTF-16 code unit: a capital before a
  // lower-case letter, "/" before a letter); unpublishedFiles keeps that order.
  const made = ['zeta.md', 'learn/b.md', 'Alpha.md', 'learn/a.md', 'contributing/tools.md', 'alpha.md', 'learn/index.md'];
  const expected = ['Alpha.md', 'alpha.md', 'contributing/tools.md', 'learn/a.md', 'learn/b.md', 'learn/index.md', 'zeta.md'];
  const forward = tree(['index.mdx', ...made], 'index.mdx\n');
  const backward = tree(['index.mdx', ...[...made].reverse()], 'index.mdx\n');
  try {
    assert.deepEqual(unpublishedFiles(forward), expected);
    assert.deepEqual(unpublishedFiles(backward), expected);
  } finally {
    rmSync(forward, { recursive: true, force: true });
    rmSync(backward, { recursive: true, force: true });
  }
});

test('the real repository: no unpublished address is on site/published.txt, and there are some', () => {
  const root = repoRoot();
  const out = unpublishedFiles();
  assert.ok(out.length > 0, 'the list of unpublished files is empty');
  const lines = new Set(
    readFileSync(join(root, 'site', 'published.txt'), 'utf8')
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l !== '' && !l.startsWith('#')),
  );
  const live = new Set([...OTHER_ADDRESSES, ...publishedDocs(root).map(addressOf)]);
  for (const f of out) {
    assert.ok(!lines.has(f), `${f} is a line of site/published.txt`);
    assert.ok(!lines.has(addressOf(f)), `${addressOf(f)} is a line of site/published.txt`);
    assert.ok(!isPublished(f, root), `${f} is published`);
    assert.ok(!live.has(addressOf(f)), `${addressOf(f)} is the address of a published page`);
  }
  assert.equal(new Set(out).size, out.length, 'a file is returned twice');
});
