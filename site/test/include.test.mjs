import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { expandIncludes } from '../lib/include.mjs';
import { repoRoot } from '../lib/published.mjs';

const docs = mkdtempSync(join(tmpdir(), 'ritueel-include-'));
mkdirSync(join(docs, 'guides'));
writeFileSync(join(docs, 'guides', 'shared.md'), '# Shared\n\n## A part\n\nText.\n');
after(() => rmSync(docs, { recursive: true, force: true }));

test('the shared text takes the place of the block, without its title', () => {
  const page = 'Before.\n\n<!-- include: shared.md -->\n[Shared](shared.md)\n<!-- /include -->\n\nAfter.\n';
  assert.equal(expandIncludes(page, 'guides/a.md', docs), 'Before.\n\n## A part\n\nText.\n\nAfter.\n');
});

test('a block that is not closed and a path to another folder fail', () => {
  assert.throws(() => expandIncludes('<!-- include: shared.md -->\n', 'guides/a.md', docs), /not complete/);
  assert.throws(() => expandIncludes('<!-- include: ../x.md -->\n<!-- /include -->\n', 'guides/a.md', docs), /same folder/);
});

test('both "Make" guides show the one text of "Prepare your cards"', () => {
  for (const guide of ['make-a-gpg-key.md', 'make-a-certificate-root.md']) {
    const page = readFileSync(join(repoRoot(), 'docs', 'guides', guide), 'utf8');
    assert.match(page, /^<!-- include: prepare-your-cards\.md -->$/m, guide);
    assert.match(expandIncludes(page, `guides/${guide}`, join(repoRoot(), 'docs')), /^## Prepare your cards/m, guide);
  }
});
