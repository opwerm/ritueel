// The front door of the site: the goals of the start page come from the program's list, and the version and
// its day stand once.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { frontDoors } from '../lib/front-door.mjs';
import { VERSION } from '../lib/menu.mjs';
import { TAG, publishedDocs, repoRoot } from '../lib/published.mjs';
import { RELEASE } from '../lib/release.mjs';

const root = repoRoot();
const read = (path) => readFileSync(join(root, path), 'utf8');
const lists = JSON.parse(read('ui/src/guide/lists.json'));

test('each goal of the start page opens Try it at its own goal', () => {
  assert.deepEqual(
    frontDoors(lists).map((d) => d.href),
    ['/try/#/make/gpg', '/try/#/make/root', '/try/#/make/software'],
  );
});

test('built or not built comes from the list, with the limit that the list states', () => {
  const made = (built) => ({
    goals: ['make-gpg', 'make-root', 'make-software'].map((id) => ({
      id,
      title: id,
      summary: `For ${id}.`,
      guide: 'guides/main-keys-on-cards',
      keys: [built ? { built: ['cards'], limit: 'Only on cards.' } : { limit: 'This is not built yet.' }],
    })),
  });
  assert.deepEqual(frontDoors(made(true))[0].mark, 'Built in part');
  assert.deepEqual(frontDoors(made(true))[0].text, 'Only on cards.');
  assert.deepEqual(frontDoors(made(false))[0].mark, 'Not built');
  assert.deepEqual(frontDoors(made(false))[0].text, 'For make-gpg.');
  assert.throws(() => frontDoors({ goals: [] }), /no goal make-gpg/);
});

test('a second link leads to the guide of the goal: its page, or the file of the release', () => {
  assert.deepEqual(
    frontDoors(lists).map((d) => d.guide),
    ['/guides/make-a-gpg-key/', '/guides/make-a-certificate-root/', '/guides/openpgp-sign-releases/'],
  );
  const old = { goals: ['make-gpg', 'make-root', 'make-software'].map((id) => ({ id, guide: 'guides/main-keys-on-cards', keys: [] })) };
  assert.equal(frontDoors(old)[0].guide, `https://github.com/opwerm/ritueel/blob/${TAG}/docs/guides/main-keys-on-cards.md`);
  const none = { goals: ['make-gpg', 'make-root', 'make-software'].map((id) => ({ id, guide: 'guides/no-such-guide', keys: [] })) };
  assert.equal(frontDoors(none)[0].guide, undefined);
});

test('the version and its day stand once, and every published page names that version', () => {
  assert.equal(VERSION, RELEASE.version);
  assert.equal(TAG, `v${RELEASE.version}`);
  assert.match(read('docs/index.mdx'), /version <Version \/>/);
  assert.match(read('site/src/components/Version.astro'), /\{RELEASE\.version\} of \{RELEASE\.date\}/);
  let seen = 0;
  for (const page of publishedDocs(root)) {
    // "version 0.2.0" or "ritueel 0.2.0" in a sentence about the release.
    for (const [, version] of read(`docs/${page}`).matchAll(/(?:version|ritueel|pre-release) (\d+\.\d+\.\d+)/gi)) {
      seen++;
      assert.equal(version, RELEASE.version, `docs/${page} names version ${version}`);
    }
  }
  assert.ok(seen >= 6, `only ${seen} versions were found`);
});
