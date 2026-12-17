import assert from 'node:assert/strict';
import { test } from 'node:test';
import { settled } from '../lib/render-wait.mjs';

// What these tests do: they call settled with the three cases ('live', 'down', 'nojs') and with
// objects that look like what the STATE expression of scripts/check-render.mjs returns.
// What they never do: start a browser, read the clock, wait, or touch the file system or the network.

const STATES = ['live', 'down', 'nojs'];
const PARTS = ['cards', 'issues', 'checks'];

// A page state as the check reads it. Every field can be changed by the test.
function page(changes = {}) {
  return {
    ready: 'complete',
    live: 'snapshot',
    note: false,
    parts: [...PARTS],
    tags: ['snapshot', 'snapshot', 'snapshot'],
    madeUp: false,
    cards: 3,
    nested: 0,
    scrollW: 1440,
    clientW: 1440,
    ...changes,
  };
}

// The tab that shows no status page yet (about:blank): nothing in it, so the live state is null.
const BLANK = {
  ready: 'complete',
  live: null,
  note: null,
  parts: [],
  tags: [],
  madeUp: false,
  cards: 0,
  nested: 0,
  scrollW: 1440,
  clientW: 1440,
};

// The condition the check used before.
const oldDone = (state, st) => Boolean(st && (state === 'nojs' ? st.parts.length : st.live !== 'snapshot' || (state === 'down' && st.note)));

test('an empty read is not settled, in every case', () => {
  for (const state of STATES) {
    assert.equal(settled(state, null), false, `${state} with null`);
    assert.equal(settled(state, undefined), false, `${state} with undefined`);
  }
});

test('the empty tab is not settled in any case (the old loop stopped here for live and down)', () => {
  for (const state of STATES) {
    assert.equal(settled(state, BLANK), false, state);
  }
});

test('the empty tab that is still loading is not settled either', () => {
  for (const state of STATES) {
    assert.equal(settled(state, { ...BLANK, ready: 'loading' }), false, state);
  }
});

test('a status page that is loading is not settled in any case', () => {
  for (const state of STATES) {
    assert.equal(settled(state, page({ ready: 'loading' })), false, `${state} loading`);
    assert.equal(settled(state, page({ ready: 'interactive' })), false, `${state} interactive`);
  }
});

test('a document that is not complete is not settled, even with live data in it', () => {
  for (const state of STATES) {
    assert.equal(settled(state, page({ ready: 'interactive', live: 'live' })), false, `${state} interactive`);
    assert.equal(settled(state, page({ ready: 'loading', live: 'live', note: true })), false, `${state} loading`);
  }
});

test('a document with no ready field is not settled', () => {
  for (const state of STATES) {
    const st = page();
    delete st.ready;
    assert.equal(settled(state, st), false, state);
  }
});

test('the page is loaded but the script is not finished: not settled for live and down', () => {
  const st = page({ ready: 'complete', live: 'snapshot', note: false });
  assert.equal(settled('live', st), false);
  assert.equal(settled('down', st), false);
});

test('with scripts off, a complete document with the three parts is the final state', () => {
  assert.equal(settled('nojs', page({ ready: 'complete', live: 'snapshot', note: false })), true);
});

test('the script finished with live data: settled for live and down', () => {
  const st = page({ ready: 'complete', live: 'live', note: false });
  assert.equal(settled('live', st), true);
  assert.equal(settled('down', st), true);
});

test('the script finished without live data and shows the note: settled for live and down', () => {
  // For the case 'live' this is a failure of the page. The check then fails in its assertions, fast
  // and with a clear message, and does not wait until the time is up.
  const st = page({ ready: 'complete', live: 'snapshot', note: true });
  assert.equal(settled('live', st), true);
  assert.equal(settled('down', st), true);
});

test('the note that is not a true boolean does not count: null and a string keep the wait going', () => {
  for (const note of [null, undefined, 'true', 1]) {
    assert.equal(settled('live', page({ note })), false, `note ${String(note)} for live`);
    assert.equal(settled('down', page({ note })), false, `note ${String(note)} for down`);
  }
});

test('with scripts off, a complete document with no parts is not settled', () => {
  assert.equal(settled('nojs', page({ parts: [] })), false);
});

test('with scripts off, parts that are missing or not an array are not settled', () => {
  const missing = page();
  delete missing.parts;
  assert.equal(settled('nojs', missing), false, 'missing');
  for (const parts of [undefined, null, 'cards', 3, { length: 3 }]) {
    assert.equal(settled('nojs', page({ parts })), false, `parts ${JSON.stringify(parts)}`);
  }
});

test('with scripts off, a document that is not complete is not settled, even with parts', () => {
  assert.equal(settled('nojs', page({ ready: 'loading' })), false);
  assert.equal(settled('nojs', page({ ready: 'interactive' })), false);
});

test('with scripts off, any non-empty list of parts on a complete document is enough', () => {
  assert.equal(settled('nojs', page({ parts: ['cards'] })), true);
});

test('for live and down, the parts do not matter: only the state of the script does', () => {
  const st = page({ live: 'live', parts: [] });
  assert.equal(settled('live', st), true);
  assert.equal(settled('down', st), true);
});

test('the result is always a real boolean', () => {
  const states = [
    null,
    undefined,
    BLANK,
    page(),
    page({ ready: 'loading' }),
    page({ ready: 'interactive', live: 'live' }),
    page({ live: 'live' }),
    page({ note: true }),
    page({ parts: [] }),
    page({ parts: undefined }),
    page({ parts: 'cards' }),
    page({ note: 1 }),
    page({ note: 'yes' }),
    {},
    { ready: 'complete' },
  ];
  for (const state of STATES) {
    for (const st of states) {
      const result = settled(state, st);
      assert.equal(typeof result, 'boolean', `${state} with ${JSON.stringify(st)} gave ${String(result)}`);
    }
  }
});

test('an unknown case throws an Error that names the value', () => {
  assert.throws(
    () => settled('bogus', page()),
    (error) => error instanceof Error && error.message.includes('"bogus"'),
  );
  assert.throws(
    () => settled(undefined, page()),
    (error) => error instanceof Error && error.message.includes('undefined'),
  );
});

test('the case is checked first: an unknown case throws even when the read is empty', () => {
  assert.throws(() => settled('bogus', null), (error) => error instanceof Error && error.message.includes('"bogus"'));
  assert.throws(() => settled('bogus', undefined), /bogus/);
  assert.throws(() => settled(undefined, null), Error);
});

test('a case with a wrong spelling or case is unknown', () => {
  for (const state of ['Live', 'LIVE', 'live ', 'no-js', 'nojs\n', '', null, 3]) {
    assert.throws(() => settled(state, page()), Error, JSON.stringify(state));
  }
});

test('the page state is not changed', () => {
  const st = page({ live: 'live' });
  const copy = JSON.parse(JSON.stringify(st));
  for (const state of STATES) settled(state, st);
  assert.deepEqual(st, copy);
});

test('the old condition stopped on the empty tab, the new one does not', () => {
  // oldDone stopped at the first poll for live and down, and read the page too early.
  assert.equal(oldDone('live', BLANK), true);
  assert.equal(oldDone('down', BLANK), true);
  assert.equal(settled('live', BLANK), false);
  assert.equal(settled('down', BLANK), false);
  // With scripts off the old condition already waited for the parts, and so does the new one.
  assert.equal(oldDone('nojs', BLANK), false);
  assert.equal(settled('nojs', BLANK), false);
});

test('the old condition stopped on a loading page with live data, the new one waits for a complete document', () => {
  const st = page({ ready: 'interactive', live: 'live' });
  assert.equal(oldDone('live', st), true);
  assert.equal(settled('live', st), false);
});

test('the old expression without Boolean gave the number of parts for nojs, the new function gives true', () => {
  const st = page();
  const raw = st && (st.parts.length);
  assert.equal(raw, 3);
  assert.equal(settled('nojs', st), true);
});
