import assert from 'node:assert/strict';
import { test } from 'node:test';
import { builtAt } from '../lib/built-at.mjs';

// What these tests do: they call builtAt with an env object and a clock that they make, and check
// the string it returns, or the error it throws.
// What they never do: read the real process.env, read the machine's clock, or touch the file
// system or the network. Every call passes both arguments. The fixed clock below is the only time.

const CLOCK_TIME = new Date('2026-03-04T05:06:07.890Z');
const CLOCK_RESULT = '2026-03-04T05:06:07Z';
const EXAMPLE = '2026-01-02T03:04:05Z';

// A clock that always says CLOCK_TIME and counts how often it is asked.
function fakeClock(date = CLOCK_TIME) {
  const clock = () => {
    clock.calls += 1;
    return date;
  };
  clock.calls = 0;
  return clock;
}

// A clock that must never be asked.
function forbiddenClock() {
  return () => {
    throw new Error('the clock was read');
  };
}

// The values that are refused, each with a short reason.
const REFUSED = [
  ['milliseconds', '2026-01-02T03:04:05.000Z'],
  ['an offset instead of Z', '2026-01-02T03:04:05+00:00'],
  ['no seconds', '2026-01-02T03:04Z'],
  ['a date only', '2026-01-02'],
  ['a lower-case z', '2026-01-02T03:04:05z'],
  ['a space instead of T', '2026-01-02 03:04:05Z'],
  ['a space before', ' 2026-01-02T03:04:05Z'],
  ['a space after', '2026-01-02T03:04:05Z '],
  ['a new line after', '2026-01-02T03:04:05Z\n'],
  ['only a space', ' '],
  ['a Unix number as a string', '1767323045'],
  ['the word now', 'now'],
  ['no Z at the end', '2026-01-02T03:04:05'],
  ['a two-digit year', '26-01-02T03:04:05Z'],
  ['February 30', '2026-02-30T00:00:00Z'],
  ['month 13', '2026-13-01T00:00:00Z'],
  ['month 0', '2026-00-10T00:00:00Z'],
  ['day 0', '2026-01-00T00:00:00Z'],
  ['hour 24', '2026-01-01T24:00:00Z'],
  ['minute 60', '2026-01-01T00:60:00Z'],
  ['second 60', '2026-01-01T00:00:60Z'],
  ['a leap day in a year that has none', '2027-02-29T12:00:00Z'],
];

test('no setting gives the clock, without milliseconds', () => {
  const now = fakeClock();
  assert.equal(builtAt({}, now), CLOCK_RESULT);
  assert.equal(now.calls, 1);
});

test('an empty setting gives the clock, without milliseconds', () => {
  const now = fakeClock();
  assert.equal(builtAt({ SITE_BUILT_AT: '' }, now), CLOCK_RESULT);
  assert.equal(now.calls, 1);
});

test('a setting that is undefined gives the clock', () => {
  assert.equal(builtAt({ SITE_BUILT_AT: undefined }, fakeClock()), CLOCK_RESULT);
});

test('the clock is cut, not rounded: 59.999 seconds stays 59', () => {
  assert.equal(builtAt({}, fakeClock(new Date('2026-03-04T05:06:59.999Z'))), '2026-03-04T05:06:59Z');
});

test('a clock with no milliseconds gives the same time', () => {
  assert.equal(builtAt({}, fakeClock(new Date('2026-12-31T23:59:59.000Z'))), '2026-12-31T23:59:59Z');
});

test('the result from the clock has the form YYYY-MM-DDTHH:MM:SSZ', () => {
  assert.match(builtAt({}, fakeClock()), /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
});

test('a valid setting is returned unchanged, and the clock is not read', () => {
  const now = fakeClock();
  assert.equal(builtAt({ SITE_BUILT_AT: EXAMPLE }, now), EXAMPLE);
  assert.equal(now.calls, 0);
});

test('a valid setting wins over a clock that is not the same time', () => {
  assert.equal(builtAt({ SITE_BUILT_AT: '2000-01-01T00:00:00Z' }, fakeClock()), '2000-01-01T00:00:00Z');
});

test('the edges of a day and of a year are accepted', () => {
  for (const value of ['2026-01-01T00:00:00Z', '2026-12-31T23:59:59Z', '1999-12-31T23:59:59Z']) {
    assert.equal(builtAt({ SITE_BUILT_AT: value }, forbiddenClock()), value, value);
  }
});

test('a leap day that exists is accepted', () => {
  assert.equal(builtAt({ SITE_BUILT_AT: '2028-02-29T12:00:00Z' }, forbiddenClock()), '2028-02-29T12:00:00Z');
});

test('a leap day that does not exist is refused', () => {
  assert.throws(() => builtAt({ SITE_BUILT_AT: '2027-02-29T12:00:00Z' }, forbiddenClock()), /SITE_BUILT_AT/);
});

for (const [reason, value] of REFUSED) {
  test(`${reason} is refused, and the clock is not read: ${JSON.stringify(value)}`, () => {
    const now = fakeClock();
    assert.throws(
      () => builtAt({ SITE_BUILT_AT: value }, now),
      (error) => error instanceof Error && error.message.startsWith('SITE_BUILT_AT'),
      `${JSON.stringify(value)} did not throw an Error`,
    );
    assert.equal(now.calls, 0, `${JSON.stringify(value)} read the clock`);
  });
}

test('a refused value never gives a time, whatever the clock says', () => {
  for (const [reason, value] of REFUSED) {
    let result;
    try {
      result = builtAt({ SITE_BUILT_AT: value }, forbiddenClock());
    } catch {
      continue;
    }
    assert.fail(`${reason} (${JSON.stringify(value)}) returned ${result}`);
  }
});

test('the error starts with SITE_BUILT_AT, holds the value as JSON, and gives an example', () => {
  for (const [reason, value] of REFUSED) {
    let error;
    try {
      builtAt({ SITE_BUILT_AT: value }, forbiddenClock());
    } catch (e) {
      error = e;
    }
    assert.ok(error instanceof Error, `${reason}: no Error`);
    assert.ok(error.message.startsWith('SITE_BUILT_AT'), `${reason}: the message starts with ${error.message.slice(0, 20)}`);
    assert.ok(error.message.includes(JSON.stringify(value)), `${reason}: the message does not hold ${JSON.stringify(value)}`);
    assert.ok(error.message.includes(EXAMPLE), `${reason}: the message does not give ${EXAMPLE}`);
  }
});

test('the error shows a value with a quote or a new line in its JSON form', () => {
  const value = 'a "b"\nc';
  assert.throws(
    () => builtAt({ SITE_BUILT_AT: value }, forbiddenClock()),
    (error) => error.message.includes(JSON.stringify(value)) && !error.message.includes('\n'),
  );
});

test('only SITE_BUILT_AT is read: other keys change nothing', () => {
  const env = { SOURCE_DATE_EPOCH: '0', BUILT_AT: '2000-01-01T00:00:00Z', SITE_BUILT: '2000-01-01T00:00:00Z', TZ: 'Asia/Tokyo' };
  const now = fakeClock();
  assert.equal(builtAt(env, now), CLOCK_RESULT);
  assert.equal(now.calls, 1);
});

test('other keys do not make a wrong SITE_BUILT_AT right', () => {
  const env = { SITE_BUILT_AT: 'now', SOURCE_DATE_EPOCH: '1767323045' };
  assert.throws(() => builtAt(env, forbiddenClock()), /SITE_BUILT_AT/);
});

test('the env object is not changed', () => {
  const env = { SITE_BUILT_AT: EXAMPLE, SOURCE_DATE_EPOCH: '0' };
  builtAt(env, forbiddenClock());
  assert.deepEqual(env, { SITE_BUILT_AT: EXAMPLE, SOURCE_DATE_EPOCH: '0' });
});

test('two builds a second apart come out the same when the setting is the same', () => {
  const env = { SITE_BUILT_AT: EXAMPLE };
  const first = builtAt(env, fakeClock(new Date('2026-03-04T05:06:07.000Z')));
  const second = builtAt(env, fakeClock(new Date('2026-03-04T05:06:08.000Z')));
  assert.equal(first, second);
});

test('two builds a second apart differ when there is no setting', () => {
  const first = builtAt({}, fakeClock(new Date('2026-03-04T05:06:07.000Z')));
  const second = builtAt({}, fakeClock(new Date('2026-03-04T05:06:08.000Z')));
  assert.notEqual(first, second);
});
