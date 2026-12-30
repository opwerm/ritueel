import { beforeEach, describe, expect, it } from 'vitest';
import type { Act, View } from '../engine/types';
import { WANT } from '../try/testkit';
import { createTryEngine } from '../try/engine';
import { createProgramEngine, TIMES, type ProgramEngine } from './engine';

// The page against a program that is slow, that answers something else, or that is gone. The program is played by the test: it
// sees each message and answers it when it wants. Time passes only when the test says so.

interface Heard {
  path: string;
  how: RequestInit;
  body: unknown;
  answer: (status: number, body?: unknown) => Promise<void>;
  fail: () => Promise<void>;
}

const EMPTY: View = createTryEngine().engine.view();
const at = (number: number, view: unknown = EMPTY) => ({ number, view });
const settle = () => new Promise<void>((done) => setImmediate(done));

let heard: Heard[];
let clock: { at: number; then: () => void }[];
let time: number;
let page: ProgramEngine;

/** Lets time pass, and everything that waits for it happen in its order. */
async function pass(milliseconds: number): Promise<void> {
  const end = time + milliseconds;
  for (;;) {
    const next = clock.filter((one) => one.at <= end).sort((a, b) => a.at - b.at)[0];
    if (!next) break;
    clock.splice(clock.indexOf(next), 1);
    time = next.at;
    next.then();
    await settle();
  }
  time = end;
}

beforeEach(() => {
  heard = [];
  clock = [];
  time = 0;
  page = createProgramEngine({
    ask: (path, how) =>
      new Promise((take, refuse) => {
        heard.push({
          path,
          how,
          body: how.body === undefined ? undefined : JSON.parse(String(how.body)),
          answer: (status, body) => {
            take(new Response(status === 200 ? (typeof body === 'string' ? body : JSON.stringify(body)) : 'refused\n', { status }));
            return settle();
          },
          fail: () => {
            refuse(new TypeError('Failed to fetch'));
            return settle();
          },
        });
      }),
    later: (milliseconds, then) => {
      const one = { at: time + milliseconds, then };
      clock.push(one);
      return () => void (clock.includes(one) && clock.splice(clock.indexOf(one), 1));
    },
  });
  page.start();
});

const last = (path: string): Heard => {
  const found = heard.filter((h) => h.path.startsWith(path)).at(-1);
  if (!found) throw new Error(`no message ${path}`);
  return found;
};
const count = (path: string) => heard.filter((h) => h.path.startsWith(path)).length;
const health = () => page.standing().health;
const trouble = () => page.standing().trouble;
const ready = () => last('/view').answer(200, at(1));

describe('the view', () => {
  it('starts with the state after 0, and then waits for a newer one each time', async () => {
    expect(health()).toBe('starting');
    expect(heard.map((h) => [h.path, h.how.method, h.how.headers])).toEqual([['/view?after=0', undefined, { 'Content-Type': 'application/json' }]]);
    let told = 0;
    page.engine.subscribe(() => (told += 1));
    await ready();
    expect([health(), told, last('/view').path]).toEqual(['well', 1, '/view?after=1']);
    expect(page.engine.view()).toEqual(JSON.parse(JSON.stringify(EMPTY)));
    expect(page.engine.view()).toBe(page.engine.view());
    await last('/view').answer(200, at(7));
    expect([told, last('/view').path]).toEqual([2, '/view?after=7']);
  });

  it('waits a moment after "not now" and asks again, as often as it takes', async () => {
    for (let i = 1; i <= 40; i++) {
      await last('/view').answer(409);
      expect(count('/view')).toBe(i);
      await pass(TIMES.again);
      expect(count('/view')).toBe(i + 1);
    }
    await ready();
    expect(health()).toBe('well');
  });

  it('says that the program is slow, and goes on when it answers', async () => {
    await pass(TIMES.slow - 1);
    expect(health()).toBe('starting');
    await pass(1);
    expect(health()).toBe('slow');
    await ready();
    expect(health()).toBe('well');
    // A state that does not come is no news: nothing changed.
    await pass(10 * TIMES.slow);
    expect(page.standing()).toEqual({ health: 'well', trouble: undefined });
  });

  it('says that the program is lost after four tries, and asks again when the person wants that', async () => {
    await ready();
    for (let i = 0; i < 4; i++) {
      expect(health()).toBe('well');
      await last('/view').fail();
      await pass(TIMES.again);
    }
    expect(health()).toBe('lost');
    const asked = heard.length;
    await pass(60_000);
    expect(heard).toHaveLength(asked);
    page.start();
    expect(last('/view').path).toBe('/view?after=0');
    // The program was started again, and its numbers with it.
    await ready();
    expect(health()).toBe('well');
  });

  it('goes on after one answer that got lost', async () => {
    await ready();
    await last('/view').fail();
    await pass(TIMES.again);
    await last('/view').answer(500);
    await pass(TIMES.again);
    await last('/view').answer(200, at(2));
    expect(health()).toBe('well');
  });

  for (const status of [400, 403, 404, 405, 413]) {
    it(`does not repeat a message that is refused with ${status}`, async () => {
      await last('/view').answer(status);
      await pass(60_000);
      expect([health(), heard.length]).toEqual(['broken', 1]);
    });
  }

  it('gives up after four faults of the program', async () => {
    for (let i = 0; i < 4; i++) {
      await last('/view').answer(500);
      await pass(TIMES.again);
    }
    expect([health(), heard.length]).toEqual(['broken', 4]);
  });

  const bad: [string, unknown][] = [
    ['is no JSON', '{"number":2,'],
    ['is empty', ''],
    ['is null', 'null'],
    ['is a page of something else', '<!doctype html><title>x</title>'],
    ['has no number', { view: EMPTY }],
    ['has the old number again', at(1)],
    ['has a number that is no whole one', at(2.5)],
    ['has a member that the page does not know', { ...at(2), more: 1 }],
    ['has a null in the view', at(2, { ...EMPTY, goal: null })],
    ['has a member in the view that the page does not know', at(2, { ...EMPTY, secret: 'x' })],
    ['has no list where one must be', at(2, { ...EMPTY, cards: undefined })],
    ['has a word that the page does not know', at(2, { ...EMPTY, left: [{ kind: 'something', card: 'root-a' }] })],
    ['has text where a card must be', at(2, { ...EMPTY, cards: ['root-a'] })],
  ];
  for (const [what, body] of bad) {
    it(`draws nothing of an answer that ${what}`, async () => {
      await ready();
      const before = page.engine.view();
      await last('/view').answer(200, body);
      await pass(60_000);
      expect([health(), count('/view')]).toEqual(['broken', 2]);
      expect(page.engine.view()).toBe(before);
    });
  }

  it('asks nothing and says nothing after the window went to another page', async () => {
    await ready();
    let told = 0;
    page.engine.subscribe(() => (told += 1));
    page.end();
    await last('/view').fail();
    await pass(60_000);
    void page.engine.act({ do: 'stop' });
    await settle();
    expect([told, heard.length, health()]).toEqual([0, 2, 'well']);
  });
});

describe('a wish', () => {
  beforeEach(ready);
  const press = (act: Act) => {
    void page.engine.act(act);
    return settle();
  };

  it('is sent as it is, once', async () => {
    await press({ do: 'start', want: WANT });
    expect(last('/act').body).toEqual({ do: 'start', want: WANT });
    expect(last('/act').how).toMatchObject({ method: 'POST', headers: { 'Content-Type': 'application/json' } });
    await last('/act').answer(202);
    expect([count('/act'), trouble()]).toEqual([1, undefined]);
  });

  it('is not sent twice for a double press, and again when the person presses later', async () => {
    await press({ do: 'stop' });
    await press({ do: 'stop' });
    await last('/act').answer(202);
    await press({ do: 'stop' });
    expect(count('/act')).toBe(1);
    await pass(TIMES.same);
    await press({ do: 'stop' });
    expect(count('/act')).toBe(2);
  });

  it('can be sent again at once when a new state came', async () => {
    await press({ do: 'again' });
    await last('/view').answer(200, at(2));
    await last('/act').answer(202);
    await press({ do: 'again' });
    expect(count('/act')).toBe(2);
  });

  it('can be sent again at once when it was refused', async () => {
    await press({ do: 'again' });
    await last('/act').answer(500);
    await press({ do: 'again' });
    expect(count('/act')).toBe(2);
  });

  it('waits for the one before it: the program refuses two at once', async () => {
    await press({ do: 'publish-tick', id: 'k', server: 'a', on: true });
    await press({ do: 'publish-tick', id: 'k', server: 'b', on: true });
    expect(count('/act')).toBe(1);
    await last('/act').answer(202);
    expect(last('/act').body).toMatchObject({ server: 'b' });
  });

  it('is said again after "not now", four times in all, and then the page says so', async () => {
    await press({ do: 'stop' });
    for (let i = 1; i <= 4; i++) {
      expect(count('/act')).toBe(i);
      await last('/act').answer(409);
      await pass(TIMES.again);
    }
    expect([count('/act'), trouble()]).toEqual([4, 'not-now']);
    page.calm();
    expect(trouble()).toBeUndefined();
  });

  it('is not said again when the person sees something else in the meantime', async () => {
    await press({ do: 'next' });
    await last('/act').answer(409);
    await last('/view').answer(200, at(2));
    await pass(60_000);
    expect(count('/act')).toBe(1);
  });

  it('is never repeated when nobody knows whether it was taken', async () => {
    await press({ do: 'save-files' });
    await last('/act').fail();
    await pass(60_000);
    expect([count('/act'), trouble(), health()]).toEqual([1, 'fault', 'well']);
  });

  it('says what became of it when it is refused', async () => {
    for (const [status, is] of [[400, 'not-known'], [413, 'not-known'], [500, 'fault'], [403, 'fault']] as const) {
      await press({ do: 'project', name: `${status}`, address: '' });
      await last('/act').answer(status);
      expect(trouble(), `${status}`).toBe(is);
    }
    // The next one that is taken ends the note.
    await press({ do: 'stop' });
    await last('/act').answer(202);
    expect(trouble()).toBeUndefined();
  });

  it('that takes long is said to take long, until it is taken', async () => {
    await press({ do: 'stop' });
    await pass(TIMES.slow);
    expect(trouble()).toBe('slow');
    page.calm();
    expect(trouble()).toBe('slow');
    await last('/act').answer(202);
    expect(trouble()).toBeUndefined();
  });
});

describe('a plan', () => {
  beforeEach(ready);
  const change = { lead: 'x', rows: [], ready: 'x', who: [], canStart: false, why: 'Not built.' };
  const result = async <T>(plan: Promise<T>) => {
    let is: T | 'waits' | 'none' = 'waits';
    plan.then(
      (value) => (is = value),
      () => (is = 'none'),
    );
    await settle();
    return () => is;
  };

  it('is asked with the wish itself, and comes as the program says it', async () => {
    const plan = await createTryEngine().engine.preview(WANT);
    const is = await result(page.engine.preview(WANT));
    expect(last('/preview').body).toEqual(WANT);
    await last('/preview').answer(200, plan);
    expect(is()).toEqual(JSON.parse(JSON.stringify(plan)));
    const other = await result(page.engine.change({ goal: 'renew', key: 'me/main' }));
    expect(last('/preview').body).toEqual({ goal: 'renew', key: 'me/main' });
    await last('/preview').answer(200, change);
    expect(other()).toEqual(change);
  });

  it('is only the one of the newest wish', async () => {
    const first = await result(page.engine.preview(WANT));
    const old = last('/preview');
    const second = await result(page.engine.change({ goal: 'end', key: 'k' }));
    await old.answer(409);
    await pass(TIMES.again);
    expect(count('/preview')).toBe(2);
    await last('/preview').answer(200, change);
    expect([first(), second()]).toEqual(['waits', change]);
  });

  it('is asked for again after "not now"', async () => {
    const is = await result(page.engine.change({ goal: 'end', key: 'k' }));
    for (let i = 0; i < 9; i++) {
      await last('/preview').answer(409);
      await pass(TIMES.again);
    }
    await last('/preview').answer(200, change);
    expect(is()).toEqual(change);
  });

  it('that comes in another form, or not at all, is no plan, and the page says so', async () => {
    const bad: [number, unknown, string][] = [
      [200, { ...change, canStart: null }, 'fault'],
      [200, { ...change, extra: 'x' }, 'fault'],
      [200, 'x', 'fault'],
      [400, undefined, 'not-known'],
      [403, undefined, 'fault'],
    ];
    for (const [status, body, trouble] of bad) {
      const is = await result(page.engine.change({ goal: 'end', key: `${status}` }));
      await last('/preview').answer(status, body);
      expect([is(), page.standing()]).toEqual(['none', { health: 'well', trouble }]);
    }
    const is = await result(page.engine.preview(WANT));
    for (let i = 0; i < 4; i++) {
      await last('/preview').fail();
      await pass(TIMES.again);
    }
    expect([is(), trouble()]).toEqual(['none', 'fault']);
  });
});
