import { afterEach, describe, expect, it, vi } from 'vitest';
import { at, begin, cardId, goThrough } from '../../areas/changes/testkit';
import { drawn, wordsOf } from '../../testkit';

// Two small things after and around a change: the old login key of a lost card, and titles that say whose key it is.

const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
afterEach(() => vi.useRealTimers());

describe('a lost day-to-day card', () => {
  it('leaves the old login key as a thing to do, until the person ticks it', async () => {
    vi.useFakeTimers();
    const me = at('made');
    await begin(me, { goal: 'lost-card', card: cardId(me, 'day-a') });
    goThrough(me, wait);
    const lines = () => me.engine.view().left.filter((l) => l.kind === 'old-login');
    expect(lines()).toEqual([{ kind: 'old-login', card: 'day-a' }]);
    const text = wordsOf(drawn(me.engine.view()));
    expect(text).toContain('Take the old login key of day-a off GitHub and off each server.');
    expect(text).toContain('github.com/settings/keys');
    void me.engine.act({ do: 'login-off', card: 'day-a' });
    expect(lines()).toEqual([]);
  });
});

describe('the titles of the keys', () => {
  it('name the owner when there are several, and only then', () => {
    const titles = (jump: string) =>
      at(jump)
        .engine.view()
        .owners.flatMap((o) => o.groups.flatMap((g) => g.tiles.filter((t) => !t.named).map((t) => ({ owner: o.name, title: t.title }))));
    const several = titles('owners');
    expect(several.length).toBeGreaterThan(3);
    for (const { owner, title } of several) expect(title).toContain(`, ${owner}`);
    for (const { title } of titles('made')) expect(title).not.toContain(',');
  });
});
