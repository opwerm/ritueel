import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { deadEnd } from '../../lib/testkit';
import { pathOf } from '../../lib/links';
import { drawn, wordsOf } from '../../testkit';
import { person, type Person } from '../../try/testkit';

const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
const INSTALL = 'Install the root certificate on your machines';
let me: Person;
beforeEach(() => {
  vi.useFakeTimers();
  me = person();
  me.controls.jump('root-certificate');
});
afterEach(() => vi.useRealTimers());
const page = () => wordsOf(drawn(me.engine.view()));
const save = () => {
  void me.engine.act({ do: 'root-certificate-save' });
};
const left = () => me.engine.view().left.filter((l) => l.kind === 'install-root');

describe('Take your root certificate', () => {
  it('shows the fingerprint of each certificate, the page with the install table and the day', () => {
    const prints = me.goal().now.root?.certificate?.prints ?? [];
    expect(prints.map((p) => p.name)).toEqual(['root-a', 'root-b']);
    for (const { text } of prints) {
      expect(text).toMatch(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
      expect(page()).toContain(text);
    }
    expect(page()).toContain('“What is a private PKI?”');
    expect(page()).toContain('ritueel.id/learn/chain-private-pki/');
    expect(deadEnd(pathOf({ page: 'learn', slug: 'chain-private-pki' }))).toBeUndefined();
    expect(page()).toContain('Your machines need it before this one ends, on 29 Dec 2029.');
  });

  it('leaves the installing to the person, as a thing that they tick', () => {
    expect(left()).toEqual([]);
    save();
    expect(page()).toContain('ritueel cannot see which machines have it.');
    expect(left()).toEqual([{ kind: 'install-root', root: 'Example Lab Root' }]);
    wait(2200);
    me.controls.jump('root-cards');
    expect(left()).toEqual([]);
  });

  it('is gone from "Left to do" after the tick', () => {
    save();
    wait(2200);
    while (me.engine.view().goal) void me.engine.act({ do: 'root-away', there: ['root-a', 'root-b'] });
    expect(page()).toContain(INSTALL);
    void me.engine.act({ do: 'root-installed', root: 'Example Lab Root' });
    expect(left()).toEqual([]);
    expect(page()).not.toContain(INSTALL);
  });
});
