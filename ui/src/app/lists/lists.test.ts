import { describe, expect, it } from 'vitest';
import type { Place, Want } from '../engine/types';
import { createTryEngine } from '../try/engine';
import { JOINED, NOT_IN_THE_APP, stepsOf } from '../try/parts/first';
import { catalogue, goalOf, planOf, textOf } from './catalogue';

// The generated lists of the program and the app agree: every first GPG key that a person can choose has a plan, and every
// step of that plan is a step of the app or is named as one that the app does not show. A new kind of step in the lists
// fails here until somebody decides what the app does with it.

const PLACES: Place[] = ['cards', 'cloud', 'file'];
const WANTS: Want[] = PLACES.flatMap((place) => [1, 2, 3].flatMap((days) => [true, false].flatMap((old) => [true, false].map((cloudSign) => ({ way: 'gpg', place, days, old, cloudSign }) as const))));
const nameOf = (want: Want) => `${want.place}, ${want.days} day-to-day, ${want.old ? 'with' : 'without'} an old key${want.cloudSign ? ', a signing key in the cloud' : ''}`;

describe('the lists', () => {
  it('are read from the generated file', () => {
    expect(catalogue().goals.length).toBeGreaterThan(3);
    expect(goalOf('make-gpg')?.guide).toBeTruthy();
    expect(textOf('make-main-keys')).toBeDefined();
  });

  it.each(PLACES)('every step of a first GPG key on %s has its place in the app', (place) => {
    for (const oldKey of [true, false]) {
      for (const dailyCards of [1, 2, 3]) {
        const plan = planOf({ goal: 'make-gpg', key: 'gpg', place, oldKey, dailyCards }, {});
        expect(plan, `${place} ${oldKey} ${dailyCards}`).toBeDefined();
        const soft = place === 'cards' ? undefined : { place, name: `${place}-a` };
        const lost = (plan?.steps ?? []).filter((s) => !stepsOf(s, () => 1, soft).length && !NOT_IN_THE_APP.has(s.kind) && !JOINED.has(s.kind)).map((s) => s.kind);
        expect(lost).toEqual([]);
      }
    }
  });
});

describe('what you will have, and what we will do', () => {
  it.each(WANTS.map((want) => [nameOf(want), want] as const))('%s', async (_, want) => {
    const preview = await createTryEngine().engine.preview(want);
    const names = preview.have.map((h) => h.thing.name);
    expect(new Set(names).size).toBe(names.length);
    expect(names.filter((n) => n.startsWith('day-'))).toHaveLength(want.days);
    expect(names.filter((n) => n.startsWith('root-'))).toHaveLength(want.place === 'cards' ? 2 : 0);
    // No slot of the lists is left without a name.
    expect(JSON.stringify(preview)).not.toMatch(/\{(root|daily|new)[a-z-]*\d*\}/);
    expect(preview.plan.canStart).toBe(true);
    // What the program cannot do yet is said on the page.
    if (want.place === 'cloud' || want.cloudSign) expect(preview.notBuilt?.join(' ')).toContain('not built yet');
    // The risk of a locked file is said once, on this page, and nowhere else.
    expect(!!preview.risk).toBe(want.place === 'file');
    expect(preview.plan.ready.split('; ').length).toBeGreaterThan(want.days + 1);
  });
});
