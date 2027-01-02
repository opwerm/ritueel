import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { playProgram, type Play } from '../../../scripts/play-program';
import type { Act, Ask, Engine, Goal, Problem, View } from '../engine/types';
import { drawn } from '../testkit';
import { createTryEngine, JUMPS, WAIT, type TryEngine } from '../try/engine';
import { pinField } from '../engine/pin';
import { beginFields, pinFor, SECRETS, TYPED, WANT } from '../try/testkit';
import { actOf } from './ask';
import { createProgramEngine, type ProgramEngine } from './engine';

// The same person walks through the same goals twice: with the made-up engine of "Try it", and with the engine of the program,
// which speaks to a server on this computer (scripts/play-program.ts). What the screens draw must be the same.
//
// Only the clock of the made-up cards stands still (the 15 seconds of a touch, the pause after a step). The network has the
// real one.

const real = { setTimeout, setImmediate };
const turn = () => new Promise<void>((done) => real.setImmediate(done));

interface Side {
  engine: () => Engine;
  /** The cards on the desk. */
  made: TryEngine;
  /** The person presses the button of a question and answers it. */
  answer: (ask: Ask, fields: Record<string, string>) => Promise<Problem[]>;
  /** Waits until the page shows what is true now. */
  settle: () => Promise<void>;
  end: () => Promise<void>;
}

const SIDES: Record<string, () => Promise<Side>> = {
  'the made-up engine': async () => {
    const made = createTryEngine();
    return { engine: () => made.engine, made, answer: async (ask, fields) => made.answer(ask, fields), settle: async () => undefined, end: async () => undefined };
  },
  'the engine of the program': async () => {
    const play = await playProgram();
    const { made } = play;
    let page: ProgramEngine | undefined;
    const is = () => page?.standing().health === 'well' && JSON.stringify(page.engine.view()) === JSON.stringify(made.engine.view());
    const settle = async () => {
      for (let i = 0; i < 20_000 && !is(); i++) await turn();
      expect(page?.standing()).toEqual({ health: 'well', trouble: undefined });
      expect(is()).toBe(true);
    };
    const load = async () => {
      page?.end();
      page = createProgramEngine({
        ask: (path, how) => fetch(play.origin + path, { ...how, headers: { ...how.headers, Origin: play.origin } }),
        later: (milliseconds, then) => {
          const timer = real.setTimeout(then, Math.min(milliseconds, 400));
          return () => clearTimeout(timer);
        },
      });
      page.start();
      await settle();
    };
    await load();
    plays.push(play);
    return {
      engine: () => (page as ProgramEngine).engine,
      made,
      answer: async (ask, fields) => {
        await page?.engine.act(actOf(ask, page.engine.view().goal?.now.fresh));
        // A question without a field is only the button.
        if (!play.asked()) return [];
        expect(play.asked()).toEqual(ask);
        const problems = play.answer(fields);
        // The window comes back from the question page, and the page is loaded anew.
        play.refuse();
        await load();
        return problems;
      },
      settle,
      end: async () => {
        page?.end();
        await play.close();
      },
    };
  },
};
let plays: Play[] = [];

for (const [name, open] of Object.entries(SIDES)) {
  describe(`with ${name}`, { timeout: 60_000 }, () => {
    let side: Side;
    beforeEach(async () => {
      plays = [];
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      side = await open();
    });
    afterEach(async () => {
      await side.end();
      vi.useRealTimers();
    });

    const view = (): View => side.engine().view();
    const goal = (): Goal => {
      const { goal } = view();
      if (!goal) throw new Error('there is no goal');
      return goal;
    };
    const title = () => view().goal?.steps[goal().at]?.title;
    const act = async (what: Act) => {
      await side.engine().act(what);
      await side.settle();
    };
    const wait = async (milliseconds: number) => {
      vi.advanceTimersByTime(milliseconds);
      await side.settle();
    };
    const answer = async (kind: Ask['kind'], fields: (ask: Ask) => Record<string, string>) => {
      const { ask } = goal().now;
      if (ask?.kind !== kind) throw new Error(`"${kind}" is not asked, but ${ask?.kind ?? 'nothing'}`);
      const problems = await side.answer(ask, fields(ask));
      await side.settle();
      return problems;
    };
    const plug = async (name: string) => {
      const card = view().cards.find((c) => c.name === name && (name || !c.plugged));
      if (!card) throw new Error('there is no such card');
      side.made.controls.plug(card.id);
      await side.settle();
      // A new card is asked how it looks before its PIN, and the person skips that here.
      const now = view().goal?.now;
      if (now?.phase === 'look') await act({ do: 'look', card: now.fresh ?? '', look: '', note: '' });
    };
    const begin = () => answer('begin', (ask) => (ask.kind === 'begin' ? beginFields(ask) : {}));

    /** Does the step of now, without a mistake. */
    async function step(): Promise<void> {
      const now = goal().steps[goal().at];
      switch (now?.kind) {
        case 'old-key':
          return void (await answer('old-key', () => ({ 'old-passphrase': TYPED.old })));
        case 'passphrase':
          return void (await answer('new-passphrase', () => ({ passphrase: TYPED.passphrase, 'passphrase-again': TYPED.passphrase })));
        case 'new-card':
          if (goal().now.phase === 'plug') await plug('');
          await answer('new-pin', () => ({ [pinField(now.card)]: pinFor(now.card) }));
          side.made.controls.touch(goal().now.waits?.id ?? '');
          return wait(1500);
        case 'end-places':
          return act({ do: 'places-chosen' });
        case 'yes':
          return void (await answer('yes', (ask) => ({ 'yes-name': ask.kind === 'yes' ? ask.name : '' })));
        case 'touch':
          for (const name of [...(goal().now.missing ?? []), ...(goal().now.extra ?? [])]) await plug(name);
          await begin();
          side.made.controls.allTouches();
          return wait(1800);
        case 'files':
          await act({ do: 'save-files' });
          return wait(1700);
        case 'publish': {
          const ask = view().publish?.find((p) => p.id === now.id)?.ask;
          if (ask) await side.answer(ask, { yes: 'on' });
          return act({ do: 'publish-next' });
        }
        case 'use-card':
          return act({ do: 'card-used', card: now.card });
        case 'root-away':
          return act({ do: 'root-away', there: now.cards });
        default:
          throw new Error(`this person cannot do "${now?.title}"`);
      }
    }
    async function goTo(wanted: string): Promise<void> {
      for (let i = 0; i < 20 && title() !== wanted; i++) await step();
      expect(title()).toBe(wanted);
    }

    it('the first own GPG key goes through its steps in the order of the lists, to the end', async () => {
      await act({ do: 'start', want: WANT });
      const titles: (string | undefined)[] = [];
      while (view().goal && titles.length < 20) {
        titles.push(title());
        await step();
      }
      expect(titles).toEqual([
        'Open your old key',
        'Choose one passphrase',
        'Make root-a ready',
        'Make root-b ready',
        'Choose two places for files',
        'Say yes to this plan',
        'Make the two main keys',
        'Save the files that can end a key',
        'Make day-a ready',
        'Make the keys of day-a',
        'Publish your new keys',
        'Use day-a on this computer',
        'Put the root cards away',
      ]);
      expect(titles.indexOf('Choose two places for files')).toBeLessThan(titles.indexOf('Say yes to this plan'));
      expect(view().just).toEqual({ made: 'gpg' });
      expect(view().owners).toHaveLength(1);
      expect(drawn(view())).toContain('things are left.');
      // What was typed went to the question page, and to no message of the page.
      const sent = plays.flatMap((play) => play.heard).join('\n');
      for (const secret of SECRETS) expect(sent).not.toContain(secret);
      for (const secret of SECRETS) expect(JSON.stringify(view())).not.toContain(secret);
    });

    it('a goal stops and goes on after the passphrase, and a wrong one opens nothing', async () => {
      await act({ do: 'start', want: WANT });
      await goTo('Make root-b ready');
      await act({ do: 'stop' });
      expect(goal()).toMatchObject({ open: false, now: { ask: { kind: 'open' } } });
      expect(await answer('open', () => ({ passphrase: 'not the right words' }))).toEqual([{ field: 'passphrase', why: 'wrong' }]);
      expect(goal().open).toBe(false);
      expect(await answer('open', () => ({ passphrase: TYPED.passphrase }))).toEqual([]);
      expect([goal().open, title()]).toEqual([true, 'Make root-b ready']);
    });

    it('a late touch stops the step, and the person starts it again', async () => {
      await act({ do: 'start', want: WANT });
      await goTo('Make root-a ready');
      await plug('');
      await answer('new-pin', () => ({ [pinField('root-a')]: pinFor('root-a') }));
      expect(goal().now.waits?.name).toBe('root-a');
      await wait(WAIT);
      expect(goal().now).toMatchObject({ phase: 'missed', stop: { why: 'late' } });
      await act({ do: 'again' });
      expect(goal().now.phase).toBe('touch');
    });

    it('a wish that does not fit the step changes nothing', async () => {
      await act({ do: 'start', want: WANT });
      const before = JSON.stringify(view());
      await act({ do: 'start', want: { ...WANT, days: 2 } });
      await act({ do: 'next' });
      await act({ do: 'continue' });
      expect(JSON.stringify(view())).toBe(before);
    });

    it('a plan that cannot start says why, for each way and place', async () => {
      const other = createTryEngine().engine;
      const plans = [];
      for (const way of ['gpg', 'root', 'software'] as const) {
        for (const place of ['cards', 'cloud', 'file'] as const) {
          const want = { ...WANT, way, place, old: false };
          const preview = await side.engine().preview(want);
          expect(JSON.stringify(preview)).toBe(JSON.stringify(await other.preview(want)));
          plans.push(preview.plan);
        }
      }
      expect(plans.some(({ canStart }) => canStart)).toBe(true);
      for (const { canStart, why } of plans) expect(canStart || !!why).toBe(true);
    });

    it('the plan of a change is the one of the program, and it asks for the passphrase first', async () => {
      await act({ do: 'start', want: WANT });
      for (let i = 0; i < 20 && view().goal; i++) await step();
      const want = { goal: 'add-card', key: view().changes?.keys[0]?.id ?? '' } as const;
      const change = await side.engine().change(want);
      expect(change).toMatchObject({ canStart: true, ask: { kind: 'open', then: { do: 'change', want } } });
      expect(await side.answer(change.ask as Ask, { passphrase: TYPED.passphrase })).toEqual([]);
      await side.settle();
      expect(goal().open).toBe(true);
    });

    it('each place that "Try it" can jump to is drawn the same', async () => {
      expect(JUMPS.length).toBeGreaterThan(5);
      for (const { id } of JUMPS) {
        side.made.controls.jump(id);
        await side.settle();
        expect(drawn(view()) === drawn(side.made.engine.view()), id).toBe(true);
      }
    });
  });
}
