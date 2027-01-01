// Test help: a person who starts a change and goes through its steps without a mistake.
import { pinField } from '../../engine/pin';
import type { ChangesPreview, ChangesWant } from '../../engine/changes';
import type { Ask } from '../../engine/types';
import { doRootStep } from '../../try/parts/root.testkit';
import { doStep, person, pinFor, TYPED, type Person } from '../../try/testkit';

export function at(jump: string): Person {
  const me = person();
  me.controls.jump(jump);
  return me;
}
export const cardId = (me: Person, name: string) => me.engine.view().cards.find((c) => c.name === name)?.id ?? '';

/** Opens the plan and presses "Start". */
export async function begin(me: Person, want: ChangesWant): Promise<ChangesPreview> {
  const preview = await me.engine.change(want);
  if (preview.ask) me.answer(preview.ask, { passphrase: TYPED.passphrase });
  return preview;
}

export const endFields = (ask: Extract<Ask, { kind: 'end' }>, name = ask.name) => ({ ...Object.fromEntries(ask.pins.map((p) => [pinField(p.card), pinFor(p.card)])), 'end-name': name });

/** Does the step of now. False when the step has no page yet. */
export function doChange(me: Person, wait: (milliseconds: number) => void, cardNow = true): boolean {
  const { goal, engine, controls } = me;
  const step = goal().steps[goal().at];
  switch (step?.kind) {
    case 'touch':
      for (const name of goal().now.missing ?? []) me.plugCard(name);
      for (const name of goal().now.extra ?? []) me.plugCard(name);
      if (goal().now.ask?.kind !== 'end') return doStep(me, wait);
      me.answer(me.asks('end'), endFields(me.asks('end')));
      controls.allTouches();
      wait(1800);
      return true;
    case 'by-itself':
      wait(2000);
      wait(1900);
      return true;
    case 'new-card-now':
      void engine.act({ do: 'card-now', now: cardNow });
      return true;
    case 'card-back':
      void engine.act({ do: 'card-is-back', placed: true });
      return true;
    case 'old-cards':
      void engine.act({ do: 'cards-marked' });
      return true;
    case 'overlap-day': {
      const today = me.engine.view().changes?.today;
      if (!today) return false;
      void engine.act({ do: 'overlap-day', day: { ...today, year: today.year + 1 } });
      return true;
    }
    default:
      // The steps of a certificate root too: a new root card brings a new certificate file, and is put away.
      return doRootStep(me, wait);
  }
}

/** Goes on until the goal is finished, or until a step that has no page yet. Gives the titles of the steps it saw. */
export function goThrough(me: Person, wait: (milliseconds: number) => void, cardNow = true): string[] {
  const titles: string[] = [];
  for (let i = 0; i < 60 && me.engine.view().goal; i++) {
    titles.push(me.title() ?? '');
    if (!doChange(me, wait, cardNow)) break;
  }
  return titles;
}
