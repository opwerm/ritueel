// Test help for the area "root": the person of ../testkit.ts, who also knows the steps of a certificate root.
import type { Want } from '../../engine/types';
import { doStep, type Person } from '../testkit';

export const ROOT_NAME = 'Example Lab Root';
export const ROOT_WANT: Want = { way: 'root', place: 'cards', days: 1, old: false, cloudSign: false };

/** Does the step of now, without a mistake. */
export function doRootStep(me: Person, wait: (milliseconds: number) => void): boolean {
  const step = me.goal().steps[me.goal().at];
  switch (step?.kind) {
    case 'root-name':
      void me.engine.act({ do: 'root-name', name: ROOT_NAME });
      return true;
    case 'root-account':
      void me.engine.act({ do: 'root-account', answer: 'yes' });
      return true;
    case 'root-make':
      wait(2000);
      wait(1900);
      return true;
    case 'root-certificate':
      void me.engine.act({ do: 'root-certificate-save' });
      wait(2200);
      return true;
    case 'root-away':
      void me.engine.act({ do: 'root-away', there: step.cards });
      return true;
    default:
      return doStep(me, wait);
  }
}

/** Goes on until the step with this title is the step of now. */
export function goToRoot(me: Person, title: string, wait: (milliseconds: number) => void): void {
  for (let i = 0; i < 20 && me.title() !== title; i++) if (!doRootStep(me, wait)) break;
  if (me.title() !== title) throw new Error(`"${title}" was not reached, the step of now is "${me.title()}"`);
}
