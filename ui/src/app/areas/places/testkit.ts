// Test help of the area "places": what a person can want here, and the person of try/testkit.ts, who also knows the steps of
// this area.
import type { Place, Want } from '../../engine/types';
import { beginFields, doStep, type Person } from '../../try/testkit';

export const PLACES: Place[] = ['cards', 'cloud', 'file'];
export const PROJECT = { name: 'Example Tool', address: 'releases@example.org' };
export const SOFTWARE: Want = { way: 'software', place: 'cards', days: 1, old: true, cloudSign: false };

/** Every software key that a person can choose on the first day. */
export const SOFTWARE_WANTS: Want[] = PLACES.flatMap((place) =>
  PLACES.flatMap((signPlace) => [false, ...(place === 'cloud' && signPlace === 'cloud' ? [true] : [])].map((sharedAccount) => ({ ...SOFTWARE, place, signPlace, sharedAccount }))),
);
export const nameOf = (want: Want): string => `main key: ${want.place}, signing key: ${want.signPlace}${want.sharedAccount ? ', in one account' : ''}`;

/** Does the step of now, also a step of this area. False when the goal is finished. */
export function doPlaceStep(me: Person, wait: (milliseconds: number) => void): boolean {
  const { goal, engine } = me;
  if (!engine.view().goal) return false;
  switch (goal().steps[goal().at]?.kind) {
    case 'project':
      void engine.act({ do: 'project', ...PROJECT });
      return true;
    case 'cloud-account':
    case 'sign-account':
      void engine.act({ do: 'account-yes' });
      return true;
    case 'make-key':
      // After a stop an old key is asked for again.
      if (goal().now.ask) me.answer(me.asks('begin'), beginFields(me.asks('begin')));
      wait(2000);
      wait(1900);
      return true;
    case 'use-key':
      void engine.act({ do: 'use-read' });
      return true;
    case 'keyring':
      void engine.act({ do: 'keyring-save' });
      void engine.act({ do: 'next' });
      return true;
    default:
      return doStep(me, wait);
  }
}

/** Goes on until the step with this title is the step of now. */
export function goToPlace(me: Person, title: string, wait: (milliseconds: number) => void): void {
  for (let i = 0; i < 40 && me.title() !== title; i++) if (!doPlaceStep(me, wait)) break;
  if (me.title() !== title) throw new Error(`"${title}" was not reached, the step of now is "${me.title()}"`);
}
