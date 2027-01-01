// Test help for the area "root": the person of ../testkit.ts, who also knows the steps of a certificate root.
import type { Want } from '../../engine/types';
import { doStep, type Person } from '../testkit';

export const ROOT_NAME = 'Example Lab Root';
export const ROOT_WANT: Want = { way: 'root', place: 'cards', days: 1, old: false, cloudSign: false };

const AWS = {
  account: '111122223333',
  region: 'eu-central-1',
  replicaRegion: 'eu-west-1',
  adminRole: 'arn:aws:iam::111122223333:role/ritueel-admin',
  ceremonyRole: 'arn:aws:iam::111122223333:role/ritueel-ceremony',
  breakGlassRole: 'arn:aws:iam::111122223333:role/ritueel-break-glass',
  deletionRole: 'arn:aws:iam::111122223333:role/ritueel-deletion',
};

/** Does the step of now, without a mistake. */
export function doRootStep(me: Person, wait: (milliseconds: number) => void): boolean {
  const step = me.goal().steps[me.goal().at];
  switch (step?.kind) {
    case 'root-name':
      void me.engine.act({ do: 'root-name', name: ROOT_NAME });
      return true;
    case 'cloud-account':
      void me.engine.act({ do: 'account-yes' });
      return true;
    case 'root-make':
      wait(2000);
      wait(1900);
      return true;
    case 'aws-settings':
      void me.engine.act({ do: 'aws-settings', ...AWS });
      return true;
    case 'aws-sign-in':
      if (!me.goal().now.cloud?.sessions.length) void me.engine.act({ do: 'aws-profiles', admin: 'example-admin', ceremony: 'example-ceremony' });
      void me.engine.act({ do: 'aws-yes' });
      return true;
    case 'aws-run':
      me.answer(me.asks('yes'), { 'yes-name': me.asks('yes').name });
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
