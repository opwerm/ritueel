// Test help for signing an intermediate: the person of ../testkit.ts, who also knows these steps.
import type { ProgramId, SignNow } from '../../engine/sign';
import { doStep, TYPED, type Person } from '../testkit';
import { DOWNLOADS } from './choose';

export const signOf = (me: Person): SignNow => me.goal().now.root?.sign ?? {};
export const kindOf = (me: Person) => me.goal().steps[me.goal().at]?.kind;

/** "Choose the request file", and in the made-up folder Downloads the next request, as a person who goes through them. */
export function chooseRequest(me: Person): void {
  void me.engine.act({ do: 'sign-choose' });
  void me.engine.act({ do: 'choose-open', place: DOWNLOADS, names: [] });
  const files = me.engine.view().choose?.folder?.entries.filter((e) => /\.csr(\.pem)?$/i.test(e.name)) ?? [];
  const file = files[(signOf(me).opened ?? 0) % files.length];
  if (file) void me.engine.act({ do: 'choose-use', place: DOWNLOADS, names: [file.name] });
}

/** A person with ritueel open, who presses "Start" on the plan of the root of an owner. */
export async function startSign(me: Person, jump: string, { key = 'me/root-main', service }: { key?: string; service?: string } = {}): Promise<void> {
  me.controls.jump(jump);
  const { ask } = await me.engine.change({ goal: 'sign', key, service });
  if (ask) me.answer(ask, { passphrase: TYPED.passphrase });
}

/** Does the step of now, without a mistake. */
export function doSignStep(me: Person, program: ProgramId, wait: (milliseconds: number) => void): boolean {
  const act = me.engine.act;
  switch (kindOf(me)) {
    case 'sign-program':
      void act({ do: 'sign-program', id: program });
      return true;
    case 'sign-get':
      void act({ do: 'sign-have-files' });
      return true;
    case 'sign-open':
      if (!signOf(me).request || signOf(me).refused) chooseRequest(me);
      void act({ do: 'sign-request-yes' });
      return true;
    case 'sign-limits':
      void act({ do: 'sign-limits', names: ['lab.example.org', 'mail.example.org'], ranges: [], use: signOf(me).request?.asks?.which ?? 'servers' });
      return true;
    case 'sign-compare':
      void act({ do: 'sign-compared', same: true });
      return true;
    case 'aws-sign-in':
      if (!me.goal().now.cloud?.sessions.length) void act({ do: 'aws-profiles', admin: 'example-admin', ceremony: 'example-ceremony' });
      void act({ do: 'aws-yes' });
      return true;
    case 'aws-run':
      me.answer(me.asks('yes'), { 'yes-name': me.asks('yes').name });
      wait(2000);
      wait(1900);
      return true;
    case 'sign-unlock':
      me.answer(me.asks('open'), { passphrase: TYPED.passphrase });
      return true;
    case 'by-itself':
      wait(2000);
      wait(1900);
      return true;
    case 'sign-answer':
      void act({ do: 'sign-answer-save' });
      wait(2200);
      return true;
    case 'sign-install':
      void act({ do: 'sign-installed' });
      return true;
    case 'card-back':
      void act({ do: 'card-is-back', placed: true });
      return true;
    default:
      return doStep(me, wait);
  }
}

/** Goes on until a step of this kind, or to the end. Gives the kinds that it saw. */
export function goSign(me: Person, program: ProgramId, wait: (milliseconds: number) => void, until?: string): string[] {
  const kinds: string[] = [];
  for (let i = 0; i < 30 && me.engine.view().goal; i++) {
    const kind = kindOf(me) ?? '';
    if (kind === until) return kinds;
    kinds.push(kind);
    if (!doSignStep(me, program, wait)) break;
  }
  if (until) throw new Error(`"${until}" was not reached: ${kinds.join(', ')}`);
  return kinds;
}
