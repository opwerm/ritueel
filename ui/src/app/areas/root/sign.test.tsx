import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { ChangesPreview, ChangesWant } from '../../engine/changes';
import type { ProgramId } from '../../engine/sign';
import type { View } from '../../engine/types';
import { drawn, safePages, wordsOf, type Walked } from '../../testkit';
import { chooseRequest, goSign, kindOf, signOf, startSign } from '../../try/parts/sign.testkit';
import { person, TYPED, type Person } from '../../try/testkit';
import { GoalPlan } from '../changes/Goal';
import { KeyPage } from '../changes/KeyPage';
import { SignPage } from '../changes/Sign';

// Every page of signing an intermediate, from walks with each program and each place of a root, with every refusal.

const views: View[] = [];
const pages: NonNullable<Walked['pages']> = [];
const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);

const sheetOf = (service: string) => <KeyPage rest={['me', `service-${service}`]} />;

async function walk(jump: string, program: ProgramId, name: string): Promise<void> {
  const me = person();
  await startSign(me, jump);
  void me.engine.act({ do: 'sign-program', id: program });
  void me.engine.act({ do: 'sign-save-steps' });
  goSign(me, program, wait, 'sign-open');
  // Every made-up request, the good and the refused ones, and what can go wrong only with dropped files.
  for (let i = 0; i < 6; i++) chooseRequest(me);
  for (const files of [['example-mail-x509-intermediate.csr.pem', 'example-web-x509-intermediate.csr.pem'],['example-lamp.csr.pem'], ['example-secrets.csr.pem'], ['example-mail-x509-intermediate.csr.pem']]) void me.engine.act({ do: 'sign-drop', files });
  while (signOf(me).refused) chooseRequest(me);
  for (let i = 0; i < 12 && signOf(me).request?.service !== name; i++) chooseRequest(me);
  goSign(me, program, wait, 'sign-answer');
  void me.engine.act({ do: 'stop' });
  me.answer(me.asks('open'), { passphrase: TYPED.passphrase });
  goSign(me, program, wait, 'sign-install');
  void me.engine.act({ do: 'sign-save-steps' });
  goSign(me, program, wait);
  views.push(...me.seen);
  pages.push({ name: `the sheet of ${name} after ${jump}`, view: me.engine.view(), page: sheetOf(name) });
}

async function plan(jump: string, service?: string): Promise<void> {
  const me = person();
  me.controls.jump(jump);
  const want: ChangesWant = { goal: 'sign', key: 'me/root-main', service };
  const preview = await me.engine.change(want);
  pages.push({ name: `the plan ${jump} ${service ?? ''}`, view: me.engine.view(), page: (marked) => <GoalPlan want={want} back="#/keys" preview={marked<ChangesPreview>(preview)} /> });
}

beforeAll(async () => {
  vi.useFakeTimers();
  await walk('root-cards', 'sluis', 'example-build');
  await walk('root-cloud', 'sluis', 'example-api');
  await walk('root-file', 'openbao', 'example-secrets');
  await walk('root-cards', 'cert-manager', 'example-cluster');
  for (const service of ['example-mail', 'example-secrets']) {
    const me = person();
    await startSign(me, 'sign-services', { service });
    goSign(me, 'sluis', wait, 'sign-open');
    chooseRequest(me);
    chooseRequest(me);
    goSign(me, 'sluis', wait, 'sign-compare');
    void me.engine.act({ do: 'sign-compared', same: false });
    views.push(...me.seen);
    await plan('sign-services', service);
    pages.push({ name: `the sheet of ${service}, before its end`, view: me.seen[1] ?? me.engine.view(), page: sheetOf(service) });
  }
  for (const jump of ['root-cards', 'root-cloud', 'root-file']) await plan(jump);
});
afterAll(() => vi.useRealTimers());

describe('the walk through an intermediate', () => {
  it('meets every page and every refusal', () => {
    const steps = views.flatMap((v) => (v.goal?.open ? [{ kind: v.goal.steps[v.goal.at]?.kind, now: v.goal.now }] : []));
    const met = new Set(steps.map((s) => `${s.kind} ${s.now.phase}`));
    for (const state of ['program form', 'get form', 'open form', 'limits form', 'compare form', 'unlock form', 'answer form', 'answer done', 'install form']) expect(met, state).toContain(`sign-${state}`);
    for (const state of ['aws-sign-in form', 'aws-run form']) expect(met, state).toContain(state);
    const refused = new Set(steps.map((s) => s.now.root?.sign?.refused?.why).filter(Boolean));
    expect([...refused].sort()).toEqual(['damaged', 'key-type', 'no-proof', 'other-program', 'other-service', 'several']);
    expect(steps.some((s) => s.now.root?.sign?.differs)).toBe(true);
    expect(steps.some((s) => s.now.root?.sign?.allowFile)).toBe(true);
  });
});

safePages('an intermediate', () => ({ views, pages }));

describe('the words of an intermediate', () => {
  const at = async (jump: string, program: ProgramId, kind: string): Promise<Person> => {
    const me = person();
    await startSign(me, jump);
    goSign(me, program, wait, kind);
    return me;
  };
  const text = (me: Person) => wordsOf(drawn(me.engine.view()));

  it('says before the yes that ritueel cannot check where a plain key lives, on three pages', async () => {
    const me = await at('root-cards', 'openbao', 'sign-open');
    chooseRequest(me);
    expect(text(me)).toContain('ritueel cannot check where this key lives.');
    goSign(me, 'openbao', wait, 'yes');
    expect(text(me)).toContain('ritueel cannot check where this key lives.');
  });

  it('says of sluis that it is not tried, and of the others which version was tried and when, wherever it shows their steps', async () => {
    for (const kind of ['sign-program', 'sign-get', 'sign-install']) expect(text(await at('root-cards', 'sluis', kind)), kind).toContain('Not tried yet');
    expect(text(await at('root-cards', 'sluis', 'sign-get'))).toContain('ritueel was not tested with');
    for (const [program, version] of [['openbao', 'OpenBao 2.7.3'], ['cert-manager', 'cert-manager 1.22.0']] as const) {
      for (const kind of ['sign-get', 'sign-install']) {
        const says = text(await at('root-cards', program, kind));
        expect(says, `${program} ${kind}`).toContain(`Tried with ${version}`);
        expect(says).toContain('30 December 2026');
        expect(says).not.toContain('was not tested');
      }
    }
    // The recommendation stays beside the mark.
    expect(text(await at('root-cards', 'sluis', 'sign-program'))).toMatch(/sluisNot tried yet[^.]*\. Recommended\./);
  });

  it('says on the first page that a certificate ends soon, and leads to its renewal', () => {
    const me = person();
    me.controls.jump('sign-services');
    const html = drawn(me.engine.view());
    expect(wordsOf(html)).toContain('One thing is left.');
    expect(wordsOf(html)).toContain('The certificate of example-mail ends soon, on 23 Jan 2027.');
    expect(html).toContain('href="#/sign/me/root/example-mail"');
  });

  it('has no button that copies a command', async () => {
    for (const kind of ['sign-get', 'sign-install']) expect(drawn((await at('root-cards', 'openbao', kind)).engine.view())).not.toMatch(/>\s*Copy/i);
  });

  it('a refused request has no button that goes on', async () => {
    const me = await at('root-cards', 'openbao', 'sign-open');
    for (let i = 0; i < 5 && signOf(me).refused?.why !== 'key-type'; i++) chooseRequest(me);
    expect(kindOf(me)).toBe('sign-open');
    const says = text(me);
    for (const words of ['ritueel cannot sign this request.', 'RSA, 2048 bits', 'only over a key of the type P-384', 'Nothing is signed.', 'End this plan']) expect(says).toContain(words);
    expect(says).not.toContain('Yes,');
  });

  it('the plan stands behind "Sign an intermediate", and an old address says so', () => {
    const me = person();
    me.controls.jump('sign-services');
    const page = (...rest: string[]) => wordsOf(drawn(me.engine.view(), <SignPage rest={rest} />));
    expect(page('me', 'root')).toContain('This is what we will do.');
    expect(page('me', 'root', 'example-mail')).toContain('This is what we will do.');
    for (const old of [['nobody', 'root'], ['me', 'gpg'], ['me', 'root', 'nothing'], []]) expect(page(...old), old.join('/')).toContain('This key is not here any more.');
  });

  it('the sheet of a service says its limits, its end, and how to renew it', () => {
    const me = person();
    me.controls.jump('sign-services');
    const plainSheet = wordsOf(drawn(me.engine.view(), sheetOf('example-secrets')));
    for (const words of ['in OpenBao. ritueel cannot check where this key lives', 'secrets.example.org, for servers. You set these limits', 'Renew its certificate']) expect(plainSheet).toContain(words);
    const soon = drawn(me.engine.view(), sheetOf('example-mail'));
    expect(wordsOf(soon)).toContain('Renew its certificate now');
    expect(soon).toContain('href="#/sign/me/root/example-mail"');
  });
});
