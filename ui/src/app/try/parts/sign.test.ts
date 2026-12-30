import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { limitsProblem, namesOf, type ProgramId } from '../../engine/sign';
import { catalogue } from '../../lists/catalogue';
import { person, SECRETS, TYPED, type Person } from '../testkit';
import { chooseRequest, goSign, kindOf, signOf, startSign } from './sign.testkit';

// Signing an intermediate with the made-up engine: three programs, three places of a root, every refusal, and what stands on
// "Your keys" afterwards. "Nothing is signed" means everywhere: no service on the keys, and no line that says so.

const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
let me: Person;
beforeEach(() => {
  vi.useFakeTimers();
  me = person();
});
afterEach(() => vi.useRealTimers());

const services = () => (me.engine.view().changes?.keys ?? []).filter((k) => k.kind === 'service');
const service = (name: string) => services().find((k) => k.names[0] === name);
const tile = (name: string) => me.engine.view().owners.flatMap((o) => o.groups.flatMap((g) => g.tiles)).find((t) => t.title === `Intermediate of ${name}`);
const done = () => (me.engine.view().changes?.done ?? []).map((d) => d.text);
const choose = () => chooseRequest(me);
const drop = (...files: string[]) => void me.engine.act({ do: 'sign-drop', files });
const why = () => signOf(me).refused?.why;
async function openPage(program: ProgramId, jump = 'root-cards'): Promise<void> {
  await startSign(me, jump);
  goSign(me, program, wait, 'sign-open');
}

describe('signing an intermediate', () => {
  it.each([
    ['root-cards', ['yes', 'touch', 'sign-answer', 'sign-install', 'card-back']],
    ['root-both', ['yes', 'touch', 'sign-answer', 'sign-install', 'card-back']],
    ['root-cloud', ['yes', 'sign-cloud', 'by-itself', 'sign-answer', 'sign-install']],
    ['root-file', ['yes', 'sign-unlock', 'by-itself', 'sign-answer', 'sign-install']],
  ])('%s goes through its steps for each program', async (jump, signs) => {
    for (const [program, name, limits] of [
      ['sluis', 'example-mail', []],
      ['openbao', 'example-secrets', ['sign-limits']],
      ['cert-manager', 'example-cluster', ['sign-limits']],
    ] as const) {
      await startSign(me, jump);
      expect(goSign(me, program, wait), program).toEqual(['sign-program', 'sign-get', 'sign-open', ...limits, 'sign-compare', ...signs]);
      expect(services().map((k) => k.names[0])).toEqual([name]);
      expect(service(name)?.until).toBe('29 Jan 2028');
      expect(tile(name)?.text).toContain('Its certificate is valid until 29 Jan 2028.');
      expect(done()[0]).toContain(`Certificate signed for the service ${name}`);
    }
  });

  it('for every owner that has a root, and the service stands with that owner', async () => {
    for (const [key, owner, card] of [
      ['me/root-main', 'me', 'root-a'],
      ['lab/root-main', 'lab', 'root-a'],
      ['company/root-main', 'company', 'root-c'],
    ] as const) {
      await startSign(me, 'owners', { key });
      goSign(me, 'openbao', wait, 'touch');
      expect(me.goal().steps[me.goal().at]).toMatchObject({ cards: [card], run: 'sign-request' });
      goSign(me, 'openbao', wait);
      expect(service('example-secrets')?.id).toBe(`${owner}/service-example-secrets`);
    }
  });

  it('asks for the name of the root as a yes, and says what the certificate allows', async () => {
    await startSign(me, 'root-cards');
    goSign(me, 'openbao', wait, 'yes');
    expect(me.asks('yes').name).toBe('Example Lab Root');
    expect(me.goal().steps[me.goal().at]).toMatchObject({
      covers: [
        'The certificate allows example-secrets to sign for lab.example.org and mail.example.org, for servers.',
        'No further intermediate below it. Valid for 13 months. No IP addresses.',
        'ritueel cannot check where this key lives. A plain request carries no proof.',
      ],
    });
    expect(services()).toEqual([]);
  });

  it('needs one root card, its PIN and two touches', async () => {
    await startSign(me, 'root-cards');
    goSign(me, 'sluis', wait, 'touch');
    expect(me.goal().now).toMatchObject({ phase: 'cards', missing: ['root-a'] });
    me.plugCard('root-a');
    expect(me.asks('begin').pins).toMatchObject([{ card: 'root-a', which: 'root-card' }]);
    expect(me.goal().steps[me.goal().at]).toMatchObject({ title: 'Sign the certificate of example-mail', touches: 2 });
  });

  it('gives a plain request the certificate alone, and sluis two files', async () => {
    await startSign(me, 'root-cards');
    goSign(me, 'sluis', wait, 'sign-answer');
    expect(signOf(me).answer?.files).toEqual(['example-mail-x509-intermediate.cert.pem', 'example-mail-x509-intermediate.result.json']);
    await startSign(me, 'root-cards');
    goSign(me, 'openbao', wait, 'sign-answer');
    expect(signOf(me).answer).toEqual({ files: ['example-secrets.cert.pem'], savedIn: 'Folder Documents/keys' });
    void me.engine.act({ do: 'sign-answer-place' });
    void me.engine.act({ do: 'choose-use', place: '/media/person/SAFE-1', names: [] });
    expect(signOf(me).answer?.savedIn).toBe('USB stick SAFE-1');
    goSign(me, 'openbao', wait, 'sign-install');
    expect(signOf(me).steps?.list.map((s) => s.command).filter(Boolean)).toEqual(['bao write pki/intermediate/set-signed certificate=@example-secrets.cert.pem', 'bao write pki/config/issuers default=ISSUER']);
  });

  it('keeps the certificate when the person stops right after the signature', async () => {
    await startSign(me, 'root-cards');
    goSign(me, 'sluis', wait, 'sign-answer');
    void me.engine.act({ do: 'stop' });
    expect(service('example-mail')).toBeDefined();
    me.answer(me.asks('open'), { passphrase: TYPED.passphrase });
    expect(kindOf(me)).toBe('sign-answer');
  });

  it('keeps the opened request over a stop, and shows no typed secret', async () => {
    await openPage('openbao', 'root-file');
    choose();
    void me.engine.act({ do: 'stop' });
    me.answer(me.asks('open'), { passphrase: TYPED.passphrase });
    expect(signOf(me).request?.service).toBe('example-secrets');
    goSign(me, 'openbao', wait);
    const all = JSON.stringify(me.seen);
    for (const secret of SECRETS) expect(all).not.toContain(secret);
  });

  it('does nothing while ritueel is closed', () => {
    me.controls.jump('root-cards');
    void me.engine.act({ do: 'change', want: { goal: 'sign', key: 'me/root-main' } });
    expect(me.engine.view().goal).toBeUndefined();
  });
});

describe('the steps in the other program', () => {
  it.each(['sluis', 'openbao', 'cert-manager'] as const)('%s: each command of the lists stands in one step', async (program) => {
    await startSign(me, 'root-cards');
    void me.engine.act({ do: 'sign-program', id: program });
    const get = signOf(me).steps?.list ?? [];
    const lists = catalogue().requests.find((r) => r.id === program);
    expect(get.map((s) => s.text).join(' ')).toBe(lists?.get?.text);
    expect(get.flatMap((s) => s.command ?? [])).toEqual(lists?.get?.type ?? []);
    goSign(me, program, wait, 'sign-install');
    const install = signOf(me).steps?.list ?? [];
    expect(install.map((s) => s.text).join(' ')).toBe(lists?.install?.text);
    expect(install.flatMap((s) => s.command ?? [])).toHaveLength(lists?.install?.type.length ?? -1);
    // An empty command would be a sentence without its line.
    expect([...get, ...install].every((s) => s.command !== '')).toBe(true);
  });

  it('are saved as a file, for each page again', async () => {
    await startSign(me, 'root-cards');
    void me.engine.act({ do: 'sign-program', id: 'openbao' });
    expect(signOf(me).steps?.saved).toBeUndefined();
    void me.engine.act({ do: 'sign-save-steps' });
    expect(signOf(me).steps?.saved).toBe('sign-an-intermediate-openbao.txt');
    goSign(me, 'openbao', wait, 'sign-install');
    expect(signOf(me).steps?.saved).toBeUndefined();
    void me.engine.act({ do: 'sign-save-steps' });
    expect(signOf(me).steps?.saved).toBe('install-an-intermediate-openbao.txt');
  });

  it('marks the program that nobody tried, as the lists do, and another program can be chosen', async () => {
    await startSign(me, 'root-cards');
    expect(signOf(me).programs?.map((p) => [p.title, p.plain, p.notTried])).toEqual([
      ['sluis', false, true],
      ['OpenBao', true, false],
      ['cert-manager', true, false],
    ]);
    void me.engine.act({ do: 'sign-program', id: 'openbao' });
    void me.engine.act({ do: 'sign-other-program' });
    expect(kindOf(me)).toBe('sign-program');
    void me.engine.act({ do: 'sign-program', id: 'sluis' });
    expect(me.goal().steps.map((s) => s.kind)).not.toContain('sign-limits');
  });
});

describe('a request that ritueel refuses', () => {
  /** Clicks until this refusal comes. */
  function until(refusal: string): void {
    for (let i = 0; i < 10 && why() !== refusal; i++) choose();
    expect(why()).toBe(refusal);
  }
  it.each([
    ['openbao', 'key-type'],
    ['openbao', 'damaged'],
    ['cert-manager', 'key-type'],
    ['cert-manager', 'damaged'],
    ['sluis', 'no-proof'],
    ['sluis', 'damaged'],
  ] as const)('%s: %s, and there is no way on but another file', async (program, refusal) => {
    await openPage(program);
    until(refusal);
    expect(signOf(me).fingerprint).toBeUndefined();
    void me.engine.act({ do: 'sign-request-yes' });
    expect(kindOf(me)).toBe('sign-open');
    choose();
    if (!why()) void me.engine.act({ do: 'sign-request-yes' });
    void me.engine.act({ do: 'sign-end' });
    expect(services()).toEqual([]);
  });

  it('ends the plan when the person wants that, and signs nothing', async () => {
    await openPage('openbao');
    void me.engine.act({ do: 'sign-end' });
    expect(kindOf(me)).toBe('sign-open');
    until('key-type');
    void me.engine.act({ do: 'sign-end' });
    expect(me.engine.view().goal).toBeUndefined();
    expect(services()).toEqual([]);
    expect(done()[0]).toBe('Request of a service not signed: ritueel refused it.');
  });

  it('a file that is dropped counts by its name', async () => {
    await openPage('sluis');
    const [csr, proof] = ['example-web-x509-intermediate.csr.pem', 'example-web-x509-intermediate.proof.json'];
    drop(csr);
    expect(why()).toBe('no-proof');
    drop(proof, csr);
    expect(why()).toBeUndefined();
    expect(signOf(me).request).toMatchObject({ service: 'example-web', lives: { place: 'cards', shared: false } });
    drop('holiday.jpg');
    expect(why()).toBe('damaged');
    drop(csr, 'example-mail-x509-intermediate.csr.pem');
    expect(why()).toBe('several');
    drop('example-secrets.csr.pem');
    expect(why()).toBe('other-program');
    const { opened } = signOf(me);
    drop();
    expect(signOf(me).opened).toBe(opened);
  });

  it('a request of sluis is never taken as a plain one, with or without its proof', async () => {
    await openPage('openbao');
    drop('example-web-x509-intermediate.csr.pem', 'example-web-x509-intermediate.proof.json');
    expect(why()).toBe('other-program');
    drop('example-web-x509-intermediate.csr.pem');
    expect(why()).toBe('no-proof');
  });
});

describe('where the key of the service lives', () => {
  const place = async (jump: string, name: string) => {
    await openPage('sluis', jump);
    for (let i = 0; i < 6 && signOf(me).request?.service !== name; i++) choose();
  };
  it('in the account of a cloud root it is said, and nowhere else', async () => {
    await place('root-cloud', 'example-api');
    expect(signOf(me).request?.lives).toEqual({ place: 'cloud', shared: true });
    goSign(me, 'sluis', wait);
    expect(service('example-api')?.service).toMatchObject({ shared: true });
    await place('root-cards', 'example-api');
    expect(signOf(me).request?.lives).toEqual({ place: 'cloud', shared: false });
  });
  it('in a locked file it is allowed once for each owner', async () => {
    await place('root-cards', 'example-build');
    expect(signOf(me).allowFile).toBe(true);
    goSign(me, 'sluis', wait);
    expect(done()).toContain('Keys of services in a locked file allowed.');
    const { ask } = await me.engine.change({ goal: 'sign', key: 'me/root-main', service: 'example-build' });
    if (ask) me.answer(ask, { passphrase: TYPED.passphrase });
    goSign(me, 'sluis', wait, 'sign-open');
    choose();
    expect(signOf(me)).toMatchObject({ request: { service: 'example-build' }, allowFile: false });
  });
});

describe('the limits of a plain request', () => {
  it('are read as they are typed', () => {
    expect(namesOf(' Lab.Example.org, *.mail.example.org,lab.example.org ;.a.example ')).toEqual(['lab.example.org', 'mail.example.org', 'a.example']);
    expect(namesOf(' , ')).toEqual([]);
  });
  it.each([
    [[], 'servers', undefined, { names: 'empty', use: undefined }],
    [['10.0.0.1'], 'servers', undefined, { names: 'address', use: undefined }],
    [['10.0.0.0/8'], 'servers', undefined, { names: 'address', use: undefined }],
    [['2001:db8::1'], 'servers', undefined, { names: 'address', use: undefined }],
    [['lab'], 'servers', undefined, { names: 'signs', use: undefined }],
    [['lab_x.example.org'], 'servers', undefined, { names: 'signs', use: undefined }],
    [['-lab.example.org'], 'servers', undefined, { names: 'signs', use: undefined }],
    [['lab.example.org'], undefined, undefined, { names: undefined, use: 'empty' }],
    [['lab.example.org'], 'servers', 'both', { names: undefined, use: 'differs' }],
    [['lab.example.org'], 'both', 'both', undefined],
    [['lab.example.org'], 'clients', undefined, undefined],
  ] as const)('%j for %s, asked for %s', (names, use, asks, problem) => {
    expect(limitsProblem([...names], use, asks)).toEqual(problem);
  });
  it('that are wrong are not taken, also when a page sends them', async () => {
    await startSign(me, 'root-cards');
    goSign(me, 'cert-manager', wait, 'sign-limits');
    void me.engine.act({ do: 'sign-limits', names: ['lab.example.org'], ranges: [], use: 'servers' });
    void me.engine.act({ do: 'sign-limits', names: ['10.0.0.1'], ranges: [], use: 'both' });
    void me.engine.act({ do: 'sign-limits', names: ['lab.example.org'], ranges: ['0.0.0.0/0'], use: 'both' });
    expect(kindOf(me)).toBe('sign-limits');
    void me.engine.act({ do: 'sign-limits', names: ['lab.example.org'], ranges: [], use: 'both' });
    expect(kindOf(me)).toBe('sign-compare');
  });
  it('may hold ranges of IP addresses, and what the yes covers says them', async () => {
    await startSign(me, 'root-cards');
    goSign(me, 'cert-manager', wait, 'sign-limits');
    void me.engine.act({ do: 'sign-limits', names: ['lab.example.org'], ranges: ['192.0.2.0/24'], use: 'both' });
    expect(signOf(me).limits).toEqual({ names: ['lab.example.org'], ranges: ['192.0.2.0/24'], which: 'both' });
    void me.engine.act({ do: 'sign-compared', same: true });
    expect(JSON.stringify(me.goal().steps[me.goal().at])).toContain('for lab.example.org and the addresses 192.0.2.0/24');
    expect(JSON.stringify(me.goal().steps[me.goal().at])).toContain('No other IP address.');
  });
  it('stand on the sheet of the service, with what ritueel cannot check', async () => {
    await startSign(me, 'root-cards');
    goSign(me, 'openbao', wait);
    expect(service('example-secrets')?.service).toEqual({ program: 'OpenBao', plain: { names: ['lab.example.org', 'mail.example.org'], which: 'servers' }, shared: false, soon: false });
    expect(tile('example-secrets')?.text).toBe('Its key is in OpenBao. ritueel cannot check where this key lives. Its certificate is valid until 29 Jan 2028.');
  });
});

describe('the fingerprint', () => {
  it('has 64 hexadecimal digits in groups of four', async () => {
    await startSign(me, 'root-cards');
    goSign(me, 'sluis', wait, 'sign-compare');
    expect(signOf(me).fingerprint).toMatch(/^([0-9a-f]{4} ){15}[0-9a-f]{4}$/);
  });
  it('that is different ends the plan, and nothing is signed: no act and no stop goes past it', async () => {
    await startSign(me, 'root-cards');
    goSign(me, 'openbao', wait, 'sign-compare');
    void me.engine.act({ do: 'sign-compared', same: false });
    expect(signOf(me).differs).toBe(true);
    for (const act of [{ do: 'sign-compared', same: true }, { do: 'again' }, { do: 'next' }, { do: 'sign-installed' }] as const) void me.engine.act(act);
    void me.engine.act({ do: 'stop' });
    me.answer(me.asks('open'), { passphrase: TYPED.passphrase });
    expect(kindOf(me)).toBe('sign-compare');
    expect(signOf(me).differs).toBe(true);
    void me.engine.act({ do: 'sign-end' });
    expect(me.engine.view().goal).toBeUndefined();
    expect(services()).toEqual([]);
    expect(done()[0]).toBe('Request of example-secrets not signed: the fingerprints differ.');
    // The next plan starts fresh.
    await startSign(me, 'root-cards');
    expect(signOf(me).differs).toBeUndefined();
  });
});

describe('renewing an intermediate before its end', () => {
  it('starts at the steps of its program, and gives the service a later end', async () => {
    me.controls.jump('sign-services');
    expect(service('example-mail')).toMatchObject({ until: '23 Jan 2027', service: { soon: true } });
    expect(tile('example-mail')?.text).toBe('Its key lives in a cloud key service. Its certificate ends soon, on 23 Jan 2027.');
    expect(service('example-secrets')?.service?.soon).toBe(false);
    // It is also left to do, on the first page.
    const soon = () => me.engine.view().left.filter((l) => l.kind === 'service-soon');
    expect(soon()).toEqual([{ kind: 'service-soon', key: 'me/service-example-mail', name: 'example-mail', until: '23 Jan 2027' }]);
    await startSign(me, 'sign-services', { service: 'example-mail' });
    expect(me.goal().title).toBe('Renew the certificate of example-mail');
    expect(kindOf(me)).toBe('sign-get');
    goSign(me, 'sluis', wait, 'sign-open');
    choose();
    expect(signOf(me).request).toMatchObject({ service: 'example-mail', sameKey: true });
    goSign(me, 'sluis', wait);
    expect(services().map((k) => k.names[0])).toEqual(['example-mail', 'example-secrets']);
    expect(service('example-mail')).toMatchObject({ until: '29 Jan 2028', service: { soon: false } });
    expect(soon()).toEqual([]);
  });
  it('refuses the request of another service', async () => {
    await startSign(me, 'sign-services', { service: 'example-mail' });
    goSign(me, 'sluis', wait, 'sign-open');
    choose();
    choose();
    expect(why()).toBe('other-service');
    void me.engine.act({ do: 'sign-request-yes' });
    expect(kindOf(me)).toBe('sign-open');
  });
  it('of OpenBao says that the key is a new one, and asks for the limits again', async () => {
    await startSign(me, 'sign-services', { service: 'example-secrets' });
    expect(goSign(me, 'openbao', wait, 'sign-limits')).toEqual(['sign-get', 'sign-open']);
    expect(signOf(me).request?.sameKey).toBe(false);
  });
  it('works for a service that was there before, and for no other name', async () => {
    await startSign(me, 'owners', { key: 'lab/root-main', service: 'example-mail' });
    goSign(me, 'sluis', wait);
    expect(services().filter((k) => k.names[0] === 'example-mail')).toHaveLength(1);
    await expect(me.engine.change({ goal: 'sign', key: 'lab/root-main', service: 'nothing' })).rejects.toThrow();
  });
});

describe('the plan', () => {
  it.each([
    ['root-cards', 'Your root signs. You need root-a and its PIN. 2 touches.', 5, 'This is built, and proven with test keys only.'],
    ['root-cloud', 'Your root signs, in your cloud account. You need the sign-in to it. No touches.', 4, 'This is built, and was never run against the real cloud service.'],
    ['root-file', 'Your root signs. You need your passphrase. No touches.', 4, 'This is not built yet with the key in a locked file. It works with the keys on two cards.'],
  ])('%s', async (jump, signs, parts, today) => {
    me.controls.jump(jump);
    const plan = await me.engine.change({ goal: 'sign', key: 'me/root-main' });
    expect(plan.rows).toHaveLength(parts);
    expect(plan.rows[2]?.does).toBe(signs);
    expect(plan.ready).not.toContain('root-b');
    expect(plan.ready).not.toMatch(/[{}]/);
    expect(plan.notBuilt).toBe(`${today} Here you can click through it.`);
    expect(plan.canStart).toBe(true);
  });
  it('has the parts of the goal', async () => {
    me.controls.jump('root-cards');
    const { rows } = await me.engine.change({ goal: 'sign', key: 'me/root-main' });
    await startSign(me, 'root-cards');
    expect(me.goal().parts).toEqual(rows.map((r) => r.title));
  });
});
