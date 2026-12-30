// The made-up engine of "Sign an intermediate": the plan, the steps for each program and each place of the root, the made-up
// requests with everything that ritueel refuses, and the service on "Your keys" afterwards.
//
// The programs, their steps and their commands come from the lists of the program. No other program is called, no file is
// opened and no key is made: "Choose the request file" shows made-up files (choose.ts), and dropped files count by their
// names only.
import type { ChangesPreview, ChangesWant } from '../../engine/changes';
import { rangesOf } from '../../engine/ranges';
import { limitsProblem, signsFor, type HowStep, type Limits, type Program, type ProgramId, type Refused, type SignNow, type SignRequest } from '../../engine/sign';
import type { Now, Place, StepKind } from '../../engine/types';
import { catalogue, planOf } from '../../lists/catalogue';
import { list, USE_WORDS } from '../../lib/words';
import { certificateLine } from '../lines';
import type { Machine, TryPart } from '../part';
import type { MadeGoal, MadeStep, World } from '../world';
import { dayText, keysOf, later, nameOf, note, partnerOf, programName, sameKey, setKey, thingOf, type MadeKey, type MadeService } from './changesKeys';
import { mainAccount } from './soft';

/** Where "Try it" proposes to save a file. */
export const SAVE_IN = 'Folder Documents/keys';

type SignWant = Extract<ChangesWant, { goal: 'sign' }>;

/** What the goal of now knows. */
export interface SignWorld {
  /** The root: the owner of its key. */
  owner: string;
  /** The service whose certificate is renewed. */
  again?: string;
  program?: ProgramId;
  request?: MadeRequest;
  refused?: Refused;
  opened: number;
  limits?: Limits;
  differs?: boolean;
  /** The step whose instructions the person saved as a file. */
  stepsSaved?: StepKind;
  savedIn: string;
}
const freshSign = (owner: string): SignWorld => ({ owner, opened: 0, savedIn: SAVE_IN });

/* ---- the programs, from the lists ---- */

const requestOf = (id: ProgramId) => catalogue().requests.find((r) => r.id === id);
const PROGRAMS: ProgramId[] = ['sluis', 'openbao', 'cert-manager'];

/** The mark "Not tried yet" and the words about a run with the real program are those of the lists. */
function programOf(id: ProgramId): Program {
  const { title = id, summary = '', limits = false, note: about, have = '', mark = '', tried } = requestOf(id) ?? {};
  return { id, title, summary, plain: limits, note: about || undefined, notTried: mark !== '', tried: tried || undefined, have };
}

/** One step for each sentence. A sentence with "this command" takes the next line that the lists have to type. */
function howTo(id: ProgramId, which: 'get' | 'install', stem?: string): HowStep[] {
  const { text = '', type = [] } = requestOf(id)?.[which] ?? {};
  const named = (words: string) => (stem ? words.replace('answer.cert.pem', `${stem}.cert.pem`) : words);
  let next = 0;
  return text.split(/(?<=\.) /).map((words) => (words.includes('this command') ? { text: words, command: named(type[next++] ?? '') } : { text: words }));
}

/* ---- the made-up requests ---- */

interface MadeRequest extends SignRequest {
  program: ProgramId;
  /** What is wrong with it, whoever opens it. */
  bad?: Refused;
}
const ofSluis = (service: string, zone: string, place: 'cards' | 'cloud' | 'file', shared = false): MadeRequest => ({
  program: 'sluis',
  service,
  files: [`${service}-x509-intermediate.csr.pem`, `${service}-x509-intermediate.proof.json`],
  names: zone,
  lives: { place, shared },
});
const plain = (program: ProgramId, service: string, end: string, more: Partial<MadeRequest> = {}): MadeRequest => ({
  program,
  service,
  files: [`${service}${end}`],
  subject: `${service} intermediate`,
  keyType: 'P-384',
  ...more,
});
const alone = (request: MadeRequest): MadeRequest => ({ ...request, files: request.files.slice(0, 1), bad: 'no-proof' });

/** In the order of the clicks: first the good ones, then those that ritueel refuses. */
const REQUESTS: MadeRequest[] = [
  ofSluis('example-mail', 'mail.example.org', 'cloud'),
  ofSluis('example-web', 'web.example.org', 'cards'),
  ofSluis('example-api', 'api.example.org', 'cloud', true),
  ofSluis('example-build', 'build.example.org', 'file'),
  alone(ofSluis('example-shop', 'shop.example.org', 'cloud')),
  { ...ofSluis('example-files', 'files.example.org', 'cloud'), bad: 'damaged' },
  plain('openbao', 'example-secrets', '.csr.pem'),
  plain('openbao', 'example-legacy', '.csr.pem', { keyType: 'RSA, 2048 bits', bad: 'key-type' }),
  plain('openbao', 'example-notes', '.csr.pem', { bad: 'damaged' }),
  plain('cert-manager', 'example-cluster', '.csr.pem', { asks: { which: 'both' } }),
  plain('cert-manager', 'example-edge', '.csr.pem', { keyType: 'P-256', bad: 'key-type' }),
  plain('cert-manager', 'example-lamp', '.csr.pem', { bad: 'damaged' }),
];
const stemOf = ({ files }: SignRequest) => (files[0] ?? '').replace(/\.csr(\.pem)?$/, '');
const isRequest = (file: string) => /\.csr(\.pem)?$/i.test(file);

/** A new request of a service that has a certificate. sluis makes it over the same key. The command for OpenBao makes a new one. */
const newRequest = ({ name, program = 'sluis', place = 'file', shared, limits }: MadeService): MadeRequest => ({
  ...(program === 'sluis' ? ofSluis(name, `${name.replace(/^example-/, '')}.example.org`, place, shared) : plain(program, name, '.csr.pem', { asks: limits && program === 'cert-manager' ? { which: limits.which } : undefined })),
  sameKey: program === 'sluis',
});

/** What the clicks give, one after the other. */
function toChoose(world: World, state: SignWorld): MadeRequest[] {
  const { services = [] } = keyOf(world, state) ?? {};
  const old = services.find((s) => s.name === state.again);
  const all = REQUESTS.filter((r) => r.program === state.program);
  if (old) return [newRequest(old), ...all.filter((r) => r.service !== old.name).slice(-3)];
  const fresh = all.filter((r) => !services.some((s) => s.name === r.service));
  return fresh.some((r) => !r.bad) ? fresh : all;
}

/** What the names of dropped files say. Nothing is read. */
function dropped(world: World, state: SignWorld, files: string[]): { request?: MadeRequest; refused?: Refused } {
  const requests = files.filter(isRequest);
  if (requests.length > 1) return { refused: 'several' };
  const request = [...toChoose(world, state), ...REQUESTS].find((r) => r.files[0] === requests[0]);
  if (!request) return { refused: 'damaged' };
  // ritueel cannot look beside a dropped file, so the proof must be dropped too.
  return request.files.some((file) => !files.includes(file)) ? { request: alone(request) } : { request };
}

/* ---- the state ---- */

const signOf = (world: World) => world.areas.root.sign;
const keyOf = (world: World, { owner }: SignWorld): MadeKey | undefined => keysOf(world).find((k) => k.owner === owner && k.way === 'root');
const allowsFiles = (world: World, owner: string) => world.areas.root.fileKeys.includes(owner);
const validUntil = (world: World) => later(world.areas.changes.today, 13);

function fingerprint({ service, sameKey: same }: MadeRequest): string {
  let h = [...service, ...(same === false ? 'new' : '')].reduce((sum, letter) => (Math.imul(sum, 131) + letter.charCodeAt(0)) >>> 0, 7);
  return Array.from({ length: 16 }, () => {
    h = (Math.imul(h, 1_103_515_245) + 12_345) >>> 0;
    return (h >>> 16).toString(16).padStart(4, '0');
  }).join(' ');
}

/** Whether ritueel signs for this request, and if not, why. */
function refusalOf({ program, again }: SignWorld, request: MadeRequest): Refused | undefined {
  if (request.bad) return request.bad;
  if (request.program !== program) return 'other-program';
  return again && request.service !== again ? 'other-service' : undefined;
}

const HINT = '“Try it” opens no file of yours. The made-up folder Downloads holds requests, also some that ritueel refuses. A file that you drop is not read.';

/** The list of made-up files to choose a request from. What the person chose counts, not the order. */
function chooseRequest(m: Machine, state: SignWorld, dropped?: string[]): void {
  const all = toChoose(m.world, state);
  m.choose({
    kind: 'request',
    dropped,
    files: all.flatMap((r) => r.files),
    then: (now, { name }) => {
      if (!at(now, 'sign-open')) return;
      const request = [...all, ...REQUESTS].find((r) => r.files[0] === name);
      opened(now, state, request, request ? undefined : 'damaged');
    },
  });
}

function signNow(world: World, kind: StepKind): SignNow {
  const state = signOf(world);
  if (!state) return {};
  const { program, request, refused, again } = state;
  const key = keyOf(world, state);
  const old = key?.services.find((s) => s.name === again);
  const which = kind === 'sign-get' ? 'get' : kind === 'sign-install' ? 'install' : undefined;
  const files = request ? [`${stemOf(request)}.cert.pem`, ...(request.lives ? [`${stemOf(request)}.result.json`] : [])] : [];
  // What a file that is refused says is shown only when ritueel could read it.
  const { bad: _bad, program: _program, ...shown } = request ?? { service: '', files: [], program: 'sluis' };
  return {
    programs: kind === 'sign-program' ? PROGRAMS.map(programOf) : undefined,
    program: program && programOf(program),
    service: again ?? (refused ? undefined : request?.service),
    again: old && { until: old.until ? dayText(old.until) : dayText(validUntil(world)) },
    steps: which && program && { list: howTo(program, which, request && stemOf(request)), saved: state.stepsSaved === kind ? `${which === 'get' ? 'sign' : 'install'}-an-intermediate-${program}.txt` : undefined },
    request: request && { ...shown, lives: shown.lives && { ...shown.lives, shared: shown.lives.shared && key?.place === 'cloud' } },
    limits: state.limits,
    opened: state.opened,
    refused: refused && { why: refused },
    allowFile: !refused && request?.lives?.place === 'file' && !allowsFiles(world, state.owner),
    until: dayText(validUntil(world)),
    fingerprint: request && !refused ? fingerprint(request) : undefined,
    differs: state.differs,
    answer: { files, savedIn: state.savedIn },
    hint: kind === 'sign-open' ? HINT : undefined,
  };
}
const formOf = (m: Machine, { step }: MadeStep): Now => ({ phase: 'form', root: { sign: signNow(m.world, step.kind) } });

/* ---- the steps ---- */

const PARTS = ['Request', 'Check', 'Sign', 'Answer'];

/** What the typed yes covers. */
function covers({ request, limits }: SignWorld): string[] {
  const { service = 'the service', names, lives } = request ?? {};
  if (lives) return [`The certificate allows ${service} to sign for names that end in ${names ?? ''}.`, 'No further intermediate below it. Valid for 13 months. No IP addresses.'];
  return [
    `The certificate allows ${service} to sign for ${list(limits ? signsFor(limits) : [])}, for ${USE_WORDS[limits?.which ?? 'both']}.`,
    `No further intermediate below it. Valid for 13 months. ${limits?.ranges?.length ? 'No other IP address.' : 'No IP addresses.'}`,
    'ritueel cannot check where this key lives. A plain request carries no proof.',
  ];
}

/** The steps as far as they are known: the program and the request change them. */
function stepsOf(world: World, state: SignWorld, key: MadeKey): MadeStep[] {
  const [signer = ''] = key.main;
  const { place } = key;
  const service = state.again ?? state.request?.service;
  const from = state.program ? ` from ${programName(state.program)}` : '';
  const isPlain = !!state.program && programOf(state.program).plain;
  const files = state.program && !isPlain ? 'files' : 'file';
  const title = `Sign the certificate of ${service ?? 'the service'}`;
  const thing = thingOf(signer, place, 'root');
  const signed = (w: World) => finishSigning(w, key);
  const signs: MadeStep[] =
    place === 'cards'
      ? [
          {
            step: { kind: 'touch', part: 2, title, needs: `${signer} and its PIN, 2 touches`, run: 'sign-request', cards: [signer], only: false, touches: 2, about: [service ?? 'the service'] },
            lines: certificateLine(signer, service ?? 'the service'),
            done: signed,
          },
        ]
      : [
          place === 'cloud'
            ? { step: { kind: 'sign-cloud', part: 2, title: 'Check the account of your root', needs: 'to be signed in to the account', thing } }
            : { step: { kind: 'sign-unlock', part: 2, title: 'Open the locked file of your root', needs: 'your passphrase', thing } },
          {
            step: {
              kind: 'by-itself',
              part: 2,
              title: 'Your root signs the certificate',
              needs: 'nothing. ritueel does it',
              thing,
              lead: `${place === 'cloud' ? 'The cloud service' : 'ritueel'} does this by itself. You need no card.`,
              done: 'The certificate is signed.',
              after: 'Next: save the answer, and install it.',
              working: 'signs',
              ready: 'has signed',
            },
            done: signed,
          },
        ];
  const mate = partnerOf(world, signer);
  return [
    // A service that has a certificate has its program already.
    ...(state.again ? [] : [{ step: { kind: 'sign-program', part: 0, title: 'Say which program holds the intermediate', needs: 'nothing' } } satisfies MadeStep]),
    { step: { kind: 'sign-get', part: 0, title: `Get the request ${files}${from}`, needs: 'the machine of the service' } },
    { step: { kind: 'sign-open', part: 1, title: 'Open the request', needs: `the request ${files}${from}` } },
    ...(isPlain ? [{ step: { kind: 'sign-limits', part: 1, title: 'Set the limits', needs: 'the names that the service may sign for' } } satisfies MadeStep] : []),
    { step: { kind: 'sign-compare', part: 1, title: 'Compare the fingerprint', needs: 'the fingerprint that the service shows' } },
    { step: { kind: 'yes', part: 2, title: 'Say yes to this plan', needs: 'the name, typed', covers: covers(state) } },
    ...signs,
    { step: { kind: 'sign-answer', part: 3, title: 'Save the answer', needs: 'a place for the answer' } },
    { step: { kind: 'sign-install', part: 3, title: `Install the answer${state.program ? ` in ${programName(state.program)}` : ''}`, needs: 'the machine of the service' } },
    ...(place === 'cards'
      ? [{ step: { kind: 'card-back', part: 4, title: `Put ${signer} back in its place`, needs: 'its place', card: signer, apartFrom: mate } } satisfies MadeStep]
      : []),
  ];
}

/** The certificate exists from this moment, so "Your keys" has the service, also when the person stops before the end. */
function finishSigning(world: World, root: MadeKey): void {
  const state = signOf(world);
  const key = keysOf(world).find((k) => sameKey(k, root));
  if (!state?.request || !state.program || !key) return;
  const { service, lives } = state.request;
  const made: MadeService = {
    name: service,
    place: lives?.place,
    program: state.program,
    limits: lives ? undefined : state.limits,
    shared: lives?.shared && key.place === 'cloud',
    until: validUntil(world),
  };
  const known = key.services.some((s) => s.name === service);
  setKey(world, key, { services: known ? key.services.map((s) => (s.name === service ? made : s)) : [...key.services, made] });
  note(world, `Certificate signed for the service ${service}${lives ? '' : `, from a plain request of ${programName(state.program)}`}.`);
}

/* ---- the plan ---- */

function find(world: World, want: SignWant): { key: MadeKey; old?: MadeService } | undefined {
  const [owner] = want.key.split('/');
  const key = keysOf(world).find((k) => k.owner === owner && k.way === 'root');
  const old = key?.services.find((s) => s.name === want.service);
  return key && (want.service === undefined || old) ? { key, old } : undefined;
}

/** How far what is built was tried, for a root that lives in this place. */
export const triedWith = (place: Place): string =>
  place === 'cloud' ? 'This is built, and was never run against the real cloud service.' : 'This is built, and proven with test keys only.';

export function preview(world: World, want: SignWant): ChangesPreview {
  const found = find(world, want);
  if (!found) throw new Error('there is no such root or service');
  const { key, old } = found;
  const { place, main } = key;
  const [signer = '', other = ''] = main;
  const cards = place === 'cards';
  const program = old?.program ?? 'sluis';
  const plan = planOf({ goal: 'sign-intermediate', key: 'root', place, request: program }, { '{root-1}': signer, '{root-2}': other });
  if (!plan) throw new Error('the lists have no plan for an intermediate');
  // One of the two root cards is enough.
  const ready = plan.ready.filter((line) => !other || !line.startsWith(other));
  const { title, plain: isPlain } = programOf(program);
  const signs = {
    cards: `Your root signs. You need ${signer} and its PIN. 2 touches.`,
    cloud: 'Your root signs, in your cloud account. You need the sign-in to it. No touches.',
    file: 'Your root signs. You need your passphrase. No touches.',
  };
  return {
    lead: old
      ? `After this ${old.name} has a new certificate, valid for 13 months from today. Your root signs a new request of the service. The certificate of now stays valid until its own end.`
      : 'After this a service of yours can make its own certificates. Your root signs a request of the service. ritueel never makes the key of a service.',
    notBuilt: `${plan.built ? triedWith(place) : plan.why} Here you can click through it.`,
    rows: [
      { title: 'Request', does: old ? `Get a new request from ${title}. ritueel shows how.` : 'Say which program holds the intermediate: sluis, OpenBao or cert-manager. ritueel shows how to get the request file from it.' },
      {
        title: 'Check',
        does: `Open the request. ${old ? (isPlain ? 'You set the limits again. ' : '') : 'For a plain request you set the limits. '}Then compare the fingerprint with the one that the service shows.`,
      },
      { title: 'Sign', does: signs[place] },
      { title: 'Answer', does: 'Save the answer. ritueel shows how to install it in the program.' },
      ...(cards ? [{ title: `Put ${signer} back`, does: 'In its place.' }] : []),
    ],
    ready: [`${ready.filter((l) => !l.endsWith('.')).join('; ')}.`, ...ready.filter((l) => l.endsWith('.'))].join(' '),
    who: [{ text: plan.who }],
    guide: { page: 'guide', slug: 'sign-an-intermediate', place },
    canStart: true,
    ask: world.locked ? { kind: 'open', then: { do: 'change', want } } : undefined,
  };
}

export function goal(world: World, want: SignWant): MadeGoal | undefined {
  const found = find(world, want);
  if (!found) return undefined;
  const { key, old } = found;
  const state: SignWorld = { ...freshSign(key.owner), again: old?.name, program: old && (old.program ?? 'sluis') };
  world.areas.root.sign = state;
  return {
    id: 'sign-intermediate',
    title: old ? `Renew the certificate of ${old.name}` : 'Sign an intermediate',
    way: 'root',
    place: key.place,
    parts: key.place === 'cards' ? [...PARTS, `Put ${key.main[0] ?? ''} back`] : PARTS,
    steps: stepsOf(world, state, key),
    at: 0,
    open: true,
    now: { phase: 'form' },
    yesName: () => nameOf(key),
    finish: (w) => {
      w.areas.root.sign = undefined;
    },
  };
}

/* ---- the part ---- */

/** The state, while this step is the one of now. */
function at(m: Machine, ...kinds: StepKind[]): SignWorld | undefined {
  const { goal: open } = m.world;
  const kind = m.current()?.step.kind;
  return kind && kinds.includes(kind) && open?.now.phase === 'form' ? signOf(m.world) : undefined;
}
/** The program or the request is another one: the steps after this one change with it. */
function rebuild(m: Machine, state: SignWorld): void {
  const { goal: open } = m.world;
  const key = keyOf(m.world, state);
  if (open && key) open.steps = stepsOf(m.world, state, key);
}
const again = (m: Machine) => {
  const made = m.current();
  if (made) m.show(formOf(m, made));
};
function opened(m: Machine, state: SignWorld, request: MadeRequest | undefined, refused?: Refused): void {
  Object.assign(state, { request, refused: refused ?? (request && refusalOf(state, request)), opened: state.opened + 1, limits: undefined });
  again(m);
}
/** Ends the goal now. Nothing was signed, and no card was asked for. */
function end(m: Machine, text: string): void {
  const { goal: open } = m.world;
  if (!open) return;
  const { finish } = open;
  open.finish = (w) => {
    finish(w);
    note(w, text);
  };
  open.at = open.steps.length - 1;
  m.next();
}

export const enter: TryPart['enter'] = {
  'sign-program': formOf,
  'sign-get': formOf,
  'sign-open': formOf,
  'sign-limits': formOf,
  'sign-compare': formOf,
  'sign-answer': formOf,
  'sign-install': formOf,
  // The account in which the root was made.
  'sign-cloud': (m, made) => ({ ...formOf(m, made), account: mainAccount(false) }),
  'sign-unlock': (m, made) => ({ ...formOf(m, made), ask: { kind: 'open', then: { do: 'sign-unlocked' } } }),
};

export const acts: TryPart['acts'] = {
  'sign-program': (m, { id }) => {
    const state = at(m, 'sign-program');
    if (!state || !PROGRAMS.includes(id)) return;
    if (state.program !== id) Object.assign(state, { program: id, request: undefined, refused: undefined, limits: undefined, stepsSaved: undefined });
    rebuild(m, state);
    m.next();
  },
  'sign-other-program': (m) => {
    const { goal: open } = m.world;
    if (!open || !at(m, 'sign-get', 'sign-open') || open.steps[0]?.step.kind !== 'sign-program') return;
    open.at = -1;
    m.next();
  },
  'sign-save-steps': (m) => {
    const state = at(m, 'sign-get', 'sign-install');
    if (!state) return;
    state.stepsSaved = m.current()?.step.kind;
    again(m);
  },
  'sign-have-files': (m) => {
    if (at(m, 'sign-get')) m.next();
  },
  'sign-choose': (m) => {
    const state = at(m, 'sign-open');
    if (state) chooseRequest(m, state);
  },
  'sign-drop': (m, { files }) => {
    const state = at(m, 'sign-open');
    if (!state || !files.length) return;
    // Names that no made-up file has, such as a file of the visitor: the person chooses.
    const known = [...toChoose(m.world, state), ...REQUESTS].flatMap((r) => r.files).concat('holiday.jpg');
    if (!files.some((file) => known.includes(file))) return chooseRequest(m, state, files);
    m.world.choosing = undefined;
    const { request, refused } = dropped(m.world, state, files);
    opened(m, state, request, refused);
  },
  'sign-request-yes': (m) => {
    const state = at(m, 'sign-open');
    if (!state?.request || state.refused) return;
    const { fileKeys } = m.world.areas.root;
    if (state.request.lives?.place === 'file' && !fileKeys.includes(state.owner)) {
      fileKeys.push(state.owner);
      note(m.world, 'Keys of services in a locked file allowed.');
    }
    rebuild(m, state);
    m.next();
  },
  'sign-limits': (m, { names, ranges, use }) => {
    const state = at(m, 'sign-limits');
    const read = rangesOf(ranges.join(' '));
    if (!state?.request || 'problem' in read || limitsProblem(names, use, state.request.asks?.which)) return;
    state.limits = { names, ...(read.ranges.length && { ranges: read.ranges }), which: use };
    rebuild(m, state);
    m.next();
  },
  'sign-compared': (m, { same }) => {
    const state = at(m, 'sign-compare');
    if (!state?.request || state.differs) return;
    if (same) return m.next();
    state.differs = true;
    again(m);
  },
  'sign-end': (m) => {
    const state = at(m, 'sign-open', 'sign-compare');
    if (state?.differs) end(m, `Request of ${state.request?.service ?? 'a service'} not signed: the fingerprints differ.`);
    else if (state?.refused) end(m, 'Request of a service not signed: ritueel refused it.');
  },
  'sign-cloud-yes': (m) => {
    if (at(m, 'sign-cloud')) m.next();
  },
  'sign-unlocked': (m) => {
    if (at(m, 'sign-unlock') && m.isOpen()) m.next();
  },
  'sign-answer-place': (m) => {
    const state = at(m, 'sign-answer');
    if (!state) return;
    m.choose({
      kind: 'answer-place',
      then: (now, { label }) => {
        state.savedIn = label;
        again(now);
      },
    });
  },
  'sign-answer-save': (m) => {
    if (at(m, 'sign-answer')) m.finishStep(2200, { root: { sign: signNow(m.world, 'sign-answer') } });
  },
  'sign-installed': (m) => {
    if (at(m, 'sign-install')) m.next();
  },
};

/* ---- places to jump to ---- */

/** The goal at the first step of a kind, with a program, its first request and everything before that step answered. */
export function startAt(m: Machine, kind: StepKind, program: ProgramId): void {
  const { world } = m;
  const made = goal(world, { goal: 'sign', key: 'me/root-main' });
  const state = signOf(world);
  const key = state && keyOf(world, state);
  if (!made || !state || !key) return;
  state.program = program;
  if (kind !== 'sign-get' && kind !== 'sign-open') state.request = toChoose(world, state)[0];
  if (programOf(program).plain && kind !== 'sign-limits') state.limits = { names: [`${state.request?.service.replace(/^example-/, '') ?? 'service'}.example.org`], which: state.request?.asks?.which ?? 'servers' };
  made.steps = stepsOf(world, state, key);
  made.at = made.steps.findIndex(({ step }) => step.kind === kind);
  m.start(made);
}

/** A root with services: one of each kind, and one whose certificate ends soon. */
export function haveServices(world: World): void {
  const { today } = world.areas.changes;
  world.areas.root.services = [
    { name: 'example-mail', place: 'cloud', program: 'sluis', until: later(today, 0, 25) },
    { name: 'example-secrets', program: 'openbao', limits: { names: ['secrets.example.org'], which: 'servers' }, until: later(today, 7) },
  ];
}
