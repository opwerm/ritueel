// The made-up engine of the area "root": the result, the plan and the steps of an own certificate root on two cards, in the
// cloud and in a locked file, and the root on "Your keys".
//
// Which step comes when, which cards a step needs, what to have ready and what is not built come from the lists of the
// program. The lists know a root only on two cards that exist already. That two new cards are made ready first, that the
// person names the root, and what is put away at the end is added here. So are the touches and the minutes.
import { rootNameProblem } from '../../engine/root';
import type { ProgramId } from '../../engine/sign';
import type { Place, Preview, StepKind, Thing, Want } from '../../engine/types';
import { goalOf, planOf, type ListPlan, type ListStep, type Names } from '../../lists/catalogue';
import { list } from '../../lib/words';
import type { Machine, TryPart } from '../part';
import { pairLines, touchesOf } from '../lines';
import { colourOf, freeNames, learn, LONG, OLD_KEY, TODAY, type MadeGoal, type MadeStep, type World } from '../world';
import { keysOf, pairOf, type MadeService } from './changesKeys';
import { askPlaces, closed } from './first';
import * as sign from './sign';
import { SAVE_IN, type SignWorld } from './sign';
import { awsRunStep, awsSettingsStep, awsSignInStep } from './aws';

export interface RootWorld {
  /** The name that the person gave, also while the root is not made yet. */
  name: string;
  /** Where the root certificate file goes. */
  savedIn: string;
  /** The root that is made, and the names of the cards, the cloud key or the file that hold its keys. */
  made?: { place: Place; names: string[] };
  /** The name of the root whose certificate was saved and is not installed yet, as far as the person said. */
  toInstall?: string;
  /** The intermediates that this root signed. */
  services: MadeService[];
  /** The owners whose root may sign for a key in a locked file. */
  fileKeys: string[];
  /** The request that is signed now. */
  sign?: SignWorld;
}
export const freshRoot = (): RootWorld => ({ name: '', savedIn: SAVE_IN, services: [], fileKeys: [] });

const TEST_NAME = 'Example Lab Root';

/* ---- where the keys go ---- */

interface Home {
  names: string[];
  /** The cards that exist already and are used again. */
  pair: boolean;
}

function homeOf(world: World, want: Want): Home {
  if (want.place !== 'cards') return { names: freeNames(world, want.place, 1), pair: false };
  const pair = want.newCards ? undefined : pairOf(world);
  return { names: pair ?? freeNames(world, 'root', 2), pair: !!pair };
}

const slots = (names: string[]): Names => Object.fromEntries(names.map((name, i) => [`{root-${i + 1}}`, name]));

function listOf(want: Want, names: string[]): ListPlan {
  const plan = planOf({ goal: 'make-root', key: 'root', place: want.place }, slots(names));
  if (!plan) throw new Error('the lists have no plan for this certificate root');
  return plan;
}

const thingOf = (name: string, place: Place): Thing => ({ name, kind: place === 'cards' ? 'card' : place, role: 'root', colour: colourOf(name) });

/* ---- what you will have, and what we will do ---- */

function preview(world: World, want: Want): Preview {
  const { names, pair } = homeOf(world, want);
  const [a = '', b = ''] = names;
  const plan = listOf(want, names);
  const cards = want.place === 'cards';
  const have = plan.result.flatMap(({ kind, card, title, text }) => {
    if (kind === 'root-card') {
      // The lists call every root card a new one. The words for two cards that exist are written here.
      const again =
        card === a
          ? 'Your root card. It already holds your published main key. It will also hold your root key.'
          : `Your root card. It already holds your standby main key. It will also hold a second root key, as valid as the first, for the day ${a} is lost.`;
      return [{ thing: thingOf(card, 'cards'), text: pair ? again : `${title}. ${text}` }];
    }
    // The risk of a file is said once, in the note below the result.
    return kind === 'cloud-key' || kind === 'key-file' ? [{ thing: thingOf(a, want.place), text: `${title}. ${text.replace(' A file can be copied without a trace.', ' ritueel keeps backups in two places.')}` }] : [];
  });
  have.push({
    thing: { name: 'root certificate', kind: 'document', role: 'root', colour: colourOf(a) },
    text: `A file. ${cards ? 'It holds the certificates of both root keys. ' : ''}You give it to every machine that must trust your root.`,
  });
  // On two cards that exist already, and in the cloud, ritueel can do it today. The words about how it was tried are those of the documentation.
  const missing = !plan.built
    ? plan.why
    : pair || !cards
      ? sign.triedWith(want.place)
      : `A certificate root ${world.gpg ? 'on two new cards' : 'without a GPG key made first'} is not built yet.`;
  const second = keysOf(world).some((key) => key.owner === 'me' && key.way === 'root');
  // A line that ends with a full stop is a sentence. It comes after the things.
  const things = plan.ready.filter((line) => !line.endsWith('.')).map((line) => (cards && !pair ? line.replace(/^(root-[a-h]) and .*$/, 'an empty card for $1') : line));
  const sentences = cards && !pair ? [] : plan.ready.filter((line) => line.endsWith('.'));
  const fresh = cards && !pair ? 2 : 0;
  return {
    have,
    cards: { now: fresh, advised: fresh ? fresh + 2 : undefined },
    also: `Your root is valid for three years, and signs certificates for your services, wherever their keys live. Every year you renew those certificates; that extends your root too.${
      want.place === 'cloud' ? ' AWS asks USD 1 a month for the key and USD 1 for its copy, until they are deleted (AWS prices, read 30 Dec 2026).' : ''
    }`,
    risk:
      want.place === 'file'
        ? 'A file can be copied without a trace. Whoever has a copy and its passphrase can act as your root. ritueel opens the file on this computer: whoever controls this computer in that moment can copy the key.'
        : undefined,
    notBuilt: [missing, 'Here you can click through it.'],
    plan: {
      minutes: !cards ? 10 : pair ? 15 : 20,
      rows: rows(world, want, { names, pair }),
      ready: [`${things.join('; ')}.`, ...sentences].join(' '),
      who: `${plan.who}${cards ? ` It holds both root keys: using ${b} later needs nothing new.` : ''}`,
      guide: { page: 'guide', slug: (goalOf('make-root')?.guide ?? '').replace(/^guides\//, ''), place: want.place },
      canStart: !second,
      why: second ? 'You have a certificate root already. A second one is not part of the app yet.' : undefined,
    },
    ask: world.locked ? { kind: 'open', then: { do: 'start', want } } : undefined,
  };
}

function rows(world: World, want: Want, { names, pair }: Home): Preview['plan']['rows'] {
  const cards = want.place === 'cards';
  const main: Record<Place, Preview['plan']['rows'][number]> = {
    cards: pair
      ? { title: 'Root cards', does: `Make the two root keys on ${list(names)}.`, needs: `You need ${list(names)} with their PINs. About 20 touches, 5 minutes.` }
      : { title: 'Root cards', does: 'Make two root cards and the two root keys.', needs: 'You need two new cards. About 22 touches, 10 minutes.' },
    cloud: { title: 'Root key', does: 'Say the account and the roles, and sign in to AWS. AWS makes the root key itself.', needs: 'You need to be signed in to the admin role and the ceremony role. No touches, 5 minutes.' },
    file: { title: 'Root key', does: 'ritueel makes the root key in a locked file.', needs: 'No card and no touches. 1 minute.' },
  };
  return [
    { title: 'Prepare', does: `Name your root.${world.locked || want.place === 'cloud' ? '' : ' Choose one passphrase for ritueel.'}`, needs: 'No card yet.' },
    main[want.place],
    { title: 'Root certificate', does: 'Take the file that a machine needs to trust your root.', needs: 'You give it out yourself. 2 minutes.' },
    { title: 'Put away', does: cards ? 'The two root cards go to two different places.' : 'The two USB sticks go to two different places.', needs: 'You can also do this later.' },
  ];
}

/* ---- the steps ---- */

/** Steps of the lists that a person does only on the command line. The app does them itself, or needs no such step. */
export const NOT_IN_THE_APP: ReadonlySet<string> = new Set(['rehearse', 'finish-own-keys', 'start-bundle', 'write-wanted', 'ask-card-secrets', 'answer-card-secrets', 'delete-answers', 'check-result']);

export function stepsOf(from: ListStep, names: string[], place: Place): MadeStep[] {
  const [a = '', b = ''] = names;
  const cards = place === 'cards';
  const twoPlaces = 'two places for files, for example two USB sticks';
  switch (from.kind) {
    // A root in AWS KMS: the pages of the area "aws", as the app has them. The yes stands on the page that makes the key.
    case 'check-cloud-account':
      return [awsSettingsStep(1), awsSignInStep(1, ['admin', 'ceremony'])];
    case 'make-cloud-key':
      return [awsRunStep(1, 'Make the root key', 'cloud-root', ['A key in AWS KMS costs money until it is deleted.'])];
    case 'make-file-key':
      return [{ step: { kind: 'root-make', part: 1, title: 'Make the root key', needs: 'nothing. ritueel does it', thing: thingOf(a, place) } }];
    case 'make-company-keys': {
      const lines = pairLines([a, b], 'root');
      const touches = touchesOf(lines);
      const needed = from.cards.filter((c) => c.presence === 'in').map((c) => c.name);
      return [
        {
          step: {
            kind: 'touch',
            part: 1,
            title: 'Make the two root keys',
            needs: `${list(needed)}, about ${touches.length} touches, 5 minutes`,
            run: 'root-keys',
            cards: needed,
            only: from.noOthers,
            touches: touches.length,
          },
          lines,
        },
      ];
    }
    case 'keep-revocation-files':
      return [{ step: { kind: 'files', part: 1, title: 'Save the files that can end a key', needs: 'the second of your two places', second: true } }];
    case 'save-key-file':
      return [{ step: { kind: 'files', part: 1, title: 'Save your root key in two places', needs: twoPlaces } }];
    // On cards the lists call it "publish": the public files of the root are given out.
    case 'publish':
    case 'take-root-certificate':
      return [{ step: { kind: 'root-certificate', part: 2, title: 'Take your root certificate', needs: 'a place for a file', colour: colourOf(a), both: cards } }];
    case 'store-cards':
      return [away(names)];
    default:
      return [];
  }
}

const away = (cards: string[]): MadeStep => ({
  step: { kind: 'root-away', part: 3, title: cards.length ? 'Put the root cards away' : 'Put the USB sticks away', needs: 'two different places', cards },
});

export function goal(world: World, want: Want): MadeGoal {
  const { names, pair } = homeOf(world, want);
  const cards = want.place === 'cards';
  const fresh = cards && !pair ? names : [];
  const steps: MadeStep[] = [
    { step: { kind: 'root-name', part: 0, title: 'Name your root', needs: 'a name for it', labels: want.place === 'cards' ? ['A', 'B'] : ['A'] } },
    // A key in AWS KMS takes no passphrase of ritueel.
    ...(world.locked || want.place === 'cloud' ? [] : [{ step: { kind: 'passphrase', part: 0, title: 'Choose one passphrase', needs: 'paper and a pen' } } satisfies MadeStep]),
    ...fresh.map(
      (name, i): MadeStep => ({ step: { kind: 'new-card', part: 1, title: `Make ${name} ready`, needs: 'a new card and 1 touch', card: name, role: 'root', colour: colourOf(name), nth: i + 1 } }),
    ),
    ...listOf(want, names).steps.flatMap((s) => stepsOf(s, names, want.place)),
    ...(cards ? [] : [away([])]),
  ];
  // One typed yes, right before the first step that makes a key.
  const makes = ({ step }: MadeStep) => step.kind === 'touch' || step.kind === 'root-make';
  const first = steps.findIndex(makes);
  if (first >= 0) {
    steps.splice(first, 0, { step: { kind: 'yes', part: 1, title: 'Say yes to this plan', needs: 'the name, typed', covers: steps.filter(makes).map((s) => s.step.title) } });
  }
  return {
    id: 'first-root',
    title: 'Make my own certificate root',
    way: 'root',
    place: want.place,
    parts: ['Prepare', cards ? 'Root cards' : 'Root key', 'Root certificate', 'Put away'],
    steps: askPlaces(steps),
    at: 0,
    open: true,
    now: { phase: 'form' },
    yesName: (w) => w.areas.root.name,
    finish: (w) => {
      w.areas.root.made = { place: want.place, names };
      if (!cards) w.soft.push(...names);
      w.just = { made: 'root' };
      // A new root brings a new day to the calendar.
      w.calendar = false;
    },
  };
}

/* ---- the part ---- */

const ROOT_WANT: Want = { way: 'root', place: 'cards', days: 1, old: false, cloudSign: false };

/** A made-up SHA-256 fingerprint: the same for the same words. */
const madeUpPrint = (words: string): string =>
  Array.from({ length: 32 }, (_, i) =>
    ([...words].reduce((sum, c) => (sum * 31 + (c.codePointAt(0) ?? 0) + i * 7) % 65_521, i + 1) % 256).toString(16).padStart(2, '0'),
  )
    .join(':')
    .toUpperCase();

/** The cards or the key whose certificates the file holds: those of the goal that runs, else of the root that is made. */
function keysOfFile(world: World): string[] {
  const steps = world.goal?.steps ?? [];
  const away = steps.map((s) => s.step).find((s) => s.kind === 'root-away');
  if (away?.kind === 'root-away' && away.cards.length) return away.cards;
  return world.areas.root.made?.names ?? [''];
}

/** The file of the root that is made now, or the new file of a root that exists already. */
function certificateOf(m: Machine) {
  const { name, savedIn } = m.world.areas.root;
  const step = m.current()?.step;
  const root = (step?.kind === 'root-certificate' && step.newOf) || name;
  const keys = step?.kind === 'root-certificate' && step.both ? keysOfFile(m.world) : [''];
  return { certificate: { root, until: LONG, savedIn, prints: keys.map((key) => ({ name: key, text: madeUpPrint(`${root} ${key}`) })) } };
}
const isStep = (m: Machine, kind: string) => m.current()?.step.kind === kind && m.world.goal?.now.phase === 'form';

function haveRoot(world: World, place: Place, { placed = true, gpg = false } = {}): void {
  world.locked = true;
  world.calendar = placed;
  world.areas.root.name = TEST_NAME;
  const names = place === 'cards' ? ['root-a', 'root-b'] : [`${place}-a`];
  if (place === 'cards') for (const name of names) learn(world, name, 'root', { placed });
  else world.soft.push(...names);
  world.areas.root.made = { place, names };
  if (!gpg) return;
  world.person = OLD_KEY;
  learn(world, 'day-a', 'day');
  world.gpg = { main: names, days: ['day-a'] };
}

/** The goal up to the first step of this kind, with the cards that were made before it. */
function upTo({ world }: Machine, kind: string, want: Want = ROOT_WANT): MadeGoal {
  const made = goal(world, want);
  made.at = made.steps.findIndex((s) => s.step.kind === kind);
  world.locked = true;
  world.areas.root.name = TEST_NAME;
  for (const { step } of made.steps.slice(0, made.at)) if (step.kind === 'new-card') learn(world, step.card, step.role, { plugged: true });
  return made;
}

const signAt =
  (kind: StepKind, program: ProgramId, place: Place = 'cards') =>
  (m: Machine) => {
    haveRoot(m.world, place);
    sign.startAt(m, kind, program);
  };

export const root: TryPart = {
  makes: { root: { preview, goal } },
  enter: {
    ...sign.enter,
    'root-make': (m) => {
      m.later(2000, () => m.finishStep(1900));
      return { phase: 'work' };
    },
    'root-certificate': (m) => ({ phase: 'form', root: certificateOf(m) }),
    'root-away': ({ world }, { step }) => ({ phase: 'form', places: step.kind === 'root-away' && !step.cards.length ? [...world.places] : undefined }),
  },
  left: ({ areas }) => (areas.root.toInstall ? [{ kind: 'install-root', root: areas.root.toInstall }] : []),
  acts: {
    ...sign.acts,
    'root-name': (m, { name }) => {
      if (!isStep(m, 'root-name') || rootNameProblem(name)) return;
      m.world.areas.root.name = name;
      m.next();
    },
    'root-certificate-place': (m) => {
      if (!isStep(m, 'root-certificate')) return;
      m.choose({
        kind: 'certificate-place',
        then: (now, { label }) => {
          now.world.areas.root.savedIn = label;
          now.show({ phase: 'form', root: certificateOf(now) });
        },
      });
    },
    'root-certificate-save': (m) => {
      if (!isStep(m, 'root-certificate')) return;
      const shown = certificateOf(m);
      m.world.areas.root.toInstall = shown.certificate.root;
      m.finishStep(2200, { root: shown });
    },
    'root-installed': (m, { root: name }) => {
      if (m.world.areas.root.toInstall === name) m.world.areas.root.toInstall = undefined;
      m.changed();
    },
    'root-away': (m, { there }) => {
      const step = m.current()?.step;
      if (step?.kind !== 'root-away') return;
      for (const card of m.world.cards) if (step.cards.includes(card.name) && there.includes(card.name)) Object.assign(card, { placed: true, plugged: false });
      m.next();
    },
  },
  jumps: [
    { id: 'root-keys', title: 'Root, two cards: make the root keys', set: (m) => m.start(upTo(m, 'touch')) },
    { id: 'closed-root', title: 'Root, started again: ritueel was closed while it made the root keys', set: (m) => closed(m, upTo(m, 'touch'), TODAY, 14) },
    { id: 'root-account', title: 'Root, in the cloud: sign in to AWS', set: (m) => m.start(upTo(m, 'aws-sign-in', {...ROOT_WANT, place: 'cloud' })) },
    { id: 'root-certificate', title: 'Root: take the root certificate', set: (m) => m.start(upTo(m, 'root-certificate')) },
    { id: 'root-away', title: 'Root: put the root cards away', set: (m) => m.start(upTo(m, 'root-away')) },
    { id: 'root-cards', title: 'Your keys: root on two cards', set: (m) => haveRoot(m.world, 'cards') },
    { id: 'root-both', title: 'Your keys: GPG key and root on the same cards', set: (m) => haveRoot(m.world, 'cards', { gpg: true }) },
    { id: 'root-cloud', title: 'Your keys: root in the cloud', set: (m) => haveRoot(m.world, 'cloud') },
    { id: 'root-file', title: 'Your keys: root in a locked file', set: (m) => haveRoot(m.world, 'file') },
    {
      id: 'sign-services',
      title: 'Your keys: a root with two services, one ends soon',
      set: (m) => {
        haveRoot(m.world, 'cards');
        sign.haveServices(m.world);
      },
    },
    { id: 'sign-program', title: 'Sign an intermediate: which program', set: signAt('sign-program', 'sluis') },
    { id: 'sign-get', title: 'Sign an intermediate, OpenBao: get the request', set: signAt('sign-get', 'openbao') },
    { id: 'sign-open', title: 'Sign an intermediate, sluis: open the request', set: signAt('sign-open', 'sluis') },
    { id: 'sign-limits', title: 'Sign an intermediate, cert-manager: set the limits', set: signAt('sign-limits', 'cert-manager') },
    { id: 'sign-compare', title: 'Sign an intermediate, OpenBao: compare the fingerprint', set: signAt('sign-compare', 'openbao') },
    { id: 'sign-touch', title: 'Sign an intermediate, root card: the touches', set: signAt('touch', 'sluis') },
    { id: 'sign-cloud', title: 'Sign an intermediate, root in the cloud: sign in to AWS', set: signAt('aws-sign-in', 'sluis', 'cloud') },
    { id: 'sign-unlock', title: 'Sign an intermediate, root in a locked file: open it', set: signAt('sign-unlock', 'openbao', 'file') },
    { id: 'sign-answer', title: 'Sign an intermediate, sluis: save the answer', set: signAt('sign-answer', 'sluis') },
    { id: 'sign-install', title: 'Sign an intermediate, cert-manager: install the answer', set: signAt('sign-install', 'cert-manager') },
  ],
};
