// The made-up engine of the area "root": the result, the plan and the steps of an own certificate root on two cards, in the
// cloud and in a locked file, and the root on "Your keys".
//
// Which step comes when, which cards a step needs, what to have ready and what is not built come from the lists of the
// program. The lists know a root only on two cards that exist already. That two new cards are made ready first, that the
// person names the root, and what is put away at the end is added here. So are the touches and the minutes.
import { rootNameProblem, type RootAccount } from '../../engine/root';
import type { Now, Place, Preview, Thing, Want } from '../../engine/types';
import { goalOf, planOf, type ListPlan, type ListStep, type Names } from '../../lists/catalogue';
import { list } from '../../lib/words';
import type { Machine, TryPart } from '../part';
import { colourOf, freeNames, learn, LONG, OLD_KEY, RENEW_BY, SHORT, type MadeGoal, type MadeStep, type World } from '../world';

export interface RootWorld {
  /** The name that the person gave, also while the root is not made yet. */
  name: string;
  /** Where the root certificate file goes. */
  savedIn: string;
  /** The person looked at another cloud account than the proposed one. */
  otherAccount: boolean;
  /** The root that is made, and the names of the cards, the cloud key or the file that hold its keys. */
  made?: { place: Place; names: string[] };
}
const SAVE_IN = ['Folder Documents/keys', 'USB stick SAFE-1', 'USB stick SAFE-2', 'Network folder vault'];
export const freshRoot = (): RootWorld => ({ name: '', savedIn: SAVE_IN[0] ?? '', otherAccount: false });

const SERVICE = { service: 'AWS KMS, Ireland, with a copy in Frankfurt', maker: 'ritueel-admin', signer: 'ritueel-ceremony' };
const ACCOUNTS: [RootAccount, RootAccount] = [
  { name: 'example-keys', number: '1111 0000 1111', ...SERVICE, proposed: true },
  { name: 'example-services', number: '2222 0000 2222', ...SERVICE, proposed: false },
];
const FINGERPRINTS = ['7D10 5B2E C94A 08F3 61D7 2EA9 B05C 4F18 93E6 A2D4', 'C3A8 61F0 2D9B 75E4 0A1C D836 5F72 19BE 48C0 E75A'];
const TEST_NAME = 'Example Lab Root';

/** The card that blinks for each touch. */
const rootTouches = (a: string, b: string) => [a, a, a, a, b, b, b, b, a, a, a, b, b, b, a, a, a, b, b, b];

/* ---- where the keys go ---- */

/** The two root cards of the GPG key, when it lives on cards. They can take the root keys too. */
function pairOf({ gpg, cards }: World): string[] | undefined {
  const names = gpg?.main ?? [];
  return names.length === 2 && names.every((name) => cards.some((c) => c.name === name && c.role === 'root')) ? names : undefined;
}

interface Home {
  names: string[];
  /** The cards that exist already and are used again. */
  pair: boolean;
}

function homeOf(world: World, want: Want): Home {
  if (want.place !== 'cards') {
    const name = [...'abcdefgh'].map((letter) => `${want.place}-${letter}`).find((one) => !world.gpg?.main.includes(one)) ?? `${want.place}-a`;
    return { names: [name], pair: false };
  }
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
  const missing = !plan.built
    ? plan.why
    : pair
      ? ''
      : `A certificate root ${world.gpg ? 'on two new cards' : 'without a GPG key made first'} is not built yet.`;
  const second = !!world.areas.root.made;
  // A line that ends with a full stop is a sentence. It comes after the things.
  const things = plan.ready.filter((line) => !line.endsWith('.')).map((line) => (cards && !pair ? line.replace(/^(root-[a-h]) and .*$/, 'an empty card for $1') : line));
  const sentences = cards && !pair ? [] : plan.ready.filter((line) => line.endsWith('.'));
  return {
    have,
    also: 'Your root is valid for three years, and signs certificates for your services, wherever their keys live. Every year you renew those certificates; that extends your root too.',
    risk:
      want.place === 'file'
        ? 'A file can be copied without a trace. Whoever has a copy and its passphrase can act as your root. ritueel opens the file on this computer: whoever controls this computer in that moment can copy the key.'
        : undefined,
    notBuilt: missing ? [missing, 'Here you can click through it.'] : undefined,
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
    cloud: { title: 'Root key', does: 'Check the cloud account. The cloud service makes the root key itself.', needs: 'You need to be signed in to the account. No touches, 5 minutes.' },
    file: { title: 'Root key', does: 'ritueel makes the root key in a locked file.', needs: 'No card and no touches. 1 minute.' },
  };
  return [
    { title: 'Prepare', does: `Name your root.${world.locked ? '' : ' Choose one passphrase for ritueel.'}`, needs: 'No card yet.' },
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
    case 'check-cloud-account':
      return [{ step: { kind: 'root-account', part: 1, title: 'Check your cloud account', needs: 'to be signed in to the account' } }];
    case 'make-cloud-key':
    case 'make-file-key':
      return [
        { step: { kind: 'root-make', part: 1, title: 'Make the root key', needs: place === 'cloud' ? 'nothing. The cloud service does it' : 'nothing. ritueel does it', thing: thingOf(a, place) } },
      ];
    case 'make-company-keys': {
      const touches = rootTouches(a, b);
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
          touches,
        },
      ];
    }
    case 'keep-revocation-files':
      return [{ step: { kind: 'files', part: 1, title: 'Save the files that can end a key', needs: twoPlaces } }];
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
    { step: { kind: 'root-name', part: 0, title: 'Name your root', needs: 'a name for it' } },
    ...(world.locked ? [] : [{ step: { kind: 'passphrase', part: 0, title: 'Choose one passphrase', needs: 'paper and a pen' } } satisfies MadeStep]),
    ...fresh.map(
      (name, i): MadeStep => ({ step: { kind: 'new-card', part: 1, title: `Make ${name} ready`, needs: 'a new card and 1 touch', card: name, role: 'root', colour: colourOf(name), nth: i + 1 } }),
    ),
    ...listOf(want, names).steps.flatMap((s) => stepsOf(s, names, want.place)),
    ...(cards ? [] : [away([])]),
  ];
  // One typed yes, right before the first step that makes a key.
  const makes = ({ step }: MadeStep) => step.kind === 'touch' || step.kind === 'root-make';
  steps.splice(steps.findIndex(makes), 0, {
    step: { kind: 'yes', part: 1, title: 'Say yes to this plan', needs: 'the name, typed', covers: steps.filter(makes).map((s) => s.step.title) },
  });
  return {
    id: 'first-root',
    title: 'Make my own certificate root',
    way: 'root',
    place: want.place,
    parts: ['Prepare', cards ? 'Root cards' : 'Root key', 'Root certificate', 'Put away'],
    steps,
    at: 0,
    open: true,
    now: { phase: 'form' },
    yesName: (w) => w.areas.root.name,
    finish: (w) => {
      w.areas.root.made = { place: want.place, names };
      // A new root brings a new day to the calendar.
      w.calendar = false;
    },
  };
}

/* ---- the part ---- */

const ROOT_WANT: Want = { way: 'root', place: 'cards', days: 1, old: false, cloudSign: false };

const accountNow = ({ world }: Machine): Now => ({ phase: 'form', root: { account: ACCOUNTS[world.areas.root.otherAccount ? 1 : 0] } });
const certificateOf = ({ areas: { root } }: World) => ({ certificate: { root: root.name, until: LONG, savedIn: root.savedIn } });
const isStep = (m: Machine, kind: string) => m.current()?.step.kind === kind && m.world.goal?.now.phase === 'form';

/** Cards of the root that are not in their places. */
const outOf = ({ cards, areas: { root } }: World) => cards.filter((c) => root.made?.names.includes(c.name) && !c.placed).map((c) => c.name);

function haveRoot(world: World, place: Place, { placed = true, gpg = false } = {}): void {
  world.locked = true;
  world.calendar = placed;
  world.areas.root.name = TEST_NAME;
  const names = place === 'cards' ? ['root-a', 'root-b'] : [`${place}-a`];
  if (place === 'cards') for (const name of names) learn(world, name, 'root', { placed });
  world.areas.root.made = { place, names };
  if (!gpg) return;
  world.person = OLD_KEY;
  learn(world, 'day-a', 'day');
  world.gpg = { main: names, days: ['day-a'], until: { main: LONG, days: SHORT } };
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

export const root: TryPart = {
  makes: { root: { preview, goal } },
  enter: {
    'root-account': accountNow,
    'root-make': (m) => {
      m.later(2000, () => m.finishStep(1900));
      return { phase: 'work' };
    },
    'root-certificate': ({ world }) => ({ phase: 'form', root: certificateOf(world) }),
    'root-away': ({ world }, { step }) => ({ phase: 'form', places: step.kind === 'root-away' && !step.cards.length ? [...world.places] : undefined }),
  },
  acts: {
    'root-name': (m, { name }) => {
      if (!isStep(m, 'root-name') || rootNameProblem(name)) return;
      m.world.areas.root.name = name;
      m.next();
    },
    'root-account': (m, { answer }) => {
      if (!isStep(m, 'root-account')) return;
      if (answer === 'yes') return m.next();
      m.world.areas.root.otherAccount = !m.world.areas.root.otherAccount;
      m.show(accountNow(m));
    },
    'root-certificate-place': (m) => {
      if (!isStep(m, 'root-certificate')) return;
      const { root } = m.world.areas;
      root.savedIn = SAVE_IN[(SAVE_IN.indexOf(root.savedIn) + 1) % SAVE_IN.length] ?? root.savedIn;
      m.show({ phase: 'form', root: certificateOf(m.world) });
    },
    'root-certificate-save': (m) => {
      if (isStep(m, 'root-certificate')) m.finishStep(2200, { root: certificateOf(m.world) });
    },
    'root-away': (m, { there }) => {
      const step = m.current()?.step;
      if (step?.kind !== 'root-away') return;
      for (const card of m.world.cards) if (step.cards.includes(card.name) && there.includes(card.name)) Object.assign(card, { placed: true, plugged: false });
      m.next();
    },
  },
  groups: (world) => {
    const { made, name, savedIn } = world.areas.root;
    if (!made) return [];
    const out = outOf(world);
    const both = made.names.length > 1;
    const shared = made.names.some((n) => world.gpg?.main.includes(n)) ? ' The same cards as for your GPG key.' : '';
    const text: Record<Place, string> = {
      cards: `On two root cards, both valid until ${LONG}.${shared}${out.length ? ` ${list(out)} ${out.length > 1 ? 'are not yet in their places.' : 'is not yet in its place.'}` : ''}`,
      cloud: `In a cloud key service. Valid until ${LONG}.`,
      file: `In a locked file on this computer. Valid until ${LONG}.`,
    };
    return [
      {
        way: 'root',
        name,
        state: '',
        about: `“${name}” is valid until ${LONG}. Renew the certificates of your services every year: it takes about 10 minutes, and extends your root.`,
        tiles: [{ id: 'root', title: both ? 'Root keys' : 'Root key', named: false, text: text[made.place], things: made.names.map((n) => thingOf(n, made.place)) }],
        root: { place: made.place, until: LONG, renewBy: RENEW_BY, savedIn, keys: made.names.map((n, i) => ({ name: n, fingerprint: FINGERPRINTS[i] ?? '' })), out },
      },
    ];
  },
  holds: ({ areas: { root } }, card) => (root.made?.place === 'cards' && root.made.names.includes(card) ? ['A root key of your certificate root.'] : []),
  // The cards of a GPG key and its calendar are lines of the first area. Only what is left without one comes from here.
  left: (world) => {
    const { made } = world.areas.root;
    if (!made) return [];
    const [one] = made.names;
    return [
      ...outOf(world)
        .filter((name) => !world.gpg?.main.includes(name))
        .map((card) => ({ kind: 'card-place', card, apartFrom: card === one ? undefined : one }) as const),
      ...(world.calendar || world.gpg ? [] : [{ kind: 'calendar', day: RENEW_BY } as const]),
    ];
  },
  jumps: [
    { id: 'root-keys', title: 'Root, two cards: make the root keys', set: (m) => m.start(upTo(m, 'touch')) },
    { id: 'root-account', title: 'Root, in the cloud: check the account', set: (m) => m.start(upTo(m, 'root-account', { ...ROOT_WANT, place: 'cloud' })) },
    { id: 'root-certificate', title: 'Root: take the root certificate', set: (m) => m.start(upTo(m, 'root-certificate')) },
    { id: 'root-away', title: 'Root: put the root cards away', set: (m) => m.start(upTo(m, 'root-away')) },
    { id: 'root-cards', title: 'Your keys: root on two cards', set: (m) => haveRoot(m.world, 'cards') },
    { id: 'root-both', title: 'Your keys: GPG key and root on the same cards', set: (m) => haveRoot(m.world, 'cards', { gpg: true }) },
    { id: 'root-cloud', title: 'Your keys: root in the cloud', set: (m) => haveRoot(m.world, 'cloud') },
    { id: 'root-file', title: 'Your keys: root in a locked file', set: (m) => haveRoot(m.world, 'file') },
  ],
};
