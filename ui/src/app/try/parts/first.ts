// The made-up engine of the area "first": the result, the plan and the steps of the first own GPG key.
//
// Which cards there are, which step comes when, which cards a step needs, what to have ready and what is not built come from
// the lists of the program. The touches and the minutes are not in the lists: they are made up here.
import type { Place, Preview, Thing, Want } from '../../engine/types';
import { goalOf, planOf, type ListPlan, type ListStep, type Names } from '../../lists/catalogue';
import { list } from '../../lib/words';
import type { Machine, TryPart } from '../part';
import { colourOf, freeNames, learn, LONG, OLD_KEY, RENEW_BY, SHORT, type MadeGoal, type MadeStep, type World } from '../world';

export const PASSPHRASE_SHORTEST = 12;
const UNTIL = { main: LONG, days: SHORT };

const PLACES = ['USB stick SAFE-1', 'USB stick SAFE-2', 'Folder Documents/keys', 'Network folder vault'];
const OLD_FILES = ['old-key.asc', 'person-2019.asc'];
const NUMBER = ['no', 'one', 'two', 'three'];

/** The card that blinks for each touch. */
export const mainTouches = (a: string, b: string) => [a, a, a, a, b, b, b, b, a, a, a, b, b, b, a, a, a, b, b, b];
export const dayTouches = (day: string, root: string) => [day, day, day, root, root, day, root, root];

function namesOf(world: World, want: Want): { roots: string[]; days: string[]; names: Names } {
  const roots = want.place === 'cards' ? freeNames(world, 'root', 2) : [];
  const days = freeNames(world, 'day', want.days);
  const names = Object.fromEntries([...roots.map((n, i) => [`{root-${i + 1}}`, n]), ...days.map((n, i) => [`{daily-${i + 1}}`, n])]);
  return { roots, days, names };
}

function listOf(want: Want, names: Names): ListPlan {
  const plan = planOf({ goal: 'make-gpg', key: 'gpg', place: want.place, oldKey: want.old, dailyCards: want.days }, names);
  if (!plan) throw new Error('the lists have no plan for this first key');
  return plan;
}

/** Only keys on cards can be played. The rest is a result and a plan to read. */
const playable = (want: Want) => want.place === 'cards' && !want.cloudSign;

/* ---- what you will have, and what we will do ---- */

function preview(world: World, want: Want): Preview {
  const { roots, days, names } = namesOf(world, want);
  const plan = listOf(want, names);
  const card = (name: string, role: Thing['role']): Thing => ({ name, kind: 'card', role, colour: colourOf(name) });
  const have = plan.result.flatMap(({ kind, card: name, title, text }) => {
    if (kind === 'published-card' || kind === 'standby-card') return [{ thing: card(name, 'root'), text: `${title}. ${text}` }];
    if (kind === 'daily-card') return [{ thing: card(name, 'day'), text: `${title}. ${text}` }];
    if (kind === 'cloud-key' || kind === 'key-file') {
      const name = kind === 'cloud-key' ? 'cloud-a' : 'file-a';
      return [{ thing: { name, kind: kind === 'cloud-key' ? 'cloud' : 'file', role: 'root', colour: colourOf(name) } satisfies Thing, text: `${title}. ${text}` }];
    }
    return [];
  });
  if (want.cloudSign) {
    have.push({ thing: { name: 'sign-a', kind: 'cloud', role: 'sign', colour: colourOf('sign-a') }, text: 'A signing key in a cloud key service. It signs only: login and mail stay on your card.' });
  }
  const notBuilt = [plan.built ? '' : plan.why, want.cloudSign ? 'A signing key in the cloud is not built yet.' : ''].filter(Boolean);
  if (notBuilt.length) notBuilt.push(playable(want) ? 'Here you can click through it.' : 'Here you can read the plan.');
  return {
    have,
    also:
      want.old && want.place !== 'file'
        ? 'Your old GPG key signs for the new keys, and stays valid until you end it. Every year you renew the new keys, in about 10 minutes.'
        : 'Your main key is valid for three years, your day-to-day keys for 13 months. Every year you renew them, in about 10 minutes.',
    risk:
      want.place === 'file'
        ? 'A file can be copied without a trace. Whoever has a copy and its passphrase can use your main key. ritueel opens the file on this computer: whoever controls this computer in that moment can copy the key.'
        : undefined,
    notBuilt: notBuilt.length ? notBuilt : undefined,
    plan: {
      minutes: (want.place === 'cards' ? 25 : 10) + 5 * days.length + (want.cloudSign ? 5 : 0),
      rows: rows(world, want, roots, days),
      // Some of these lines have a comma and an "and" of their own.
      ready: `${plan.ready.join('; ')}.`,
      who: plan.who,
      guide: { page: 'guide', slug: (goalOf('make-gpg')?.guide ?? '').replace(/^guides\//, ''), place: want.place },
      canStart: playable(want),
      why: playable(want) ? undefined : 'This goal is described here, but it cannot be played yet.',
    },
    ask: world.locked ? { kind: 'open', then: { do: 'start', want } } : undefined,
  };
}

function rows(world: World, want: Want, roots: string[], days: string[]): Preview['plan']['rows'] {
  const soft = want.place !== 'cards';
  const n = days.length;
  const passphrase = world.locked ? '' : ' Choose one passphrase for ritueel.';
  const main: Record<Place, Preview['plan']['rows'][number]> = {
    cards: { title: 'Root cards', does: 'Make two root cards and the two main keys.', needs: 'You need two new cards. About 22 touches, 10 minutes.' },
    cloud: { title: 'Main key', does: 'Check the cloud account. The cloud service makes the main key itself.', needs: 'You need to be signed in to the account. No touches, 5 minutes.' },
    file: {
      title: 'Main key',
      does: want.old ? 'ritueel locks your old key in a file, as your main key.' : 'ritueel makes the main key in a locked file.',
      needs: 'No card and no touches. 1 minute.',
    },
  };
  return [
    want.old
      ? { title: 'Prepare', does: `Open your old key.${passphrase}`, needs: 'You need the passphrase of your old key. No card yet.' }
      : { title: 'Prepare', does: `Type your name and address.${passphrase}`, needs: 'No card yet.' },
    main[want.place],
    {
      title: n > 1 ? 'Day-to-day cards' : 'Day-to-day card',
      does: n > 1 ? 'Make the cards that you use every day.' : 'Make the card that you use every day.',
      needs: `You need ${NUMBER[n]} new ${n > 1 ? 'cards' : 'card'}${soft ? '' : `, and ${roots[0]}`}. About ${(soft ? 5 : 9) * n} touches, ${5 * n} minutes.`,
    },
    ...(want.cloudSign
      ? [
          {
            title: 'Signing key',
            does: 'The cloud service makes sign-a itself. Your main key signs for it.',
            needs: `You check the account and the workflow that may sign. ${soft ? 'No touches' : `2 touches on ${roots[0]}`}, 5 minutes.`,
          },
        ]
      : []),
    { title: 'Publish', does: 'Publish your keys: only this cannot be taken back. Then take your public key.', needs: 'You need your yes. 5 minutes.' },
    { title: 'Put away', does: soft ? 'The two USB sticks go to two different places.' : 'The two root cards go to two different places.', needs: 'You can also do this later.' },
  ];
}

/* ---- the steps ---- */

/** Steps of the lists that a person does only on the command line. The app does them itself, or needs no such step. */
export const NOT_IN_THE_APP: ReadonlySet<string> = new Set(['rehearse', 'export-old-key', 'start-bundle', 'adopt-old-key', 'keep-key-folder', 'prepare-cards', 'write-wanted', 'check-result']);
/** Steps of the lists that are one step in the app with the step before them. */
export const JOINED: ReadonlySet<string> = new Set(['make-encryption-key', 'load-encryption-key']);

export function stepsOf(from: ListStep, nth: () => number): MadeStep[] {
  const needed = from.cards.filter((c) => c.presence === 'in').map((c) => c.name);
  const [a = '', b = ''] = needed;
  switch (from.kind) {
    case 'adopt-root-card':
    case 'set-up-daily-card': {
      const name = from.card;
      const role = from.kind === 'adopt-root-card' ? 'root' : 'day';
      return [{ step: { kind: 'new-card', part: role === 'root' ? 1 : 2, title: `Make ${name} ready`, needs: 'a new card and 1 touch', card: name, role, colour: colourOf(name), nth: nth() } }];
    }
    case 'make-main-keys': {
      const touches = mainTouches(a, b);
      return [
        {
          step: {
            kind: 'touch',
            part: 1,
            title: 'Make the two main keys',
            needs: `${a} and ${b}, about ${touches.length} touches, 5 minutes`,
            run: 'main-keys',
            cards: needed,
            only: from.noOthers,
            touches: touches.length,
          },
          touches,
        },
      ];
    }
    case 'keep-revocation-files':
      return [{ step: { kind: 'files', part: 1, title: 'Save the files that can end a key', needs: 'two places for files, for example two USB sticks' } }];
    case 'make-daily-keys': {
      const touches = dayTouches(a, b);
      return [
        {
          step: {
            kind: 'touch',
            part: 2,
            title: `Make the keys of ${a}`,
            needs: `${a} and ${b}, about ${touches.length} touches, 3 minutes`,
            run: 'day-keys',
            card: a,
            cards: needed,
            only: from.noOthers,
            touches: touches.length,
          },
          touches,
        },
      ];
    }
    case 'publish':
      return [
        { step: { kind: 'publish', part: 3, title: 'Publish your new keys', needs: 'your yes. This cannot be taken back' } },
        { step: { kind: 'public-key', part: 3, title: 'Take your public key', needs: 'nothing' } },
      ];
    case 'store-cards':
      return [{ step: { kind: 'put-away', part: 4, title: 'Put the root cards away', needs: 'two different places' } }];
    default:
      return [];
  }
}

export function goal(world: World, want: Want): MadeGoal {
  const { roots, days, names } = namesOf(world, want);
  let n = 0;
  const steps: MadeStep[] = [
    want.old
      ? { step: { kind: 'old-key', part: 0, title: 'Open your old key', needs: 'the passphrase of your old key' } }
      : { step: { kind: 'who', part: 0, title: 'Say whose keys these are', needs: 'your name and address' } },
    ...(world.locked ? [] : [{ step: { kind: 'passphrase', part: 0, title: 'Choose one passphrase', needs: 'paper and a pen' } } satisfies MadeStep]),
    ...listOf(want, names).steps.flatMap((s) => stepsOf(s, () => (n += 1))),
  ];
  for (const made of steps) if (made.step.kind === 'touch' && made.step.run === 'main-keys') made.oldKey = want.old;
  // One typed yes for a plan that signs, right before its first step that signs.
  const at = steps.findIndex((s) => s.step.kind === 'touch');
  const signs = steps.slice(at).filter(({ step }) => step.kind === 'touch' || step.kind === 'publish');
  steps.splice(at, 0, { step: { kind: 'yes', part: steps[at]?.step.part ?? 1, title: 'Say yes to this plan', needs: 'the name, typed', covers: signs.map((s) => s.step.title) } });
  return {
    id: 'first-gpg',
    title: 'Make my GPG key',
    way: 'gpg',
    place: want.place,
    parts: ['Prepare', 'Root cards', days.length > 1 ? 'Day-to-day cards' : 'Day-to-day card', 'Publish', 'Put away'],
    steps,
    at: 0,
    open: true,
    now: { phase: 'form' },
    finish: (w) => {
      w.gpg = { main: roots, days, until: UNTIL };
      // The old key signed for the new ones and is still valid: the person chooses a day for its end.
      if (want.old && want.place !== 'file') w.areas.changes.mine.brought = {};
    },
  };
}

/* ---- the part ---- */

const FIRST_WANT: Want = { way: 'gpg', place: 'cards', days: 1, old: true, cloudSign: false };

const oldKeyForm = (from: 'gpg' | 'file', file?: string) => ({ phase: 'form', oldKey: { from, inGpg: OLD_KEY, file }, ask: { kind: 'old-key' } }) as const;

/** The first goal, up to the first step that `is` finds, with the cards that were made before it. */
function upTo(machine: Machine, is: (made: MadeStep) => boolean): MadeGoal {
  const { world } = machine;
  const made = goal(world, FIRST_WANT);
  made.at = made.steps.findIndex(is);
  world.locked = true;
  world.person = OLD_KEY;
  for (const { step } of made.steps.slice(0, made.at)) if (step.kind === 'new-card') learn(world, step.card, step.role, { plugged: true });
  return made;
}
const isRun = (run: string) => (made: MadeStep) => made.step.kind === 'touch' && made.step.run === run;

/** A person with a GPG key on two root cards and one day-to-day card. */
export function haveKeys(world: World, placed: boolean): void {
  world.locked = true;
  world.person = OLD_KEY;
  world.calendar = placed;
  learn(world, 'root-a', 'root', { placed });
  learn(world, 'root-b', 'root', { placed });
  learn(world, 'day-a', 'day');
  world.gpg = { main: ['root-a', 'root-b'], days: ['day-a'], until: UNTIL };
}

export const first: TryPart = {
  makes: { gpg: { preview, goal } },
  enter: {
    'old-key': () => oldKeyForm('gpg'),
    passphrase: () => ({ phase: 'form', ask: { kind: 'new-passphrase', shortest: PASSPHRASE_SHORTEST } }),
    yes: ({ world }) => ({ phase: 'form', ask: { kind: 'yes', name: world.person?.name ?? OLD_KEY.name } }),
    files: ({ world }) => ({ phase: 'form', places: [...world.places] }),
  },
  acts: {
    'old-key-from': (m, { from }) => {
      if (m.current()?.step.kind === 'old-key') m.show(oldKeyForm(from, m.world.goal?.now.oldKey?.file));
    },
    // No file is opened: the button goes through two made-up names.
    'old-key-file': (m) => {
      const old = m.world.goal?.now.oldKey;
      if (old?.from === 'file') m.show(oldKeyForm('file', old.file === OLD_FILES[0] ? OLD_FILES[1] : OLD_FILES[0]));
    },
    'old-key-other': (m) => {
      if (m.world.goal?.now.oldKey?.opened) m.show(oldKeyForm('file'));
    },
    who: (m, { name, address }) => {
      if (m.current()?.step.kind !== 'who') return;
      m.world.person = { name, address };
      m.next();
    },
    'change-place': (m, { at }) => {
      if (m.current()?.step.kind !== 'files' || (at !== 0 && at !== 1)) return;
      const { places } = m.world;
      const free = PLACES.filter((p) => p !== places[1 - at]);
      places[at] = free[(free.indexOf(places[at]) + 1) % free.length] ?? places[at];
      m.show({ phase: 'form', places: [...places] });
    },
    'save-files': (m) => {
      if (m.current()?.step.kind === 'files' && m.world.goal?.now.phase === 'form') m.finishStep(1700);
    },
    'card-placed': (m, { card }) => {
      const at = m.world.cards.find((c) => c.name === card && c.role === 'root');
      if (at) Object.assign(at, { placed: true, plugged: false });
      m.changed();
    },
    'save-calendar': (m) => {
      m.world.calendar = true;
      m.changed();
    },
  },
  groups: ({ gpg, cards }) => {
    if (!gpg) return [];
    const [published = '', standby = ''] = gpg.main;
    const out = cards.filter((c) => gpg.main.includes(c.name) && !c.placed).map((c) => c.name);
    const card = (name: string, role: Thing['role']): Thing => ({ name, kind: 'card', role, colour: colourOf(name) });
    return [
      {
        way: 'gpg',
        name: '',
        state: 'Published.',
        about: `Your main key is valid until ${gpg.until.main}, your day-to-day keys until ${gpg.until.days}. Renew them every year, in about 10 minutes.`,
        tiles: [
          {
            id: 'main',
            title: 'Main key',
            named: false,
            text: `On two root cards: ${published} is published, ${standby} is the standby. Valid until ${gpg.until.main}.${out.length ? ` ${list(out)} ${out.length > 1 ? 'are not yet in their places.' : 'is not yet in its place.'}` : ''}`,
            things: gpg.main.map((name) => card(name, 'root')),
          },
          ...gpg.days.map((name) => ({
            id: name,
            title: name,
            named: true,
            text: `Day-to-day card. It signs, logs in and opens mail. Valid until ${gpg.until.days}.`,
            things: [card(name, 'day')],
          })),
        ],
      },
    ];
  },
  left: ({ gpg, cards, calendar }) => {
    if (!gpg) return [];
    const [one] = gpg.main;
    return [
      ...cards.filter((c) => gpg.main.includes(c.name) && !c.placed).map((c) => ({ kind: 'card-place', card: c.name, apartFrom: c.name === one ? undefined : one }) as const),
      ...(calendar ? [] : [{ kind: 'calendar', day: RENEW_BY } as const]),
    ];
  },
  jumps: [
    { id: 'main', title: 'GPG, root cards: make the main keys', set: (m) => m.start(upTo(m, isRun('main-keys'))) },
    { id: 'day', title: 'GPG, day-to-day card: make its keys', set: (m) => m.start(upTo(m, isRun('day-keys'))) },
    {
      id: 'stopped',
      title: 'GPG, coming back after three weeks',
      set: (m) => {
        const made = upTo(m, isRun('main-keys'));
        for (const card of m.world.cards) card.plugged = false;
        m.world.goal = { ...made, open: false, stopped: '8 Dec 2026' };
      },
    },
    { id: 'made', title: 'Your keys: GPG key on two cards', set: (m) => haveKeys(m.world, true) },
    { id: 'left', title: 'Your keys: some things are left to do', set: (m) => haveKeys(m.world, false) },
  ],
};
