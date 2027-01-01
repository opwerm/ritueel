// The made-up engine of the area "first": the result, the plan and the steps of the first own GPG key.
//
// Which cards there are, which step comes when, which cards a step needs, what to have ready and what is not built come from
// the lists of the program. The touches and the minutes are not in the lists: they are made up here.
import type { Sends } from '../../engine/publish';
import type { Now, Place, Preview, Want } from '../../engine/types';
import { goalOf, planOf, type ListPlan, type ListStep, type Names } from '../../lists/catalogue';
import { dayLines, pairLines, touchesOf } from '../lines';
import type { Machine, TryPart } from '../part';
import { colourOf, freeNames, learn, OLD_KEY, RENEW_BY, TODAY, type MadeGoal, type MadeStep, type World } from '../world';
import { publishStep } from './publishState';
import { signStep, slug, softMainSteps, thingAt, type SoftMain } from './soft';

export const PASSPHRASE_SHORTEST = 15;

const NUMBER = ['no', 'one', 'two', 'three'];

interface Made {
  roots: string[];
  /** The main key in the cloud or in a file. */
  soft?: SoftMain;
  days: string[];
  /** The signing key in the cloud. */
  sign: string;
  names: Names;
}

function namesOf(world: World, want: Want): Made {
  const roots = want.place === 'cards' ? freeNames(world, 'root', 2) : [];
  const soft = want.place === 'cards' ? undefined : { place: want.place, name: freeNames(world, want.place, 1)[0] ?? '', old: want.old };
  const days = freeNames(world, 'day', want.days);
  const names = Object.fromEntries([...roots.map((n, i) => [`{root-${i + 1}}`, n]), ...days.map((n, i) => [`{daily-${i + 1}}`, n])]);
  return { roots, soft, days, sign: freeNames(world, 'sign', 1)[0] ?? '', names };
}

function listOf(want: Want, names: Names): ListPlan {
  const plan = planOf({ goal: 'make-gpg', key: 'gpg', place: want.place, oldKey: want.old, dailyCards: want.days }, names);
  if (!plan) throw new Error('the lists have no plan for this first key');
  return plan;
}

/* ---- what you will have, and what we will do ---- */

export const FILE_RISK =
  'A file can be copied without a trace. Whoever has a copy and its passphrase can use your main key. ritueel opens the file on this computer: whoever controls this computer in that moment can copy the key.';

function preview(world: World, want: Want): Preview {
  const made = namesOf(world, want);
  const { soft, days, sign, names } = made;
  const plan = listOf(want, names);
  const have = plan.result.flatMap(({ kind, card: name, title, text }) => {
    if (kind === 'published-card' || kind === 'standby-card') return [{ thing: thingAt(name, 'cards', 'root'), text: `${title}. ${text}` }];
    if (kind === 'daily-card') return [{ thing: thingAt(name, 'cards', 'day'), text: `${title}. ${text}` }];
    if (soft && (kind === 'cloud-key' || kind === 'key-file')) return [{ thing: thingAt(soft.name, soft.place, 'root'), text: `${title}. ${text}` }];
    return [];
  });
  if (want.cloudSign) have.push({ thing: thingAt(sign, 'cloud', 'sign'), text: 'A signing key in a cloud key service. It signs only: login and mail stay on your card.' });
  const notBuilt = [plan.built ? '' : plan.why, want.cloudSign ? 'A signing key in the cloud is not built yet.' : ''].filter(Boolean);
  if (notBuilt.length) notBuilt.push('Here you can click through it.');
  // The lists do not know the signing key of a person, and name no place for the file of an old key that becomes the main key.
  const ready = [...plan.ready];
  if (want.cloudSign) ready.push('the cloud account of your workflow, with the role that signs');
  if (!ready.some((line) => line.startsWith('two places for files')) && soft) ready.push('two places for files, for example two USB sticks');
  const fresh = (want.place === 'cards' ? 2 : 0) + days.length;
  return {
    have,
    cards: { now: fresh, advised: want.place === 'cards' ? fresh + 2 : undefined },
    also:
      want.old && want.place !== 'file'
        ? 'Your old GPG key signs for the new keys, and stays valid until you end it. Every year you renew the new keys, in about 10 minutes.'
        : 'Your main key is valid for three years, your day-to-day keys for 13 months. Every year you renew them, in about 10 minutes.',
    risk: want.place === 'file' ? FILE_RISK : undefined,
    notBuilt: notBuilt.length ? notBuilt : undefined,
    plan: {
      minutes: (want.place === 'cards' ? 25 : 10) + 5 * days.length + (want.cloudSign ? 5 : 0),
      rows: rows(world, want, made),
      // Some of these lines have a comma and an "and" of their own.
      ready: `${ready.join('; ')}.`,
      who: plan.who,
      guide: { page: 'guide', slug: (goalOf('make-gpg')?.guide ?? '').replace(/^guides\//, ''), place: want.place },
      canStart: true,
    },
    ask: world.locked ? { kind: 'open', then: { do: 'start', want } } : undefined,
  };
}

type Row = Preview['plan']['rows'][number];
/** The part of the plan that makes the main key. `adopt`: the old key becomes the main key. */
export const mainRow = (place: Place, adopt: boolean): Row =>
  ({
    cards: { title: 'Root cards', does: 'Make two root cards and the two main keys.', needs: 'You need two new cards. About 22 touches, 10 minutes.' },
    cloud: { title: 'Main key', does: 'Check the cloud account. The cloud service makes the main key itself.', needs: 'You need to be signed in to the account. No touches, 5 minutes.' },
    file: {
      title: 'Main key',
      does: adopt ? 'ritueel locks your old key in a file, as your main key.' : 'ritueel makes the main key in a locked file.',
      needs: 'No card and no touches. 1 minute.',
    },
  })[place];
export const awayRow = (place: Place): Row => ({
  title: 'Put away',
  does: place === 'cards' ? 'The two root cards go to two different places.' : 'The two USB sticks go to two different places.',
  needs: 'You can also do this later.',
});

function rows(world: World, want: Want, { roots, days, sign }: Made): Row[] {
  const soft = want.place !== 'cards';
  const n = days.length;
  const passphrase = world.locked ? '' : ' Choose one passphrase for ritueel.';
  return [
    want.old
      ? { title: 'Prepare', does: `Open your old key.${passphrase}`, needs: 'You need the passphrase of your old key. No card yet.' }
      : { title: 'Prepare', does: `Type your name and address.${passphrase}`, needs: 'No card yet.' },
    mainRow(want.place, want.old),
    {
      title: n > 1 ? 'Day-to-day cards' : 'Day-to-day card',
      does: n > 1 ? 'Make the cards that you use every day.' : 'Make the card that you use every day.',
      needs: `You need ${NUMBER[n]} new ${n > 1 ? 'cards' : 'card'}${soft ? '' : `, and ${roots[0]}`}. About ${(soft ? 5 : 9) * n} touches, ${5 * n} minutes.`,
    },
    ...(want.cloudSign
      ? [
          {
            title: 'Signing key',
            does: `The cloud service makes ${sign} itself. Your main key signs for it.`,
            needs: `You check the account and the workflow that may sign. ${soft ? 'No touches' : `2 touches on ${roots[0]}`}, 5 minutes.`,
          },
        ]
      : []),
    {
      title: 'Publish',
      does: `Publish your keys: only this cannot be taken back. Then take your public key.${want.cloudSign ? ' ritueel also shows what your workflow needs.' : ''}`,
      needs: 'You need your yes. 5 minutes.',
    },
    awayRow(want.place),
  ];
}

/* ---- the steps ---- */

/**
 * Steps of the lists that a person does only on the command line. The app does them itself, or needs no such step. An old key
 * that becomes the main key in a locked file is the exception: stepsOf gives its two steps a page.
 */
export const NOT_IN_THE_APP: ReadonlySet<string> = new Set(['rehearse', 'export-old-key', 'start-bundle', 'adopt-old-key', 'keep-key-folder', 'prepare-cards', 'write-wanted', 'check-result']);
/** Steps of the lists that are one step in the app with the step before them. */
export const JOINED: ReadonlySet<string> = new Set(['make-encryption-key', 'load-encryption-key']);

/** `soft` is the main key of the goal when it lives in no card. What is sent and which cards are put away: the goal says it (withNames). */
export function stepsOf(from: ListStep, nth: () => number, soft?: SoftMain): MadeStep[] {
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
      const lines = pairLines([a, b], 'gpg');
      const touches = touchesOf(lines);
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
          lines,
        },
      ];
    }
    case 'keep-revocation-files':
      return [{ step: { kind: 'files', part: 1, title: 'Save the files that can end a key', needs: 'the second of your two places', second: true } }];
    case 'make-daily-keys': {
      const lines = dayLines(a, soft ?? { name: b, place: 'cards' });
      const touches = touchesOf(lines);
      return [
        {
          step: {
            kind: 'touch',
            part: 2,
            title: `Make the keys of ${a}`,
            needs: `${needed.join(' and ')}, about ${touches.length} touches, ${soft ? 2 : 3} minutes`,
            run: 'day-keys',
            card: a,
            cards: needed,
            only: from.noOthers,
            touches: touches.length,
            beside: soft && { thing: thingAt(soft.name, soft.place, 'root'), signs: true },
          },
          lines,
        },
      ];
    }
    case 'publish':
      return [publishStep({ id: '', which: 'first', main: '', names: [] }, 3)];
    case 'store-cards':
      return [{ step: { kind: 'root-away', part: 4, title: 'Put the root cards away', needs: 'two different places', cards: [] } }];
    default:
      return soft ? softMainSteps(from, soft) : [];
  }
}

/** The lists do not say which public keys are sent, and which cards are put away at the end. */
export const withNames = (steps: MadeStep[], roots: string[], sends: Omit<Sends, 'which' | 'main'>): MadeStep[] =>
  steps.map((made) => {
    const { step } = made;
    if (step.kind === 'publish') return { ...made, step: { ...step, ...sends, main: sends.names[0] ?? '' } };
    return step.kind === 'root-away' ? { ...made, step: { ...step, cards: roots } } : made;
  });

/** Without a root card the two USB sticks are what goes to two places. The lists have no step for that. */
export const PUT_STICKS_AWAY: MadeStep = { step: { kind: 'root-away', part: 4, title: 'Put the USB sticks away', needs: 'two different places', cards: [] } };

const SIGNS: ReadonlySet<string> = new Set(['touch', 'make-key', 'publish']);
/** One typed yes for a plan that signs, right before the first step that makes a key or signs. */
export function withYes(steps: MadeStep[]): MadeStep[] {
  const at = steps.findIndex((s) => SIGNS.has(s.step.kind));
  const covers = steps.slice(at).filter(({ step }) => SIGNS.has(step.kind)).map((s) => s.step.title);
  return steps.toSpliced(at, 0, { step: { kind: 'yes', part: steps[at]?.step.part ?? 1, title: 'Say yes to this plan', needs: 'the name, typed', covers } });
}

const MAKES_PAIR: ReadonlySet<string> = new Set(['main-keys', 'root-keys', 'new-main-keys', 'root-card-keys']);
/**
 * ritueel writes the first copy of the files that can end a key while it makes the key, so it asks for the two places before
 * that: before the yes, or before the keys of a goal that has no yes of its own. The lists have no step for this question.
 */
export function askPlaces(steps: MadeStep[]): MadeStep[] {
  const files = steps.map((s) => s.step).find((step) => step.kind === 'files' && step.second);
  const makes = steps.findIndex(({ step }) => (step.kind === 'touch' ? MAKES_PAIR.has(step.run) : step.kind === 'make-key' || step.kind === 'root-make' || (step.kind === 'aws-run' && step.run === 'cloud-root')));
  if (files?.kind !== 'files' || makes < 0) return steps;
  const yes = steps.findIndex((s) => s.step.kind === 'yes');
  const at = yes >= 0 && yes < makes ? yes : makes;
  const part = steps[at]?.step.part ?? files.part;
  return steps.toSpliced(at, 0, { step: { kind: 'end-places', part, title: 'Choose two places for files', needs: 'two places for files, for example two USB sticks', isNew: files.isNew } });
}

/** The signing key of a person is not in the lists: its steps come before Publish, and its own part of the plan with them. */
function withCloudSign(steps: MadeStep[], main: string | SoftMain, name: string): MadeStep[] {
  const signing = { key: { name, place: 'cloud' }, own: true, way: 'gpg', main, part: 3 } as const;
  const none = () => 0;
  const later = steps.map(({ step, ...more }) => ({ ...more, step: step.part < 3 ? step : { ...step, part: step.part + 1 } }));
  const publish = later.findIndex((s) => s.step.kind === 'publish');
  const away = later.findIndex((s) => s.step.kind === 'root-away');
  return [
    ...later.slice(0, publish),
    ...['check-cloud-account', 'make-signing-key', 'bind-signing-key'].flatMap((kind) => signStep(kind, signing, none)),
    ...later.slice(publish, away),
    ...signStep('use-signing-key', signing, none),
    ...later.slice(away),
  ];
}

/** The last part of the first key: how this computer uses its day-to-day card. It stands before the cards are put away. */
function withUse(steps: MadeStep[], card: string): MadeStep[] {
  const part = steps.find((s) => s.step.kind === 'publish')?.step.part ?? 3;
  const away = steps.findIndex((s) => s.step.kind === 'root-away');
  return steps.toSpliced(away, 0, { step: { kind: 'use-card', part, title: `Use ${card} on this computer`, needs: 'your computer', card } });
}

/** The commands for GnuPG and the public key, as the two files that the app saves. */
const useOf = (world: World) => {
  const address = world.person?.address ?? OLD_KEY.address;
  const file = `${slug(world.person?.name ?? OLD_KEY.name)}-public-key.asc`;
  return { address, file, saved: { folder: 'Documents', files: ['use-day-a.txt', file] } };
};

export function goal(world: World, want: Want): MadeGoal {
  const { roots, soft, days, sign, names } = namesOf(world, want);
  let n = 0;
  const steps: MadeStep[] = [
    want.old
      ? { step: { kind: 'old-key', part: 0, title: 'Open your old key', needs: 'the passphrase of your old key' } }
      : { step: { kind: 'who', part: 0, title: 'Say whose keys these are', needs: 'your name and address' } },
    ...(world.locked ? [] : [{ step: { kind: 'passphrase', part: 0, title: 'Choose one passphrase', needs: 'paper and a pen' } } satisfies MadeStep]),
    ...listOf(want, names).steps.flatMap((s) => stepsOf(s, () => (n += 1), soft)),
    ...(soft ? [PUT_STICKS_AWAY] : []),
  ];
  for (const made of steps) if (made.step.kind === 'touch' && made.step.run === 'main-keys') made.oldKey = want.old;
  // An old key that becomes the main key in a file signs for nothing: it is the key.
  const adopted = want.old && want.place === 'file';
  // The standby key of the second root card is not sent.
  const sent = [...(soft ? [soft.name] : roots.slice(0, 1)), ...days, ...(want.cloudSign ? [sign] : [])];
  const named = withNames(steps, roots, { id: 'me/main', names: sent, oldSigns: want.old && !adopted, adopted });
  return {
    id: 'first-gpg',
    title: 'Make my GPG key',
    way: 'gpg',
    place: want.place,
    parts: ['Prepare', soft ? 'Main key' : 'Root cards', days.length > 1 ? 'Day-to-day cards' : 'Day-to-day card', ...(want.cloudSign ? ['Signing key'] : []), 'Publish', 'Put away'],
    steps: withUse(askPlaces(withYes(want.cloudSign ? withCloudSign(named, soft ?? roots[0] ?? '', sign) : named)), days[0] ?? ''),
    ...(want.old && want.place === 'cards' ? { without: () => goal(world, { ...want, old: false }) } : {}),
    at: 0,
    open: true,
    now: { phase: 'form' },
    finish: (w) => {
      w.gpg = { main: soft ? [soft.name] : roots, days, place: want.place, sign: want.cloudSign ? [{ name: sign, place: 'cloud' }] : [] };
      w.soft.push(...(soft ? [soft.name] : []), ...(want.cloudSign ? [sign] : []));
      // The old key signed for the new ones and is still valid: the person chooses a day for its end.
      if (want.old && want.place !== 'file') w.areas.changes.mine.brought = {};
      w.just = { made: 'gpg' };
      // New keys have new dates.
      w.calendar = false;
    },
  };
}

/* ---- the part ---- */

const FIRST_WANT: Want = { way: 'gpg', place: 'cards', days: 1, old: true, cloudSign: false };
const TWO_CARDS: Want = { ...FIRST_WANT, days: 2 };

const oldKeyForm = (world: World, from: 'gpg' | 'file', file?: string) =>
  ({ phase: 'form', oldKey: { from, inGpg: OLD_KEY, file, none: !!world.goal?.without }, ask: { kind: 'old-key' } }) as const;

const placesForm = ({ world }: Machine): Now => ({ phase: 'form', places: [...world.places] });
/** A made-up folder for the first or the second copy. The two are never the same. */
function chooseFolder(m: Machine, at: 0 | 1): void {
  m.choose({
    kind: 'backup-place',
    nth: at + 1,
    then: (now, { label }) => {
      const { places } = now.world;
      if (places[1 - at] === label) return 'same';
      places[at] = label;
      now.show(placesForm(now));
    },
  });
}

/** The first goal, up to the first step that `is` finds, with the cards that were made before it. */
export function upTo(machine: Machine, is: (made: MadeStep) => boolean, want = FIRST_WANT): MadeGoal {
  const { world } = machine;
  const made = goal(world, want);
  made.at = made.steps.findIndex(is);
  world.locked = true;
  world.person = OLD_KEY;
  for (const { step } of made.steps.slice(0, made.at)) if (step.kind === 'new-card') learn(world, step.card, step.role, { plugged: true });
  return made;
}
const isRun = (run: string, card?: string) => (made: MadeStep) => made.step.kind === 'touch' && made.step.run === run && (!card || made.step.card === card);
/** A goal that was closed in the middle of its touches, as it is found when ritueel starts again. No card is plugged in. */
export function closed(m: Machine, made: MadeGoal, stopped: string, touched?: number): void {
  for (const card of m.world.cards) card.plugged = false;
  m.world.goal = { ...made, open: false, stopped, now: { phase: 'form', touched, stop: touched === undefined ? undefined : { why: 'stopped' } } };
}

/** A person with a GPG key on two root cards and one day-to-day card. */
export function haveKeys(world: World, placed: boolean): void {
  world.locked = true;
  world.person = OLD_KEY;
  world.calendar = placed;
  learn(world, 'root-a', 'root', { placed });
  learn(world, 'root-b', 'root', { placed });
  learn(world, 'day-a', 'day');
  world.gpg = { main: ['root-a', 'root-b'], days: ['day-a'] };
}

export const first: TryPart = {
  makes: { gpg: { preview, goal } },
  enter: {
    'old-key': ({ world }) => oldKeyForm(world, 'gpg'),
    passphrase: () => ({ phase: 'form', ask: { kind: 'new-passphrase', shortest: PASSPHRASE_SHORTEST } }),
    yes: ({ world }) => ({ phase: 'form', ask: { kind: 'yes', name: world.goal?.yesName?.(world) ?? world.person?.name ?? OLD_KEY.name } }),
    'end-places': placesForm,
    files: placesForm,
  },
  acts: {
    'old-key-from': (m, { from }) => {
      if (m.current()?.step.kind === 'old-key') m.show(oldKeyForm(m.world, from, m.world.goal?.now.oldKey?.file));
    },
    'old-key-none': (m) => {
      const without = m.current()?.step.kind === 'old-key' ? m.world.goal?.without : undefined;
      if (without) m.start(without());
    },
    // No file is opened: the person chooses a made-up name.
    'old-key-file': (m) => {
      if (m.world.goal?.now.oldKey?.from === 'file') m.choose({ kind: 'old-key', then: (now, { name }) => now.show(oldKeyForm(now.world, 'file', name)) });
    },
    'old-key-other': (m) => {
      if (m.world.goal?.now.oldKey?.opened) m.show(oldKeyForm(m.world, 'file'));
    },
    who: (m, { name, address }) => {
      if (m.current()?.step.kind !== 'who') return;
      m.world.person = { name, address };
      m.next();
    },
    'change-place': (m, { at }) => {
      const step = m.current()?.step;
      // The first copy is written already when the second one is saved.
      const free = step?.kind === 'end-places' ? [0, 1] : step?.kind === 'files' ? (step.second ? [1] : [0, 1]) : [];
      if (m.world.goal?.now.phase === 'form' && (at === 0 || at === 1) && free.includes(at)) chooseFolder(m, at);
    },
    'places-chosen': (m) => {
      if (m.current()?.step.kind === 'end-places') m.next();
    },
    'save-files': (m) => {
      if (m.current()?.step.kind === 'files' && m.world.goal?.now.phase === 'form') m.finishStep(1700);
    },
    'card-placed': (m, { card }) => {
      const at = m.world.cards.find((c) => c.name === card && c.role === 'root');
      if (at) Object.assign(at, { placed: true, plugged: false });
      m.changed();
    },
    // No file is written: the page says where the files would be.
    'use-save': (m, { card }) => {
      m.world.useSaved = card;
      m.changed();
    },
    'card-used': (m, { card }) => {
      if (m.world.toUse === card) m.world.toUse = undefined;
      const step = m.current()?.step;
      if (step?.kind === 'use-card' && step.card === card) {
        const after = m.world.goal?.steps[m.world.goal.at + 1]?.step;
        if ((after?.kind === 'root-away' || after?.kind === 'card-back') && m.world.useSaved !== card) after.useNotSaved = card;
        m.next();
      } else m.changed();
    },
    'card-use-later': (m, { card }) => {
      const step = m.current()?.step;
      if (step?.kind !== 'use-card' || step.card !== card) return;
      m.world.toUse = card;
      m.next();
    },
    'save-calendar': (m) => {
      m.world.calendar = true;
      m.world.just = { ...m.world.just, calendar: true };
      m.changed();
    },
  },
  look: (world, view) => {
    const step = world.goal?.steps[world.goal.at]?.step;
    const days = [...(world.gpg?.days ?? []), ...(step?.kind === 'use-card' ? [step.card] : [])];
    const { address, file, saved } = useOf(world);
    return {
      ...view,
      cards: view.cards.map((c) => (days.includes(c.name) ? { ...c, use: { address, file, saved: world.useSaved === c.name ? saved : undefined } } : c)),
    };
  },
  left: ({ gpg, cards, calendar, toUse }) => {
    if (!gpg) return [];
    const [one] = gpg.main;
    return [
      ...(toUse && gpg.days.includes(toUse) ? [{ kind: 'use-card', card: toUse } as const] : []),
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
      set: (m) => closed(m, upTo(m, isRun('main-keys')), '8 Dec 2026'),
    },
    {
      id: 'locked',
      title: 'GPG, stopped: root-a is locked',
      set: (m) => {
        closed(m, upTo(m, isRun('main-keys')), TODAY);
        const root = m.world.cards.find((c) => c.name === 'root-a');
        if (!root || !m.world.goal) return;
        Object.assign(root, { tries: 0, plugged: true });
        m.world.goal.now = { phase: 'form', stop: { why: 'locked', card: 'root-a' } };
      },
    },
    { id: 'day-two', title: 'GPG, second day-to-day card: make its keys', set: (m) => m.start(upTo(m, isRun('day-keys', 'day-b'), TWO_CARDS)) },
    { id: 'day-two-cloud', title: 'GPG, main key in the cloud: the second day-to-day card', set: (m) => m.start(upTo(m, isRun('day-keys', 'day-b'), { ...TWO_CARDS, place: 'cloud' })) },
    {
      id: 'closed-main',
      title: 'GPG, started again: ritueel was closed while it made the main keys',
      set: (m) => closed(m, upTo(m, isRun('main-keys')), TODAY, 9),
    },
    {
      id: 'closed-day',
      title: 'GPG, started again: ritueel was closed while it made the keys of day-b',
      set: (m) => closed(m, upTo(m, isRun('day-keys', 'day-b'), TWO_CARDS), TODAY, 5),
    },
    { id: 'made', title: 'Your keys: GPG key on two cards', set: (m) => haveKeys(m.world, true) },
    {
      id: 'left',
      title: 'Your keys: some things are left to do',
      set: (m) => {
        haveKeys(m.world, false);
        m.world.toUse = 'day-a';
      },
    },
  ],
};
