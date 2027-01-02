// The made-up engine of the area "changes": what a person does with keys and cards that exist. The keys are in
// changesKeys.ts, the plans and the steps in changesGoals.ts.
import type { ChangesWant } from '../../engine/changes';
import { pinField, pinProblem } from '../../engine/pin';
import type { Problem } from '../../engine/types';
import type { Machine, TryPart } from '../part';
import { learn, mayStart, park, type World } from '../world';
import { goal, newDaySteps, preview } from './changesGoals';
import { freeSoft,keysOf, left, look, note, now, number, setKey, type MadeKey } from './changesKeys';
import { first, haveKeys } from './first';

export { freshChanges } from './changesKeys';

const cardById = (world: World, id: string) => world.cards.find((c) => c.id === id);
const idOf = (world: World, name: string) => world.cards.find((c) => c.name === name)?.id ?? '';

/** Whose keys a goal changes, and the one thing that it is about: a card, or a key. */
function subject(world: World, want: ChangesWant): { owners: string[]; about?: string } {
  if (want.goal === 'practise') return { owners: ['me'] };
  if (want.goal === 'lost-card' || want.goal === 'lost-root' || want.goal === 'card-up') {
    const name = cardById(world, want.card)?.name ?? '';
    const has = (k: MadeKey) => [...k.main, ...k.days, ...k.signs.map((s) => s.name), ...(k.old?.main ?? [])].includes(name);
    return { owners: [...new Set(keysOf(world).filter(has).map((k) => k.owner))], about: name };
  }
  const [owner = 'me'] = want.key.split('/');
  return { owners: [owner] };
}

function start(m: Machine, want: ChangesWant): void {
  const { world } = m;
  const { owners, about } = subject(world, want);
  if (!mayStart(world, owners) || !m.isOpen()) return;
  const made = goal(world, want);
  if (!made) return;
  // A card that is lost is not in the computer.
  if (want.goal === 'lost-card' || want.goal === 'lost-root') Object.assign(cardById(world, want.card) ?? {}, { plugged: false });
  m.forgetPins();
  park(world);
  m.start({ ...made, owners, about });
}

function openKeys(world: World): void {
  const { folder } = world.areas.changes;
  if (folder === undefined) return;
  if (world.areas.changes.elsewhere) {
    world.areas.changes.folder = undefined;
    note(world, `Your keys opened from the folder ${folder}.`);
    return;
  }
  const name = freeSoft(world, 'cloud');
  const club: MadeKey = {
    owner: `club-${name}`,
    who: 'Example Club',
    way: 'root',
    title: 'Example Club Root',
    place: 'cloud',
    main: [name],
    days: [],
    ended: [],
    signs: [],
    services: [],
  };
  world.areas.changes.more.push(club);
  world.soft.push(name);
  world.areas.changes.folder = undefined;
  note(world, `Keys of Example Club opened from the folder ${folder}.`);
}

/* ---- places to jump to ---- */

/** "Try it" plays the plan of the first keys as a practice run, so that the pages of practising can be seen: at its first step, or at "Publish". */
function practising(m: Machine, publishing: boolean): void {
  const made = first.makes?.gpg?.goal(m.world, { way: 'gpg', place: 'cards', days: 1, old: true, cloudSign: false });
  if (!made) return;
  const at = publishing ? made.steps.findIndex((s) => s.step.kind === 'publish') : 0;
  for (const step of made.steps.slice(0, at)) {
    if (step.step.kind === 'new-card') learn(m.world, step.step.card, step.step.role, { placed: true });
    step.done?.(m.world);
  }
  m.start({ ...made, at, practising: true, owners: ['me'] });
}

/** The world after a goal, without its steps on the screen. */
function finished(world: World, want: ChangesWant): void {
  const made = goal(world, want);
  if (!made) throw new Error(`${want.goal} cannot be played`);
  for (const step of made.steps) {
    if (step.step.kind === 'new-card') learn(world, step.step.card, step.step.role, { placed: true });
    step.done?.(world);
  }
  made.finish(world);
}

/**
 * Three owners and nine cards. Two of them are on the same pair of root cards, and one day-to-day card is behind. The
 * software key has two root cards of its own: ritueel cannot put it on cards that hold other keys.
 */
function threeOwners(world: World): void {
  haveKeys(world, true);
  // not the next two letters: a new card of this state gets the next free one
  for (const name of ['root-c', 'root-d', 'root-g', 'root-h']) learn(world, name, 'root', { placed: true });
  learn(world, 'day-b', 'day');
  if (world.gpg) world.gpg.days = ['day-a', 'day-b'];
  world.soft.push('sign-a');
  const state = world.areas.changes;
  state.lacks['day-b'] = 'the newest mail key';
  Object.assign(world.cards.find((c) => c.name === 'day-a') ?? {}, { plugged: true });
  const key = (part: Pick<MadeKey, 'owner' | 'who' | 'way' | 'title' | 'main'> & Partial<MadeKey>): MadeKey => ({ place: 'cards', days: [], ended: [], signs: [], services: [], ...part });
  const pair = ['root-c', 'root-d'];
  state.more = [
    key({ owner: 'me', who: world.person?.name ?? '', way: 'root', title: 'Example Home Root', main: ['root-a', 'root-b'], services: [{ name: 'example-nas', place: 'file' }] }),
    key({ owner: 'lab', who: 'Example Lab', way: 'root', title: 'Example Lab Root', main: ['root-a', 'root-b'], services: [{ name: 'example-mail', place: 'cloud' }] }),
    key({ owner: 'company', who: 'Example Company', way: 'root', title: 'Example Company Root', main: pair, services: [{ name: 'example-web', place: 'cards' }] }),
    key({ owner: 'company', who: 'Example Company', way: 'software', title: 'Example Tool', address: 'releases@example.org', main: ['root-g', 'root-h'], signs: [{ name: 'sign-a', place: 'cloud' }] }),
  ];
  state.done = [
    { day: '20 Dec 2026', text: 'Software key “Example Tool” made: root-g and root-h.' },
    { day: '18 Dec 2026', text: 'Certificate root “Example Company Root” made: root-c and root-d.' },
    { day: '14 Dec 2026', text: 'Certificate root “Example Lab Root” made: root-a and root-b.' },
    { day: '12 Dec 2026', text: 'Certificate root “Example Home Root” made: root-a and root-b.' },
    { day: '8 Dec 2026', text: 'First keys made: root-a, root-b and day-a. Published: root-a and day-a.' },
  ];
}

const END = { year: 2027, month: 6, day: 29 };
function oldBesideNew(world: World): void {
  haveKeys(world, true);
  finished(world, { goal: 'replace', key: 'me/main', place: 'cards' });
  for (const key of keysOf(world)) if (key.old) setKey(world, key, { old: { ...key.old, end: END } });
}

export const changes: TryPart = {
  enter: {
    'by-itself': (m) => {
      m.later(2000, () => m.finishStep(1900));
      return { phase: 'work' };
    },
  },
  acts: {
    change: (m, { want }) => start(m, want),
    'card-now': (m, { now: yes }) => {
      const made = m.current();
      const { goal: open } = m.world;
      if (made?.step.kind !== 'new-card-now' || !open) return;
      if (yes) open.steps.splice(open.at + 1, 0, ...newDaySteps(m.world, made.step.part));
      m.next();
    },
    'card-is-back': (m, { placed }) => {
      const step = m.current()?.step;
      if (step?.kind !== 'card-back') return;
      const card = m.world.cards.find((c) => c.name === step.card);
      if (card) Object.assign(card, placed ? { placed, plugged: false } : { placed });
      m.next();
    },
    'cards-marked': (m) => {
      const step = m.current()?.step;
      if (step?.kind !== 'old-cards') return;
      for (const card of m.world.cards) if (step.cards.includes(card.name)) card.plugged = false;
      m.next();
    },
    'overlap-day': (m, { day }) => {
      if (m.current()?.step.kind === 'overlap-day' && number(day) > number(m.world.areas.changes.today)) m.next();
    },
    'end-day': (m, { key: id, day }) => {
      const { world } = m;
      if (number(day) <= number(world.areas.changes.today)) return;
      const [owner, tile] = id.split('/');
      const key = keysOf(world).find((k) => k.owner === owner && (tile === 'brought' || tile === 'old' ? k.way === 'gpg' : tile === `${k.way}-old`));
      if (tile === 'brought' ? key?.brought : key?.old) {
        if (key) setKey(world, key, tile === 'brought' ? { brought: { end: day } } : { old: key.old && { ...key.old, end: day } });
        m.changed();
      }
    },
    'card-told': (m, { card, told }) => {
      const name = cardById(m.world, card)?.name;
      if (!name) return;
      m.world.areas.changes.told[name] = told ? now(m.world) : '';
      m.changed();
    },
    'login-off': (m, { card }) => {
      const state = m.world.areas.changes;
      state.oldLogins = state.oldLogins.filter((name) => name !== card);
      m.changed();
    },
    // No folder is opened: the person chooses a made-up one.
    'open-folder': (m) => {
      m.choose({
        kind: 'keys-folder',
        hint: '“Try it” reads no folder. Each one that you choose holds the same made-up keys.',
        then: (now, { label }) => {
          now.world.areas.changes.folder = label;
          now.changed();
        },
      });
    },
    // The made-up folders carry no "off", so no page sends these.
    'folder-off-look': () => {},
    'folder-off': () => {},
    'open-keys': (m) => {
      openKeys(m.world);
      m.changed();
    },
  },
  answers: {
    end: (m, ask, fields) => {
      // A question that is not on the screen any more is not answered.
      if (m.world.goal?.now.ask !== ask) return [];
      // First the form of everything and the typed name, and only then a try on a card.
      const forms = ask.pins.flatMap((pin): Problem[] => {
        const why = pinProblem(pin, fields[pinField(pin.card)] ?? '');
        return why ? [{ field: pinField(pin.card), why }] : [];
      });
      if ((fields['end-name'] ?? '').trim() !== ask.name) forms.push({ field: 'end-name', why: 'other-name' });
      if (forms.length) return forms;
      const wrong = m.tryPins(ask.pins, fields);
      if (!wrong.length) m.begin();
      return wrong;
    },
  },
  look,
  left,
  change: preview,
  jumps: [
    { id: 'owners', title: 'Your keys: three owners and nine cards', set: (m) => threeOwners(m.world) },
    { id: 'practising', title: 'Practising: a run with spare cards', set: (m) => practising(m, false) },
    { id: 'practising-publish', title: 'Practising: the step “Publish”', set: (m) => practising(m, true) },
    {
      id: 'elsewhere',
      title: 'Your keys: a folder of them from another computer',
      set: (m) => {
        haveKeys(m.world, true);
        Object.assign(m.world.areas.changes, { elsewhere: true, folder: '~/backup/ritueel/my-keys' });
      },
    },
    {
      id: 'brought',
      title: 'Your keys: an old GPG key that has no day yet',
      set: (m) => {
        haveKeys(m.world, true);
        m.world.areas.changes.mine.brought = {};
      },
    },
    { id: 'beside', title: 'Your keys: an old main key beside a new one', set: (m) => oldBesideNew(m.world) },
    {
      id: 'due',
      title: 'Your keys: today an old main key ends',
      set: (m) => {
        oldBesideNew(m.world);
        m.world.areas.changes.today = END;
      },
    },
    {
      id: 'lost-end',
      title: 'Lost root card with three keys: the first yes',
      set: (m) => {
        threeOwners(m.world);
        Object.assign(m.world.cards.find((c) => c.name === 'root-b') ?? {}, { plugged: true, placed: false });
        start(m, { goal: 'lost-card', card: idOf(m.world, 'root-a') });
      },
    },
    {
      id: 'lost-after',
      title: 'Your keys: after a lost root card',
      set: (m) => {
        threeOwners(m.world);
        finished(m.world, { goal: 'lost-card', card: idOf(m.world, 'root-a') });
      },
    },
    {
      id: 'no-day',
      title: 'Your keys: no day-to-day card',
      set: (m) => {
        haveKeys(m.world, true);
        finished(m.world, { goal: 'lost-card', card: idOf(m.world, 'day-a') });
      },
    },
    {
      id: 'in-file',
      title: 'Your keys: main key in a locked file',
      set: (m) => {
        haveKeys(m.world, true);
        finished(m.world, { goal: 'replace', key: 'me/main', place: 'file' });
        finished(m.world, { goal: 'end', key: 'me/old' });
      },
    },
  ],
};
