// The made-up engine of the area "places": the GPG key for software, and the steps with a key in the cloud or in a locked
// file. The first own GPG key uses the same steps (parts/first.ts). Which step comes when, which cards a step needs, what to
// have ready and what is not built come from the lists of the program. The accounts, the touches and the minutes are made up.
import { signPlaceOf, twoAccounts } from '../../engine/places';
import type { Place, Preview, Want } from '../../engine/types';
import { goalOf, planOf, type ListPlan, type Names } from '../../lists/catalogue';
import type { Machine, TryPart } from '../part';
import { freeNames, learn, LONG, OLD_KEY, RENEW_BY, SHORT, type MadeGoal, type MadeStep, type SignKey, type World } from '../world';
import { awayRow, FILE_RISK, goal as gpgGoal, mainRow, PUT_STICKS_AWAY, stepsOf, withYes } from './first';
import { mainAccount, mainTile, signAccount, signStep, signTile, thingAt, useOf, type SoftMain } from './soft';

interface Project {
  name: string;
  address: string;
}
interface PlacesWorld {
  /** The project of the goal of now, or of the key that was made. */
  project?: Project;
  /** The person chose the second account for the main key. */
  otherAccount: boolean;
  /** The GPG key for software. `main` is the published card and the standby, or the one name of a cloud key or a file. */
  software?: Project & { place: Place; main: string[]; sign: SignKey[]; until: { main: string; sign: string } };
}
export const freshPlaces = (): PlacesWorld => ({ otherAccount: false });

const EXAMPLE: Project = { name: 'Example Tool', address: 'releases@example.org' };

/* ---- what you will have, and what we will do ---- */

interface Made {
  roots: string[];
  /** The root cards are there already, with other keys on them. */
  spare: boolean;
  soft?: SoftMain;
  key: SignKey;
  own: boolean;
  names: Names;
}

function namesOf(world: World, want: Want): Made {
  const there = world.cards.filter((c) => c.role === 'root').map((c) => c.name).sort().slice(0, 2);
  const spare = want.place === 'cards' && !want.newCards && there.length === 2;
  const roots = want.place !== 'cards' ? [] : spare ? there : freeNames(world, 'root', 2);
  const soft = want.place === 'cards' ? undefined : { place: want.place, name: freeNames(world, want.place, 1)[0] ?? '' };
  const key = { name: freeNames(world, 'sign', 1)[0] ?? '', place: signPlaceOf(want) };
  const own = want.place !== 'cloud' || twoAccounts(want);
  return { roots, spare, soft, key, own, names: { ...Object.fromEntries(roots.map((n, i) => [`{root-${i + 1}}`, n])), '{sign-1}': key.name } };
}

function listOf(want: Want, names: Names): ListPlan {
  const plan = planOf({ goal: 'make-software', key: 'software', place: want.place, below: signPlaceOf(want), oldKey: false, dailyCards: 0 }, names);
  if (!plan) throw new Error('the lists have no plan for this software key');
  return plan;
}

function haveOf(plan: ListPlan, { roots, spare, soft, key }: Made): Preview['have'] {
  const [a = '', b = ''] = roots;
  return plan.result.flatMap(({ kind, title, text }) => {
    const says = `${title}. ${text}`;
    switch (kind) {
      case 'published-card':
        return [{ thing: thingAt(a, 'cards', 'root'), text: spare ? 'Your root card. Its other keys stay. It will also hold the main key of your software, the one that you publish.' : says }];
      case 'standby-card':
        return [{ thing: thingAt(b, 'cards', 'root'), text: spare ? `Your root card. It will also hold a standby main key of your software, for the day ${a} is lost.` : says }];
      case 'cloud-key':
      case 'key-file':
        return soft ? [{ thing: thingAt(soft.name, soft.place, 'root'), text: says }] : [];
      case 'signing-card':
      case 'signing-key':
        return [{ thing: thingAt(key.name, key.place, 'sign'), text: says }];
      default:
        return [];
    }
  });
}

function preview(world: World, want: Want): Preview {
  const made = namesOf(world, want);
  const { roots, spare, soft, key, own } = made;
  const plan = listOf(want, made.names);
  const twoClouds = want.place === 'cloud' && key.place === 'cloud';
  const ready = plan.ready.filter((line) => !spare || !roots.some((name) => line === `an empty card for ${name}`));
  if (spare) ready.unshift(`${roots.join(' and ')}, with their PINs`);
  if (twoClouds && own) ready.push('the sign-in to the cloud account of your releases');
  return {
    have: haveOf(plan, made),
    also: 'Your main key always needs you. If a signing key is stolen, your main key ends it and signs for a new one.',
    risk:
      want.place === 'file' ? FILE_RISK : twoClouds && !own ? 'ritueel recommends two accounts: who administers one account can change the permissions of both keys.' : undefined,
    notBuilt: plan.built ? undefined : ['A GPG key for software is not built yet.', 'Here you can click through it.'],
    plan: {
      minutes: (soft ? 10 : spare ? 20 : 25) + (key.place === 'cards' ? 10 : 5),
      rows: rows(world, want, made),
      ready: `${ready.join('; ')}.`,
      who: plan.who,
      guide: { page: 'guide', slug: (goalOf('make-software')?.guide ?? '').replace(/^guides\//, ''), place: want.place },
      canStart: true,
    },
    ask: world.locked ? { kind: 'open', then: { do: 'start', want } } : undefined,
  };
}

function rows(world: World, want: Want, { roots, spare, soft, key }: Made): Preview['plan']['rows'] {
  const [a = '', b = ''] = roots;
  const touches = soft ? 'No touches' : `2 touches on ${a}`;
  const signing: Record<Place, { does: string; needs: string }> = {
    cloud: { does: `The cloud service makes ${key.name} itself. Your main key signs for it.`, needs: `You check the account and the workflow that may sign. ${touches}, 5 minutes.` },
    cards: { does: `Make ${key.name} on a new card. Your main key signs for it.`, needs: `You need one new card${soft ? '. About 3 touches' : `, and ${a}. About 5 touches`}, 5 minutes.` },
    file: { does: `ritueel makes ${key.name} in a locked file. Your main key signs for it.`, needs: `${soft ? 'No card and no touches' : touches}, 5 minutes.` },
  };
  return [
    { title: 'Prepare', does: `Name your project and give its release address.${world.locked ? '' : ' Choose one passphrase for ritueel.'}`, needs: 'No card yet.' },
    spare
      ? { title: 'Root cards', does: `Make the two main keys on ${a} and ${b}.`, needs: `You need ${a} and ${b} with their PINs. About 20 touches, 5 minutes.` }
      : mainRow(want.place, false),
    { title: 'Signing key', ...signing[key.place] },
    { title: 'Publish and use', does: 'Publish your keys: only this cannot be taken back. Then take your public key, and see what your release needs.', needs: 'You need your yes. 5 minutes.' },
    awayRow(want.place),
  ];
}

/* ---- the steps ---- */

function goal(world: World, want: Want): MadeGoal {
  const { roots, spare, soft, key, own, names } = namesOf(world, want);
  const signing = { key, own, way: 'software', main: soft ?? roots[0] ?? '', part: 2 } as const;
  let n = 0;
  const nth = () => (n += 1);
  const steps = listOf(want, names).steps.flatMap((from): MadeStep[] => {
    if (from.kind === 'name-project') {
      return [
        { step: { kind: 'project', part: 0, title: 'Name your project', needs: 'the name of the project and a release address' } },
        ...(world.locked ? [] : [{ step: { kind: 'passphrase', part: 0, title: 'Choose one passphrase', needs: 'paper and a pen' } } satisfies MadeStep]),
      ];
    }
    if (from.kind === 'adopt-root-card' && spare) return [];
    return from.group === 'signing' || from.kind === 'use-signing-key' ? signStep(from.kind, signing, nth) : stepsOf(from, nth, soft);
  });
  return {
    id: 'first-software',
    title: 'A GPG key for my software',
    way: 'software',
    place: want.place,
    parts: ['Prepare', soft ? 'Main key' : 'Root cards', 'Signing key', 'Publish and use', 'Put away'],
    steps: withYes(soft ? [...steps, PUT_STICKS_AWAY] : steps),
    at: 0,
    open: true,
    now: { phase: 'form' },
    finish: (w) => {
      const main = soft ? [soft.name] : roots;
      w.areas.places.software = { ...(w.areas.places.project ?? EXAMPLE), place: want.place, main, sign: [key], until: { main: LONG, sign: SHORT } };
      w.soft.push(...(soft ? main : []), ...(key.place === 'cards' ? [] : [key.name]));
      // New keys have new dates.
      w.calendar = false;
    },
  };
}

/* ---- places to jump to ---- */

type Is = (made: MadeStep) => boolean;
const isKind =
  (kind: string, which?: string): Is =>
  ({ step }) =>
    step.kind === kind && (which === undefined || (step.kind === 'make-key' && step.which === which) || (step.kind === 'touch' && step.run === which));

const GPG: Want = { way: 'gpg', place: 'cloud', days: 1, old: true, cloudSign: true };
const SOFTWARE: Want = { way: 'software', place: 'cards', days: 1, old: false, cloudSign: false };
const makes = (world: World, want: Want) => (want.way === 'gpg' ? gpgGoal : goal)(world, want);

/** The cards of the steps before `at` are known, and what the person typed is there. */
function doneBefore({ world }: Machine, made: MadeGoal, at: number, placed: boolean): void {
  world.locked = true;
  if (made.way === 'gpg') world.person = OLD_KEY;
  else {
    world.areas.places.project = EXAMPLE;
    made.yesName = () => EXAMPLE.name;
  }
  for (const { step } of made.steps.slice(0, at)) if (step.kind === 'new-card') learn(world, step.card, step.role, placed ? { placed: step.role === 'root' } : { plugged: true });
}
const upTo = (want: Want, is: Is) => (m: Machine) => {
  const made = makes(m.world, want);
  made.at = made.steps.findIndex(is);
  doneBefore(m, made, made.at, false);
  m.start(made);
};
const have =
  (...wants: Want[]) =>
  (m: Machine) => {
    for (const want of wants) {
      const made = makes(m.world, want);
      doneBefore(m, made, made.steps.length, true);
      made.finish(m.world);
    }
    m.world.calendar = true;
  };

/* ---- the part ---- */

const lookAt = (m: Machine) => m.show({ phase: 'form', account: mainAccount(m.world.areas.places.otherAccount) });

export const places: TryPart = {
  makes: { software: { preview, goal } },
  enter: {
    'cloud-account': ({ world }) => ({ phase: 'form', account: mainAccount(world.areas.places.otherAccount) }),
    'sign-account': ({ world }, { step }) => {
      const { way = 'software', place = 'cards' } = world.goal ?? {};
      return { phase: 'form', account: signAccount(way, step.kind !== 'sign-account' || step.own, place === 'cloud', world.areas.places.otherAccount) };
    },
    // Nobody has to do anything: the key is made or signs, and the goal goes on.
    'make-key': (m) => {
      m.later(2000, () => m.finishStep(1900));
      return { phase: 'work' };
    },
    'use-key': ({ world }, { step }) => {
      if (step.kind !== 'use-key') return { phase: 'form' };
      const { way = 'software' } = world.goal ?? {};
      const { project, otherAccount } = world.areas.places;
      const owner = way === 'gpg' ? (world.person ?? OLD_KEY) : (project ?? EXAMPLE);
      return { phase: 'form', use: useOf(step.key, signAccount(way, step.own, false, otherAccount), owner.name) };
    },
  },
  acts: {
    project: (m, { name, address }) => {
      const { goal } = m.world;
      if (!goal || m.current()?.step.kind !== 'project') return;
      m.world.areas.places.project = { name, address };
      goal.yesName = () => name;
      m.next();
    },
    'account-yes': (m) => {
      const kind = m.current()?.step.kind;
      if (kind === 'cloud-account' || kind === 'sign-account') m.next();
    },
    'account-other': (m) => {
      if (m.current()?.step.kind !== 'cloud-account') return;
      m.world.areas.places.otherAccount = !m.world.areas.places.otherAccount;
      lookAt(m);
    },
    'use-read': (m) => {
      if (m.current()?.step.kind === 'use-key') m.next();
    },
  },
  groups: (world) => {
    const { software } = world.areas.places;
    if (!software) return [];
    const { name, main, place, sign, until } = software;
    return [
      {
        way: 'software',
        name,
        state: 'Published.',
        about: `“${name}” is published. Its main key is valid until ${until.main}, its signing keys until ${until.sign}. Renew them every year, in about 10 minutes.`,
        tiles: [mainTile(world, main, place, until.main), ...sign.map((key) => signTile(key, 'software', until.sign))],
      },
    ];
  },
  holds: ({ areas }, card) => {
    const { software } = areas.places;
    if (!software) return [];
    const at = software.main.indexOf(card);
    if (at >= 0) return [`The ${at ? 'standby' : 'published'} main key of “${software.name}”.`];
    return software.sign.some((key) => key.place === 'cards' && key.name === card) ? [`A signing key for the releases of “${software.name}”.`] : [];
  },
  left: ({ areas, gpg, cards, calendar }) => {
    const { software } = areas.places;
    if (!software) return [];
    // Cards that also hold the GPG key of the person, and one calendar for all dates, are in the lines of the first area.
    const [one] = software.main;
    return [
      ...cards.filter((c) => software.main.includes(c.name) && !gpg?.main.includes(c.name) && !c.placed).map((c) => ({ kind: 'card-place', card: c.name, apartFrom: c.name === one ? undefined : one }) as const),
      ...(calendar || gpg ? [] : [{ kind: 'calendar', day: RENEW_BY } as const]),
    ];
  },
  jumps: [
    { id: 'cloud-account', title: 'GPG, main key in the cloud: check the account', set: upTo(GPG, isKind('cloud-account')) },
    { id: 'cloud-sign', title: 'GPG, signing key in the cloud: check its account', set: upTo(GPG, isKind('sign-account')) },
    { id: 'file-main', title: 'GPG, main key in a locked file: lock the old key', set: upTo({ ...GPG, place: 'file', cloudSign: false }, isKind('make-key', 'old')) },
    { id: 'software-bind', title: 'Software, root cards: the main key signs for sign-a', set: upTo(SOFTWARE, isKind('touch', 'bind-key')) },
    { id: 'software-card', title: 'Software, signing card: make its key', set: upTo({ ...SOFTWARE, signPlace: 'cards' }, isKind('touch', 'sign-key')) },
    { id: 'software-use', title: 'Software: what your release needs', set: upTo(SOFTWARE, isKind('use-key')) },
    { id: 'cloud-made', title: 'Your keys: GPG key and a signing key in the cloud', set: have(GPG) },
    { id: 'file-made', title: 'Your keys: GPG key in a locked file', set: have({ ...GPG, place: 'file', cloudSign: false }) },
    { id: 'software-made', title: 'Your keys: a GPG key for software', set: have(SOFTWARE) },
    { id: 'both-made', title: 'Your keys: GPG key and software key on the same cards', set: have({ ...GPG, place: 'cards', cloudSign: false }, { ...SOFTWARE, signPlace: 'cards' }) },
  ],
};
