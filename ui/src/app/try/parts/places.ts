// The made-up engine of the area "places": the GPG key for software, and the steps with a key in the cloud or in a locked
// file. The first own GPG key uses the same steps (parts/first.ts). Which step comes when, which cards a step needs, what to
// have ready and what is not built come from the lists of the program. The accounts, the touches and the minutes are made up.
import { signPlaceOf, twoAccounts, type Keyring } from '../../engine/places';
import type { Place, Preview, Want } from '../../engine/types';
import { goalOf, planOf, type ListPlan, type Names } from '../../lists/catalogue';
import type { Machine, TryPart } from '../part';
import { freeNames, learn, OLD_KEY, type MadeGoal, type MadeStep, type SignKey, type World } from '../world';
import { signingKeySteps, workflowLeft } from './aws';
import { fingerprint } from './changesKeys';
import { askPlaces, awayRow, FILE_RISK, goal as gpgGoal, mainRow, PUT_STICKS_AWAY, stepsOf, withNames, withYes } from './first';
import { mainAccount, signAccount, signStep, slug, thingAt, useOf, type SoftMain } from './soft';

interface Project {
  name: string;
  address: string;
}
interface PlacesWorld {
  /** The project of the goal of now, or of the key that was made. */
  project?: Project;
  /** The person chose the second account for the main key. */
  otherAccount: boolean;
  /** Where the person saves the keyring file. */
  savedIn?: string;
  /** The GPG key for software. `main` is the published card and the standby, or the one name of a cloud key or a file. */
  software?: Project & { place: Place; main: string[]; sign: SignKey[] };
}
export const freshPlaces = (): PlacesWorld => ({ otherAccount: false });

const EXAMPLE: Project = { name: 'Example Tool', address: 'releases@example.org' };

/* ---- what you will have, and what we will do ---- */

interface Made {
  /** Two new cards: a software key does not go onto root cards that hold other keys. */
  roots: string[];
  soft?: SoftMain;
  key: SignKey;
  own: boolean;
  names: Names;
}

function namesOf(world: World, want: Want): Made {
  const roots = want.place !== 'cards' ? [] : freeNames(world, 'root', 2);
  const soft = want.place === 'cards' ? undefined : { place: want.place, name: freeNames(world, want.place, 1)[0] ?? '' };
  const key = { name: freeNames(world, 'sign', 1)[0] ?? '', place: signPlaceOf(want) };
  const own = want.place !== 'cloud' || twoAccounts(want);
  return { roots, soft, key, own, names:{ ...Object.fromEntries(roots.map((n, i) => [`{root-${i + 1}}`, n])), '{sign-1}': key.name } };
}

function listOf(want: Want, names: Names): ListPlan {
  const plan = planOf({ goal: 'make-software', key: 'software', place: want.place, below: signPlaceOf(want), oldKey: false, dailyCards: 0 }, names);
  if (!plan) throw new Error('the lists have no plan for this software key');
  return plan;
}

function haveOf(plan: ListPlan, { roots, soft, key }: Made): Preview['have'] {
  const [a = '', b = ''] = roots;
  return plan.result.flatMap(({ kind, title, text }) => {
    const says = `${title}. ${text}`;
    switch (kind) {
      case 'published-card':
        return [{ thing: thingAt(a, 'cards', 'root'), text: says }];
      case 'standby-card':
        return [{ thing: thingAt(b, 'cards', 'root'), text: says }];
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
  const { soft, key, own } = made;
  const plan = listOf(want, made.names);
  const twoClouds = want.place === 'cloud' && key.place === 'cloud';
  const ready = [...plan.ready, ...(twoClouds && own ? ['the sign-in to the cloud account of your releases'] : [])];
  const fresh = (soft ? 0 : 2) + (key.place === 'cards' ? 1 : 0);
  return {
    have: haveOf(plan, made),
    cards: { now: fresh, advised: fresh ? fresh + 2 : undefined },
    also: 'Your main key always needs you. If a signing key is stolen, your main key ends it and signs for a new one.',
    risk:
      want.place === 'file' ? FILE_RISK : twoClouds && !own ? 'ritueel recommends two accounts: who administers one account can change the permissions of both keys.' : undefined,
    notBuilt: plan.built ? undefined : [plan.why, 'Here you can click through it.'],
    plan: {
      minutes: (soft ? 10 : 25) + (key.place === 'cards' ? 10 : 5),
      rows: rows(world, want, made),
      ready: `${ready.join('; ')}.`,
      who: plan.who,
      guide: { page: 'guide', slug: (goalOf('make-software')?.guide ?? '').replace(/^guides\//, ''), place: want.place },
      canStart: true,
    },
    ask: world.locked ? { kind: 'open', then: { do: 'start', want } } : undefined,
  };
}

function rows(world: World, want: Want, { roots, soft, key }: Made): Preview['plan']['rows'] {
  const [a = ''] = roots;
  const touches = soft ? 'No touches' : `2 touches on ${a}`;
  const signing: Record<Place, { does: string; needs: string }> = {
    cloud: { does: `The cloud service makes ${key.name} itself. Your main key signs for it.`, needs: `You check the account and the workflow that may sign. ${touches}, 5 minutes.` },
    cards: { does: `Make ${key.name} on a new card. Your main key signs for it.`, needs: `You need one new card${soft ? '. About 3 touches' : `, and ${a}. About 5 touches`}, 5 minutes.` },
    file: { does: `ritueel makes ${key.name} in a locked file. Your main key signs for it.`, needs: `${soft ? 'No card and no touches' : touches}, 5 minutes.` },
  };
  return [
    { title: 'Prepare', does: `Name your project and give its release address.${world.locked ? '' : ' Choose one passphrase for ritueel.'}`, needs: 'No card yet.' },
    mainRow(want.place, false),
    { title: 'Signing key', ...signing[key.place] },
    want.place === 'cards'
      ? { title: 'Keyring file', does: 'Save the file that checks your releases, and see what your release needs.', needs: 'You publish the file yourself. 5 minutes.' }
      : { title: 'Publish and use', does: 'Publish your keys: only this cannot be taken back. Then take your public key, and see what your release needs.', needs: 'You need your yes. 5 minutes.' },
    awayRow(want.place),
  ];
}

/* ---- the steps ---- */

function goal(world: World, want: Want): MadeGoal {
  const { roots, soft, key, own, names } = namesOf(world, want);
  const signing = { key, own, way: 'software', main: soft ?? roots[0] ?? '', part: 2 } as const;
  let n = 0;
  const nth = () => (n += 1);
  const cards = want.place === 'cards';
  // The list of a goal that is built names the commands, and the other one the screens. What they differ in is put in here.
  const first: MadeStep[] = [
    { step: { kind: 'project', part: 0, title: 'Name your project', needs: 'the name of the project and a release address' } },
    ...(world.locked ? [] : [{ step: { kind: 'passphrase', part: 0, title: 'Choose one passphrase', needs: 'paper and a pen' } } satisfies MadeStep]),
  ];
  // A signing key in AWS KMS under two root cards, which the program builds: its own three steps, the same as
  // "Add a signing key".
  const inAws = cards && key.place === 'cloud';
  const listed = listOf(want, names).steps.flatMap((from): MadeStep[] => {
    // The card of the signing key is made ready in the step that makes its key.
    if (from.kind === 'set-up-daily-card') return [];
    if (inAws && from.group === 'signing') {
      const name = () => world.areas.places.project?.name ?? EXAMPLE.name;
      return from.kind === 'check-cloud-account' ? signingKeySteps(2, roots[0] ?? '', thingAt(key.name, 'cloud', 'sign'), name) : [];
    }
    // With the main keys on cards ritueel publishes nothing of them: it saves the keyring file, and the person publishes it.
    if (cards && (from.kind === 'publish' || from.kind === 'use-signing-key')) return [];
    if (cards && from.kind === 'store-cards') {
      const keyring: MadeStep = { step: { kind: 'keyring', part: 3, title: 'Save the file that checks your releases', needs: 'a place for a file' } };
      return [keyring, ...signStep('use-signing-key', signing, nth), ...stepsOf(from, nth, soft)];
    }
    return from.group === 'signing' || from.kind === 'use-signing-key' ? signStep(from.kind, signing, nth) : stepsOf(from, nth, soft);
  });
  const steps = [...first, ...listed];
  const main = soft ? [soft.name] : roots;
  return {
    id: 'first-software',
    title: 'A GPG key for my software',
    way: 'software',
    place: want.place,
    parts: ['Prepare', soft ? 'Main key' : 'Root cards', 'Signing key', soft ? 'Publish and use' : 'Keyring file', 'Put away'],
    steps: askPlaces(withYes(withNames(soft ? [...steps, PUT_STICKS_AWAY] : steps, roots, { id: 'me/software-main', names: [...main, key.name] }))),
    at: 0,
    open: true,
    now: { phase: 'form' },
    finish: (w) => {
      w.areas.places.software = { ...(w.areas.places.project ?? EXAMPLE), place: want.place, main, sign: [key] };
      w.soft.push(...(soft ? main : []), ...(key.place === 'cards' ? [] : [key.name]));
      w.just = { made: 'software' };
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
    m.world.just = undefined;
  };

/* ---- the part ---- */

const atKeyring = (m: Machine) => m.current()?.step.kind === 'keyring' && m.world.goal?.now.phase === 'form';

/** The keyring file of the project, and the fingerprints of its two main keys. */
function keyringOf(world: World): Keyring {
  const { project = EXAMPLE, savedIn = 'Folder Documents' } = world.areas.places;
  const card = (step: MadeStep['step']) => (step.kind === 'new-card' && step.role === 'root' ? [step.card] : []);
  const fresh = world.goal?.steps.flatMap((s) => card(s.step)) ?? [];
  // A goal on keys that are there makes no root card.
  const roots = fresh.length ? fresh : (world.areas.places.software?.main ?? []);
  return {
    project: project.name,
    address: project.address,
    savedIn,
    file: `${slug(project.name)}-keyring.gpg`,
    prints: roots.map((name) => ({ name, text: fingerprint(`${project.name} ${name}`) })),
  };
}

const lookAt = (m: Machine) => m.show({ phase: 'form', account: mainAccount(m.world.areas.places.otherAccount) });

export const places: TryPart = {
  makes: { software: { preview, goal } },
  left: (world) => {
    const made = world.areas.places.software;
    return world.just?.made === 'software' && made?.place === 'cards' && made.sign.some((k) => k.place === 'cloud') ? [workflowLeft(made.sign[0]?.name ?? '')] : [];
  },
  enter: {
    'cloud-account': ({ world }) => ({ phase: 'form', account: mainAccount(world.areas.places.otherAccount) }),
    'sign-account': ({ world }, { step }) => {
      const { way = 'software', place = 'cards' } = world.goal ?? {};
      return { phase: 'form', account: signAccount(way, step.kind !== 'sign-account' || step.own, place === 'cloud', world.areas.places.otherAccount) };
    },
    // Nobody has to do anything: the key is made or signs, and the goal goes on. Only an old key that is locked in the file
    // has to be opened again after a stop.
    'make-key': (m, made) => {
      if (made.oldKey && !m.oldKeyIsOpen()) return { phase: 'form', ask: { kind: 'begin', pins: [], oldKey: true } };
      m.later(2000, () => m.finishStep(1900));
      return { phase: 'work' };
    },
    keyring: ({ world }) => ({ phase: 'form', keyring: keyringOf(world) }),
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
    'keyring-place': (m) => {
      if (!atKeyring(m)) return;
      m.choose({
        kind: 'keyring-place',
        then: (now, { label }) => {
          now.world.areas.places.savedIn = label;
          now.show({ phase: 'form', keyring: keyringOf(now.world) });
        },
      });
    },
    'keyring-save': (m) => {
      if (atKeyring(m)) m.show({ phase: 'done', keyring: keyringOf(m.world) });
    },
  },
  jumps: [
    { id: 'cloud-account', title: 'GPG, main key in the cloud: check the account', set: upTo(GPG, isKind('cloud-account')) },
    { id: 'cloud-sign', title: 'GPG, signing key in the cloud: check its account', set: upTo(GPG, isKind('sign-account')) },
    { id: 'file-main', title: 'GPG, main key in a locked file: lock the old key', set: upTo({ ...GPG, place: 'file', cloudSign: false }, isKind('make-key', 'old')) },
    { id: 'software-bind', title: 'Software, signing key in AWS KMS: the yes and one touch', set: upTo(SOFTWARE, isKind('touch', 'cloud-key')) },
    { id: 'software-card', title: 'Software, signing card: make its key', set: upTo({ ...SOFTWARE, signPlace: 'cards' }, isKind('touch', 'sign-key')) },
    { id: 'software-use', title: 'Software: what your release needs', set: upTo(SOFTWARE, isKind('use-key')) },
    { id: 'cloud-made', title: 'Your keys: GPG key and a signing key in the cloud', set: have(GPG) },
    { id: 'file-made', title: 'Your keys: GPG key in a locked file', set: have({ ...GPG, place: 'file', cloudSign: false }) },
    { id: 'software-made', title: 'Your keys: a GPG key for software', set: have(SOFTWARE) },
    { id: 'both-made', title: 'Your keys: GPG key and a software key',set: have({ ...GPG, place: 'cards', cloudSign: false }, { ...SOFTWARE, signPlace: 'cards' }) },
  ],
};
