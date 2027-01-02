// The made-up world of "Try it": some cards, the keys on them, and one goal at a time. It lives in memory. A reload starts it
// again, and nothing of it is stored. Every name and every date here is made up.
import type { Ask, Colour, Form, Now, OldKey, PinWanted, Place, Shape, Step, Thing, View, Way } from '../engine/types';
import type { MadeLine } from './lines';
import type { AreaWorlds } from './parts';
import type { Choosing } from './parts/choose';

export const TODAY = '29 Dec 2026';
/** A main key is valid for three years, the keys below it for 13 months, and the yearly renewal comes before that. */
export const LONG = '29 Dec 2029';
export const SHORT = '29 Jan 2028';
export const RENEW_BY = '29 Nov 2027';

export const OLD_KEY: OldKey = {
  name: 'Person Example',
  address: 'person@example.org',
  fingerprint: '4F2A 77C0 18D5 A06E 92B1 5C38 E7D4 20FA 3B6E 91C3',
  made: '12 March 2019',
};

const COLOURS: Record<string, Colour> = {
  'root-a': 'blue',
  'root-b': 'gold',
  'root-c': 'olive',
  'root-d': 'plum',
  'day-a': 'rose',
  'day-b': 'teal',
  'day-c': 'slate',
  'day-d': 'blue',
  'cloud-a': 'olive',
  'cloud-b': 'teal',
  'file-a': 'plum',
  'file-b': 'slate',
  'sign-a': 'slate',
  'sign-b': 'teal',
  'sign-c': 'rose',
  'sign-d': 'slate',
};
export const colourOf = (name: string): Colour => COLOURS[name] ?? 'slate';

export interface MadeCard {
  id: string;
  /** Empty while ritueel does not know the card. */
  name: string;
  role: Thing['role'];
  plugged: boolean;
  /** A root card is in its place, away from the other one. */
  placed: boolean;
  /** Wrong tries that are left for its PIN. */
  tries: number;
  /** The card is not in the hands of the person any more. It cannot be plugged in, and its name is not given again. */
  lost?: boolean;
  /** The made-up number, firmware and form of the card, as a plugged card says them. */
  number: string;
  firmware: string;
  form: Form;
  shape: Shape;
  /** How the card looks, as the person said it. */
  look?: string;
  note?: string;
}

export interface MadeStep {
  step: Step;
  /** A step with touches: its list. The card that blinks for each touch follows from it (lines.ts). */
  lines?: MadeLine[];
  /** The step also needs the old GPG key. After a stop its passphrase is asked again. */
  oldKey?: boolean;
  /** A step with touches that asks more than PINs, for example the yes that ends a key. */
  asks?: (pins: PinWanted[]) => Ask;
  /** What the step changes at once, because it cannot be taken back. */
  done?: (world: World) => void;
}

export interface MadeGoal {
  id: string;
  title: string;
  way: Way;
  place: Place;
  parts: string[];
  steps: MadeStep[];
  at: number;
  open: boolean;
  stopped?: string;
  now: Now;
  /** The name that the yes to this plan asks for. Without it, the name of the person. */
  yesName?: (world: World) => string;
  /** The same goal for a person who has no old key, where the step that opens it offers that. */
  without?: () => MadeGoal;
  /** What the world is like after the last step. */
  finish: (world: World) => void;
  /** The thing that the goal is about, which stands after its title. */
  about?: string;
  /** A practice run: its pages offer to stop practising. */
  practising?: boolean;
  /** The owners whose keys the goal touches. Without them it counts for everybody. */
  owners?: string[];
}

/** A signing key. On a card it has the name of the card. */
export interface SignKey {
  name: string;
  place: Place;
}

export interface World {
  cards: MadeCard[];
  /** The names of the keys that live in no card, such as cloud-a, file-a and sign-a. A name is never used twice. */
  soft: string[];
  /** The person who made the keys. */
  person?: { name: string; address: string };
  /** Whether there is a passphrase that opens what ritueel keeps. */
  locked: boolean;
  places: [string, string];
  /**
   * A person's GPG key: the published card first, then the standby. `place` is where the main key lives: without it on two
   * cards, else `main` is the one name of a cloud key or a file.
   */
  gpg?: { main: string[]; days: string[]; place?: Place; sign?: SignKey[] };
  /** The dates of the renewals are in the calendar. */
  calendar: boolean;
  /** The day-to-day card that the person left for later: how this computer uses it. */
  toUse?: string;
  /** The day-to-day card whose public key and commands were saved as files. */
  useSaved?: string;
  /** What was done last, until the next goal starts. */
  just?: View['just'];
  goal?: MadeGoal;
  /** Stopped goals that wait while another owner's goal is the one of now. The last one comes back first. */
  waiting: MadeGoal[];
  /** A folder or a file is being chosen. */
  choosing?: Choosing;
  /** The made-up USB stick SAFE-1 is pulled out. */
  stickOut?: boolean;
  /** What each area keeps for itself. */
  areas: AreaWorlds;
}

/**
 * Whether a goal for these owners can start: nothing is open, and no stopped plan is of one of them. A goal that names no
 * owner counts for everybody.
 */
export function mayStart(world: World, owners: string[] | undefined): boolean {
  if (world.goal?.open) return false;
  const stopped = [...world.waiting, ...(world.goal ? [world.goal] : [])];
  return stopped.every((g) => !!g.owners && !!owners && !g.owners.some((owner) => owners.includes(owner)));
}

/** Sets the stopped goal of now aside, before another owner's goal starts. */
export function park(world: World): void {
  if (world.goal) world.waiting.push(world.goal);
  world.goal = undefined;
}

/** The forms of the made-up cards, one after the other. */
const FORMS: Form[] = ['c', 'a', 'c', 'c-nano', 'a', 'a-nano'];
/** Their shapes: the third one is a 5C, which has no round contact. */
const SHAPES: Shape[] = ['full', 'full', '5c', 'nano', 'full', 'nano'];

let count = 0;
export function newCard(): MadeCard {
  count += 1;
  const number = String((count * 1373 + 2000) % 10000).padStart(4, '0');
  return { id: `card-${count}`, name: '', role: 'new', plugged: false, placed: false, tries: 3, number, firmware: '5.7.4', form: FORMS[(count - 1) % FORMS.length] ?? 'c', shape: SHAPES[(count - 1) % SHAPES.length] ?? 'full' };
}

/** A root card has one PIN for all root keys on it. A day-to-day card has a GPG PIN, which can be longer. */
export const pinOf = (name: string, role: MadeCard['role'], tries: number): PinWanted =>
  role === 'root' ? { card: name, which: 'root-card', shortest: 6, longest: 8, triesLeft: tries } : { card: name, which: 'gpg', shortest: 6, longest: 127, triesLeft: tries };

/** Gives a new card its name: ritueel knows it now. */
export function learn(world: World, name: string, role: Thing['role'], more: Partial<MadeCard> = {}): MadeCard {
  let card = world.cards.find((c) => !c.name);
  if (!card) {
    card = newCard();
    world.cards.push(card);
  }
  return Object.assign(card, { name, role, tries: 3 }, more);
}

/** The next free names, such as day-b when there is a day-a. */
export function freeNames(world: World, kind: 'root' | 'day' | 'sign' | 'cloud' | 'file', n: number): string[] {
  const free = [...'abcdefgh'].map((letter) => `${kind}-${letter}`).filter((name) => !world.soft.includes(name) && !world.cards.some((c) => c.name === name));
  return free.slice(0, n);
}
