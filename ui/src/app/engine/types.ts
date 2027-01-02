// The border between the screens and ritueel. The screens know this file and nothing behind it: "Try it" puts an engine
// with made-up cards here (src/app/try/), and the page of the program one that asks the program (src/app/program/). There the
// same types are the JSON of the messages, and program/form.ts looks at each member of a View and of a plan.
//
//  - The engine gives one View: facts, and the words that the program keeps in its lists (the titles of steps, the plan).
//    The screens write the sentences around the facts. A View never changes; a change makes a new one.
//  - The screens send an Act: what the person chose. An Act never carries a PIN, a passphrase or a yes.
//  - What ritueel asks (an Ask) is drawn by the Question that the entry of the page gives to the app. In the program that is
//    a page of its own, outside this code. So no screen can see a secret.
//
// Each area of the app has its own file for its steps, acts and lines of "left to do", and this file joins them.
import type { AwsAct, AwsLeft, AwsNow, AwsSigning, AwsStep, AwsTouchRun } from './aws';
import type { BlinkView, CardAct, CardPage } from './cards';
import type { ChangesAct,ChangesAsk, ChangesLeft, ChangesPreview, ChangesRun, ChangesStep, ChangesView, ChangesWant } from './changes';
import type { ChooseAct, ChooseView } from './choose';
import type { FirstAct, FirstLeft, FirstRun, FirstStep } from './first';
import type { TouchLine } from './lines';
import type { CloudAccount, Keyring as KeyringFile, KeyUse, PlacesAct, PlacesAsk, PlacesLeft, PlacesRun, PlacesStep } from './places';
import type { PublishAct, PublishAsk, PublishFacts, PublishLeft, PublishRun, PublishStep } from './publish';
import type { RootAct, RootAsk, RootLeft,RootNow, RootRun, RootStep } from './root';

/** What a key is for: a person's own GPG key, a certificate root, a GPG key for software. */
export type Way = 'gpg' | 'root' | 'software';
/** Where a key lives. */
export type Place = 'cards' | 'cloud' | 'file';
export type Colour = 'blue' | 'gold' | 'rose' | 'teal' | 'slate' | 'olive' | 'plum';

/**
 * A PIN that a question wants. The engine says which PIN of which card, and what that card takes: a screen holds no such
 * number. A root card has one PIN for all root keys on it. A day-to-day card has a GPG PIN, which is not its PIN for websites.
 */
export interface PinWanted {
  card: string;
  which: 'root-card' | 'gpg';
  /** The shortest and the longest PIN that the card takes, in characters. */
  shortest: number;
  longest: number;
  /** How many wrong tries the card still allows. */
  triesLeft: number;
}

/**
 * Something that holds a key and can be drawn: a card, a key in the cloud, a locked file, an old key that was brought along,
 * the certificate of a key that ritueel does not hold. A "document" holds no key: it is a file that the person gives out,
 * such as a root certificate.
 */
export interface Thing {
  name: string;
  kind: 'card' | 'cloud' | 'file' | 'old' | 'certificate' | 'document';
  role: 'root' | 'day' | 'sign' | 'old' | 'new';
  colour?: Colour;
  /** A card that was lost or stolen. It is drawn as one. */
  lost?: boolean;
  /** A document that nobody signed yet, such as a request. It is drawn without a seal. */
  unsigned?: boolean;
}

/**
 * A card. One that ritueel does not know yet has no name and the role "new". While a step asks for a new card, the engine
 * lists one that is not plugged in, so that there is something to draw.
 */
export interface Card extends Thing {
  kind: 'card';
  id: string;
  plugged: boolean;
  /** One line for each key that the card holds, for example "Your published main key". */
  holds: string[];
  /** The state of the card in one line, for example "Up to date.", and whether that is good. */
  state: string;
  good: boolean;
  /**
   * For a day-to-day card with keys: what the page "Use it on this computer" needs. `address` is the mail address in the
   * key, `file` the name of the public key file, and `saved` the files that ritueel wrote for it, in a folder by the name that the person knows.
   */
  use?: { address: string; file: string; saved?: { folder: string; files: string[] } };
  /**
   * What tells a plugged card from another one: the last digits of its number, its firmware and its size and plug. Only a
   * plugged card has them, and they stand in no error, no plan and no file.
   */
  number?: string;
  firmware?: string;
  form?: Form;
  /** How the card is drawn and touched. Not there when that is not known. */
  shape?: Shape;
  /** How the card looks, as the person said it: the name of its cover, and their own words. */
  look?: string;
  note?: string;
}

export type Shape = 'full' | '5c' | 'nano' | 'bio';

export type Form = 'a' | 'a-nano' | 'c' | 'c-nano' | 'c-lightning' | 'a-bio' | 'c-bio';

/**
 * One box of the list of new cards. `inUse`: the card has this name already. `why`: it cannot be picked, and why. `reading`:
 * ritueel does not know yet which card it is. `back`: it was just put back.
 */
export interface PickCard {
  id: string;
  inUse?: string;
  why?: string;
  reading?: boolean;
  back?: boolean;
}

/** One key, as "Your keys" shows it: a picture with its name and one line. */
export interface KeyTile {
  id: string;
  title: string;
  /** True when the title is the name of a card, a file or a cloud key. */
  named: boolean;
  text: string;
  things: Thing[];
}

/** The keys of one kind that one owner has. */
export interface KeyGroup {
  way: Way;
  /** The name of the root or of the project. Empty for a person's GPG key. */
  name: string;
  /** One or two words, for example "Published." */
  state: string;
  /** Until when the keys are valid, and what the person does with them every year. */
  about: string;
  tiles: KeyTile[];
  /** True for a certificate root that cannot sign for a service yet. */
  noSign?: boolean;
}

/** A person or an organisation. */
export interface Owner {
  id: string;
  name: string;
  groups: KeyGroup[];
}

/** What the person wants to have. The answers on "This is what you will have", and nothing else. */
export interface Want {
  way: Way;
  place: Place;
  /** How many day-to-day cards. */
  days: number;
  /** Whether an old GPG key signs for the new one. */
  old: boolean;
  /** The person said whether they have an old key. Without it the question stands with no answer set. */
  oldSaid?: boolean;
  /** Whether a person also wants a signing key in the cloud. */
  cloudSign: boolean;
  /** For software: where the signing key lives. */
  signPlace?: Place;
  /** For software with both keys in the cloud: the signing key is in the account of the main key. */
  sharedAccount?: boolean;
  /** Two new root cards, although there are two that could take the new key too. */
  newCards?: boolean;
}

/** What comes out of a Want: the result and the plan, in the words of the lists of the program. */
export interface Preview {
  have: { thing: Thing; text: string }[];
  /** One or two sentences under the result. */
  also: string;
  /** The risk of the chosen place, said once, here. */
  risk?: string;
  /** What of this does not work yet, in whole sentences. */
  notBuilt?: string[];
  /** The two root cards of another key of the person, which a certificate root can be put on. */
  pair?: string[];
  plan: Plan;
  /** For a goal that makes keys: how many new cards it takes now, and how many we advise to have, with spares. */
  cards?: { now: number; advised?: number };
  /** Set when a question comes before the start: the passphrase that opens what ritueel keeps. */
  ask?: Ask;
}

export interface Plan {
  minutes: number;
  rows: { title: string; does: string; needs: string }[];
  /** "Have ready". */
  ready: string;
  /** "Who must do something". */
  who?: string;
  guide?: LinkName;
  /** False when the goal can be read and not be started. `why` says it in one sentence. */
  canStart: boolean;
  why?: string;
}

/** A page outside the app, by its name. The program holds the addresses. */
export type LinkName =
  | { page: 'guide'; slug: string; place?: Place }
  /** A page of "Understand". */
  | { page: 'learn'; slug: string }
  | { page: 'help'; code: string }
  /** The settings of GitHub: the list of keys, a new GPG key, a new login key. */
  | { page: 'github'; kind: 'keys' | 'gpg' | 'ssh' }
  /** The maker's shop, which sells the covers of cards. ritueel is not connected with it. */
  | { page: 'shop'; kind: 'full' | '5c' }
  /** "Try it" on the website, for a person without cards. */
  | { page: 'try' }
  /** What a card must be able to do, and how to ask for another one. */
  | { page: 'another-card' };

/** What practising left on this computer and on its cards. */
export interface PracticeView {
  folders: string[];
  cards: string[];
}

/** What every step has: the part of the plan that it belongs to, its title and what the person needs for it. */
export interface StepBase {
  part: number;
  title: string;
  needs: string;
}

export type Step = FirstStep | PublishStep | ChangesStep | RootStep | PlacesStep | AwsStep;
export type StepKind = Step['kind'];
/** The steps with touches: what is made or signed in them. */
export type Run = FirstRun | PublishRun | ChangesRun | RootRun | PlacesRun | AwsTouchRun;

/**
 * How far the step of now is.
 *  - form: the person fills in or reads something.
 *  - plug, pin, touch: a new card is awaited, gets its PIN, waits for its touch.
 *  - cards, ready, run: known cards are awaited, are there, are being touched.
 *  - work: ritueel does something by itself.
 *  - missed: the step stopped and can be started again. - done: the step is finished; the engine goes on by itself.
 */
export type Phase = 'form' | 'plug' | 'pick' | 'look' | 'pin' | 'touch' | 'cards' | 'ready' | 'run' | 'work' | 'missed' | 'done';

/** The state of the step of now. */
export interface Now {
  phase: Phase;
  /** What ritueel asks before it goes on. */
  ask?: Ask;
  /** Names of cards that the step needs and does not see. */
  missing?: string[];
  /** Names of cards that must be unplugged first. A new card has an empty name. */
  extra?: string[];
  /** Names of known cards that are plugged in and not needed. */
  wrong?: string[];
  /** The new card of this step: its id. */
  fresh?: string;
  /** How many new cards are plugged in at once. */
  freshSeen?: number;
  /** The list of the new cards, when the person picks one. */
  pick?: PickCard[];
  /** A card of the list was taken out. */
  gone?: boolean;
  /** The card of this step was picked in the list, so the person can go back to it. */
  chose?: boolean;
  /** The card that blinks, and until when it waits (milliseconds since 1970). */
  waits?: { id: string; name: string; until: number };
  /** How many touches are done, or were done before the step stopped. */
  touched?: number;
  /** A step with touches: what each touch confirms, in the order of the touches. */
  lines?: TouchLine[];
  /**
   * Why the step stopped, or why a card is asked for again. "stopped": the person stopped in the middle of the touches, or the
   * program was closed there.
   */
  stop?: { why: 'late' | 'stopped' | 'signed-out' } | { why: 'unplugged' | 'locked'; card: string };
  /** The old key: where it is taken from, what GPG has, the file, and the key that was opened. `none`: the person can say that they have no key yet. */
  oldKey?: { from: 'gpg' | 'file'; inGpg: OldKey; file?: string; noFile?: boolean; opened?: OldKey; none?: boolean };
  /** The two places where ritueel saves files. */
  places?: string[];
  /** What the pages of a certificate root show. */
  root?: RootNow;
  /** The sessions of AWS that the step "Sign in to AWS" found. */
  cloud?: AwsNow;
  /** The page of the signing key in AWS KMS. */
  signing?: AwsSigning;
  /** The cloud account that the person looks at. */
  account?: CloudAccount;
  /** What a workflow needs to use a signing key. */
  use?: KeyUse;
  /** The keyring file of a project. */
  keyring?: KeyringFile;
}

export interface OldKey {
  name: string;
  address: string;
  fingerprint: string;
  made: string;
}

/** A goal that is started and not finished. There is one at most. */
export interface Goal {
  id: string;
  title: string;
  way: Way;
  place: Place;
  parts: string[];
  steps: Step[];
  /** The step of now, counted from 0. */
  at: number;
  /** True while the steps are on the screen. */
  open: boolean;
  /** The day on which the person stopped. */
  stopped?: string;
  /** While the plan is stopped: what is true of it when it is ended. */
  end?: { stays: string[]; later?: string };
  /** True for a goal that is practised: the page offers to stop practising. */
  practising?: boolean;
  now: Now;
  /** The thing that the goal is about, such as "day-a". It stands after the title, above every page of the goal. */
  about?: string;
  /**
   * The ids of the owners whose plans are stopped, when the others can start a goal meanwhile. Without them, a stopped goal
   * lets nobody start another.
   */
  owners?: string[];
  /** The title of another stopped plan that comes back when this one is finished or ended. */
  behind?: string;
}

/** A goal of the list "What do you want to do?": the program's own list of goals (internal/guide), and nothing else. */
export interface MenuGoal {
  id: string;
  title: string;
  summary: string;
  /** The kinds of key that the goal is about. */
  ways: Way[];
  /** False when this app cannot lead it. The page says so. */
  built: boolean;
}

/** One line of "Left to do". */
export type Left = FirstLeft | PublishLeft | ChangesLeft | RootLeft | PlacesLeft | AwsLeft;
export type LeftKind = Left['kind'];

/** How an unlock of a root card stands: it asks, it is at work, or it ended. Each end has its page. */
export type UnlockEnd =
  | 'asks'
  | 'working'
  | 'done'
  | 'one-try'
  | 'not-locked'
  | 'puk-low'
  | 'puk-locked'
  | 'other-keys'
  | 'keys-differ'
  | 'passphrase'
  | 'wrong-puk'
  | 'unknown'
  | 'unchecked'
  | 'failed';

export interface Unlock {
  card: string;
  end: UnlockEnd;
  /** The sentence of an end that has no page of its own. */
  why?: string;
  lines: TouchLine[];
  /** The questions, where the app asks them itself: "Try it". The program asks on a page of its own. */
  ask?: Ask;
}

/** Everything that the screens draw. */
export interface View {
  owners: Owner[];
  cards: Card[];
  left: Left[];
  goal?: Goal;
  /** What was done last, until the next goal starts: a first key of this kind was made, the calendar file was saved. */
  just?: { made?: Way; calendar?: boolean; ended?: { title: string; steps: Step[]; notes: string[] }; unlock?: Unlock };
  /** The list of goals, while no goal is open. */
  goals?: MenuGoal[];
  /** The facts for the sheets of keys and cards, and for "Files and settings". */
  changes?: ChangesView;
  /** The facts of the Publish page: of the step of now, or of every GPG key while no goal is started. */
  publish?: PublishFacts[];
  /** A folder or a file is being chosen. That page stands in front of everything else. */
  choose?: ChooseView;
  /** What "Practise with test cards" left. */
  practice?: PracticeView;
  /** The page of one card, after it was opened. */
  cardPage?: CardPage;
  /** The cards that blink for a touch, or that blinked last. */
  blink?: BlinkView;
  /** No card of "Your cards" can blink now: a plan runs, or the person practises. */
  noBlink?: boolean;
}

/** What ritueel asks of the person: a secret, or a yes. */
export type Ask =
  /** The passphrase that opens what ritueel keeps. After it ritueel does `then`. */
  | { kind: 'open'; then: Act }
  | { kind: 'new-passphrase'; shortest: number }
  | { kind: 'old-key' }
  /** The PIN that a new card gets. */
  | { kind: 'new-pin'; pin: PinWanted }
  /** Before a step with touches. Without a PIN and a passphrase it is only the button that begins. */
  | { kind: 'begin'; pins: PinWanted[]; oldKey: boolean }
  /** The yes to a plan that signs: the person types `name`. */
  | { kind: 'yes'; name: string }
  /** The unlock of a locked root card: the passphrase of its locked file, the new PIN twice and the name of the card. */
  | { kind: 'unlock'; card: string; pin: PinWanted }
  | PublishAsk
  | ChangesAsk
  | RootAsk
  | PlacesAsk;

/** What is wrong with one field of an answer. An answer that is refused for its form spends no try. */
export interface Problem {
  field: string;
  why: 'empty' | 'short' | 'long' | 'signs' | 'not-same' | 'wrong' | 'locked' | 'other-name';
  /** Tries that are left after a wrong PIN. */
  left?: number;
}

/** What the person chose. */
export type Act =
  | { do: 'start'; want: Want }
  | { do: 'stop' }
  | { do: 'continue' }
  /** End the stopped goal: ritueel closes what it had open and forgets the plan. What was made stays. */
  | { do: 'end-plan' }
  /** End a practice, the way "end-plan" ends a plan. The real keys are not touched. */
  | { do: 'stop-practising' }
  /** Give the locked root card with this name a new PIN. Its keys stay, and the plan that stopped goes on. */
  | { do: 'unlock'; card: string }
  /** Start the step of now again, after it stopped. */
  | { do: 'again' }
  /** Go on from a step that only shows something. */
  | { do: 'next' }
  /**
   * The person pressed the button of the question that is on the screen. Only the page of the program sends it, because ritueel asks
   * on a page of its own there: it holds no answer and is no yes. `kind` is the question that the person saw, so that a late
   * press opens no other one, and `id` is the key of a "send". For an "open" the page sends its `then`, and ritueel asks for the
   * passphrase before it does that. `card` is the new card that the page shows with a "new-pin": ritueel refuses another one.
   */
  | { do: 'ask'; kind: Exclude<Ask['kind'], 'open'>; id?: string; card?: string }
  /** The person wants a page outside the app. Only the page of the program sends it: ritueel opens it in the normal browser. */
  | { do: 'link'; to: LinkName }
  | CardAct
  | FirstAct
  | PublishAct
  | ChangesAct
  | RootAct
  | PlacesAct
  | AwsAct
  | ChooseAct;

export interface Engine {
  /** The newest View. The same object until something changes. */
  view(): View;
  /** Calls `changed` after every change. Returns the function that ends it. */
  subscribe(changed: () => void): () => void;
  /** The result and the plan of a Want. It changes nothing. */
  preview(want: Want): Promise<Preview>;
  /** The plan of a change to keys and cards that exist. It changes nothing. */
  change(want: ChangesWant): Promise<ChangesPreview>;
  act(act: Act): Promise<void>;
}
