// The words of the list of a step with touches. The engine says codes, names and numbers (engine/lines.ts). A person reads one
// line for one thing: lines that belong together are one row here, and each of its touches has its own words.
import type { LineCode, TouchLine } from '../engine/lines';
import type { Step } from '../engine/types';
import { list } from '../lib/words';

export type TouchStep = Extract<Step, { kind: 'touch' }>;
/** The steps whose touches have a list. */
export type LinesStep = TouchStep | Extract<Step, { kind: 'new-card' }>;

export interface Row {
  text: string;
  touches: number;
  done: number;
  finished: boolean;
  /** It was finished before the step stopped. */
  again: boolean;
  /** What each touch of the row does, when the touches differ. */
  parts: string[];
}

/** What ritueel does with a card while it makes a main or a root key on it, and the words for one touch of it. */
const SET_UP: { [C in LineCode]?: (key: string) => string } = {
  'check-management-key': () => 'ritueel may set up this card',
  'set-up-card': () => 'ritueel may set up this card',
  'delete-half-born-key': () => 'end the half-made key',
  'write-placeholder': () => 'mark the place of the key',
  'make-key': (key) => `make the ${key}`,
  'seal-card-secrets': () => 'lock the secrets of the card in a file',
  'set-puk': () => 'give the card a new recovery code',
  'set-management-key': () => 'give the card its own key for changes',
  'otp-off': () => 'turn off what the card types by itself',
};

const WHICH: Record<string, string> = { sign: 'signing key', login: 'login key', mail: 'mail key' };

interface Facts {
  step: LinesStep;
  run?: TouchStep['run'];
  about: string[];
  /** "main key", "root key", or "key" for a new root card that can get both. */
  key: string;
}

const isRootCard = ({ run }: Facts) => run === 'root-card-keys';
const mine = ({ run, about }: Facts) => (run === 'day-keys-below' && about[1]) || 'your main key';
/** "the signing key of day-a", "the keys of day-a", or the name that the line gives. */
function below({ subject }: TouchLine, { step }: Facts): string {
  const card = step.card ?? '';
  if (!subject) return `the keys of ${card}`;
  return Object.hasOwn(WHICH, subject) ? `the ${WHICH[subject]} of ${card}` : subject;
}

/** Some lines that set up one card, as one row. */
function setUpText(group: TouchLine[], facts: Facts): string {
  const { card = '', key = '' } = group[0] ?? {};
  const has = (code: LineCode) => group.some((line) => line.code === code);
  if (!key || has('set-up-card')) return `This card becomes ${card}`;
  const checks = has('check-management-key');
  if (has('make-key')) return isRootCard(facts) ? `${card}: make ${list(facts.about)}` : `${card}: ${checks ? 'set up the card and make' : 'make'} its ${facts.key}`;
  if (has('delete-half-born-key')) return `${card}: end the half-made key`;
  return checks && group.length === 1 ? `${card}: ritueel may set up this card` : `${card}: set up the card`;
}

function textOf(line: TouchLine, facts: Facts): string {
  const { code, card, key, subject = '' } = line;
  const { step, run, about } = facts;
  const who = card || key;
  const rest = card ? '' : ': no touch';
  const many = about.length > 1;
  const first = about[0] ?? 'key';
  switch (code) {
    case 'sign-own-names':
      return `The ${isRootCard(facts) ? 'new main ' : ''}key on ${who} signs its own names`;
    case 'sign-own-certificate':
      return `The ${isRootCard(facts) ? 'new root ' : ''}key on ${who} signs its own certificate`;
    case 'sign-root-list':
      return `${who} signs the list of your root keys`;
    case 'certify-key':
      if (run === 'old-key-signs') return `${who} signs for ${step.kind === 'touch' && step.touches > line.touches ? `the new ${first} on ` : ''}${subject}${rest}`;
      return `${who} vouches for the ${isRootCard(facts) ? `new ${many ? 'keys' : 'key'}` : 'key'} on ${subject}${rest}`;
    case 'renew-certification':
      return `${who} signs again for ${subject || 'its own names'}${rest}`;
    case 'sign-end-notices':
      return `${who} signs the ${isRootCard(facts) && many ? 'notices that can end its keys' : 'notice that can end its key'}`;
    case 'extend-key':
      return `${who} extends ${mine(facts)}, when that is due${rest}`;
    case 'make-subkey':
      if (run === 'cloud-key') return 'AWS KMS makes the signing key, and ritueel waits until the admin role signs no more';
      return `${who} makes the ${WHICH[subject] ?? 'key'}`;
    case 'make-encryption-key':
      return `${who} makes the mail key`;
    case 'seal-backup':
      return 'ritueel locks a backup of the mail key';
    case 'confirm-subkey':
      if (run === 'cloud-key') return 'AWS KMS: the signing key says that it belongs to your main key';
      return `${who}: the ${WHICH[subject] ?? 'key'} belongs to ${mine(facts)}`;
    case 'bind-subkey':
      if (run === 'cloud-key') return `${who} signs for the signing key in AWS KMS${rest}`;
      return `${who} signs for ${run === 'sign-key' && !card ? step.card : below(line, facts)}${rest}`;
    case 'bind-encryption-key':
      return `${who} signs for ${below({ ...line, subject: 'mail' }, facts)}${rest}`;
    case 'renew-subkey':
      return `${who} renews ${below(line, facts)}${rest}`;
    case 'renew-encryption-key':
      return `${who} renews ${below({ ...line, subject: 'mail' }, facts)}${rest}`;
    case 'revoke-subkey':
      return `${who} ends ${below(line, facts)}${rest}`;
    case 'unlock-pin':
    case 'read-keys':
      return unlockLine(line.code, who);
    case 'end-key':
      return run === 'end-card-key' ? `${who} ends ${first} on ${step.card}${rest}` : `${who} ends the old ${first}${rest}`;
    case 'sign-certificate':
      return `${who} signs the certificate of ${subject || 'the service'}${rest}`;
    default:
      return setUpText([line], facts);
  }
}

const BINDS: ReadonlySet<LineCode> = new Set<LineCode>(['bind-subkey', 'bind-encryption-key']);
/** Lines that are one row: what sets up one card for one key, and the signatures of a key that needs no touch. */
const together = (a: TouchLine, b: TouchLine): boolean => (a.card === b.card && a.key === b.key && !!SET_UP[a.code] && !!SET_UP[b.code]) || (!a.card && !b.card && BINDS.has(a.code) && BINDS.has(b.code));

/** The rows of the list, in the order of the touches. */
export function rowsOf(lines: TouchLine[], step: LinesStep): Row[] {
  const groups: TouchLine[][] = [];
  for (const line of lines) {
    const group = groups.at(-1);
    const last = group?.at(-1);
    if (group && last && together(last, line)) group.push(line);
    else groups.push([line]);
  }
  const key = lines.some((line) => line.code === 'sign-own-certificate') ? 'root key' : 'main key';
  const facts: Facts = step.kind === 'touch' ? { step, run: step.run, about: step.about ?? [], key: step.run === 'root-card-keys' ? 'key' : key } : { step, about: [], key };
  const rows: Row[] = [];
  for (const group of groups) {
    const [first] = group;
    if (!first) continue;
    const row: Row = {
      text: SET_UP[first.code] ? setUpText(group, facts) : textOf(group.length > 1 ? { ...first, subject: undefined } : first, facts),
      touches: group.reduce((sum, line) => sum + line.touches, 0),
      done: group.reduce((sum, line) => sum + line.done, 0),
      finished: group.every((line) => line.finished),
      again: group.every((line) => !!line.again),
      parts: group.flatMap((line) => Array.from({ length: line.touches }, () => SET_UP[line.code]?.(facts.key) ?? '')),
    };
    const last = rows.at(-1);
    // Two keys of the same kind on one card: one row says it for both.
    if (last?.text !== row.text) rows.push(row);
    else rows[rows.length - 1] = { ...row, touches: last.touches + row.touches, done: last.done + row.done, finished: last.finished && row.finished, again: last.again && row.again, parts: [...last.parts, ...row.parts] };
  }
  return rows;
}

/** The two lines of an unlock, on its own page too: it is no step of a plan. */
export const unlockLine = (code: LineCode, card: string): string => (code === 'read-keys' ? `${card}: ritueel looks whether the keys are the same` : `${card} gets the new PIN and checks it once`);

/* ---- after a stop: what is kept, and where the goal goes on ---- */

/** The runs that make two keys, one on each card. */
const PAIR: ReadonlySet<string> = new Set(['main-keys', 'root-keys', 'new-main-keys']);
/** The runs that make keys on the card of the step. */
const ONE: ReadonlySet<string> = new Set(['day-keys', 'day-keys-below', 'root-card-keys', 'sign-key']);
export const makesKeys = (step: TouchStep) => PAIR.has(step.run) || ONE.has(step.run);
/** The cards that a step makes keys on. */
const madeOn = (step: Step): string[] => (step.kind !== 'touch' ? [] : PAIR.has(step.run) ? step.cards : ONE.has(step.run) && step.card ? [step.card] : []);

/** The cards of a step, as the place where a goal goes on: "day-b", "root-a and root-b". Empty for a step without cards. */
export function placeOf(step: Step): string {
  if (step.kind === 'new-card') return step.card;
  if (step.kind !== 'touch') return '';
  return list(PAIR.has(step.run) || !ONE.has(step.run) ? step.cards : madeOn(step));
}

/** The cards, the cloud keys and the files whose keys are made in these steps. */
export function madeIn(steps: Step[]): string[] {
  const names = steps.flatMap((step) => (step.kind === 'root-make' || (step.kind === 'make-key' && step.which !== 'bind') ? [step.thing.name] : madeOn(step)));
  return [...new Set(names)];
}

const bare = (text: string) => text.replace(/\.$/, '');
const lower = (text: string) => text.charAt(0).toLowerCase() + text.slice(1);

/** What a finished step leaves behind, in one short line. Nothing for a step that leaves nothing to show. */
function keptOf(step: Step, later: Step[], doneOf: (step: TouchStep) => string): string {
  switch (step.kind) {
    case 'new-card':
      return later.some((s) => madeOn(s).includes(step.card)) ? '' : `${step.card} is ready`;
    case 'touch':
      return bare(PAIR.has(step.run) ? `${list(step.cards)}: ${lower(doneOf(step))}` : doneOf(step));
    case 'make-key':
      if (step.which === 'bind') return `Your main key has signed for ${step.binds ?? ''}`;
      return `${step.thing.name}: ${step.which === 'sign' ? 'the signing key is made' : step.which === 'old' ? 'your main key is locked in a file' : 'your main key is made'}`;
    case 'root-make':
      return `${step.thing.name}: your root key is made`;
    case 'aws-run':
      return { 'cloud-root': 'Your root key is made in AWS KMS', 'cloud-renew': 'Your root has its new last day', 'cloud-sign': 'The certificate is signed' }[step.run];
    case 'by-itself':
      return bare(step.done);
    case 'files':
      return step.title.replace(/^Save your (.*) in two places$/, 'Your $1 is saved in two places').replace(/^Save the (.*)$/, 'The $1 are saved');
    case 'publish':
      // The person can go on without sending: the words of the plan say what a key server shows.
      return '';
    case 'root-certificate':
      return step.title.replace(/^Take your (.*)$/, 'Your $1 is saved');
    case 'keyring':
      return 'Your keyring file is saved';
    case 'sign-compare':
      return 'The request is checked: the fingerprint is the same';
    case 'sign-answer':
      return 'The answer is saved';
    default:
      return '';
  }
}
export const keptLines = (finished: Step[], doneOf: (step: TouchStep) => string): string[] => finished.map((step, i) => keptOf(step, finished.slice(i + 1), doneOf)).filter(Boolean);

const LOCKS: ReadonlySet<string> = new Set(['new-card', 'touch', 'make-key', 'root-make']);

/**
 * What stays when a plan is ended: the one list of the page before and the page after. It is what a stopped page keeps,
 * and the passphrase when something was made that it locks.
 */
export const staysOf = (finished: Step[], doneOf: (step: TouchStep) => string): string[] => {
  const lines = keptLines(finished, doneOf);
  const locked = lines.length > 0 && finished.some((step) => LOCKS.has(step.kind));
  return locked ? [...lines, 'Your passphrase. It opens the locked files that ritueel wrote.'] : lines;
};

/** Why a step that stopped in the middle of its touches starts again. */
export const whyAgain = (step: TouchStep): string =>
  makesKeys(step)
    ? 'ritueel never goes on in the middle of making a key, because it cannot prove what the card did. It ends the half-made key and makes it again.'
    : 'ritueel never goes on in the middle of a step with touches, because it cannot prove what the card did. Nothing of this step is used, and it starts again.';
