// The made-up lines of the steps with touches, with the codes of the program. A step says its lines, and the cards that blink
// follow from them, so the list and the touches cannot say two things. The numbers of touches are made up. The program has
// lines of its own, such as one for each card key, and its own numbers.
import type { LineCode, TouchLine } from '../engine/lines';
import type { Now, Place, Way } from '../engine/types';
import type { MadeStep } from './world';

export type MadeLine = Pick<TouchLine, 'code' | 'card' | 'key' | 'subject' | 'touches'>;

/** The card that blinks for each touch. */
export const touchesOf = (lines: MadeLine[]): string[] => lines.flatMap((line) => Array.from({ length: line.touches }, () => line.card));

/** The list of a step in its state of now, or nothing for a step without touches. */
export function linesOf({ step, lines: own }: MadeStep, now: Now): TouchLine[] | undefined {
  // The program checks a new root card with its management key. For a day-to-day card it has no line yet.
  const lines = own ?? (step.kind === 'new-card' ? [{ code: step.role === 'root' ? 'check-management-key' : 'set-up-card', card: step.card, key: '', touches: 1 } satisfies MadeLine] : []);
  if (!lines.length) return undefined;
  const { touched = 0 } = now;
  let to = 0;
  const ends = lines.map((line) => (to += line.touches));
  /** The line of the next touch. Every line before it is finished, also one without a touch. */
  const waits = now.touched === undefined ? 0 : ends.findIndex((end) => end > touched);
  return lines.map((line, i) => {
    const finished = now.phase === 'done' || i < waits;
    if (now.stop) return { ...line, done: 0, finished: false, again: finished || undefined };
    return { ...line, finished, done: finished ? line.touches : i === waits ? touched - ((ends[i] ?? 0) - line.touches) : 0 };
  });
}

/* ---- the lists ---- */

const line = (code: LineCode, card: string, key: string, touches: number, subject?: string): MadeLine => ({ code, card, key, touches, subject });

/** Two new main keys, or two new root keys, on two cards. */
export function pairLines([a, b]: [string, string], way: Way): MadeLine[] {
  const own = way === 'root' ? 'sign-own-certificate' : 'sign-own-names';
  const born = (c: string) => [line('check-management-key', c, c, 1), line('write-placeholder', c, c, 1), line('make-key', c, c, 1), line(own, c, c, 1)];
  return [...born(a), ...born(b), line('certify-key', a, a, 3, b), line('certify-key', b, b, 3, a), line('sign-end-notices', a, a, 3), line('sign-end-notices', b, b, 3)];
}

/** The keys of a day-to-day card. A main key that lives in no card signs without a touch. `short`: after a lost root card. */
export function dayLines(day: string, by: { name: string; place: Place }, short = false): MadeLine[] {
  const { name } = by;
  const each = short ? 1 : 2;
  const own = [line('confirm-subkey', day, name, each, 'sign'), line('confirm-subkey', day, name, each, 'login')];
  if (by.place !== 'cards') return [...own, line('bind-subkey', '', name, 0)];
  if (short) return [...own, line('bind-subkey', name, name, 2)];
  return [...own, line('bind-subkey', name, name, 1, 'sign'), line('bind-subkey', name, name, 1, 'login'), line('bind-encryption-key', name, name, 1), line('extend-key', name, name, 1)];
}

/** A signing card makes its key, and the main key signs for it. */
export const signLines = (card: string, main: { name: string; place: Place }): MadeLine[] => [
  line('confirm-subkey', card, main.name, 2, 'sign'),
  main.place === 'cards' ? line('bind-subkey', main.name, main.name, 2, 'sign') : line('bind-subkey', '', main.name, 0, 'sign'),
];

/** A main key signs for keys below it that live elsewhere, with `each` touches for each of them. */
export const bindLines = (card: string, names: string[], each: number): MadeLine[] => names.map((name) => line('bind-subkey', card, card, each, name));

/** The keys of a new root card beside `mate`, one for each of `ways`. */
export function rootCardLines(card: string, mate: string, ways: Way[]): MadeLine[] {
  const many = ways.length;
  const own = (way: Way) => line(way === 'root' ? 'sign-own-certificate' : 'sign-own-names', card, card, 1);
  return [line('write-placeholder', card, card, many), line('make-key', card, card, many), ...ways.map(own), line('sign-end-notices', card, card, many), line('certify-key', mate, mate, 2 * many, card)];
}

/** An old key signs for the new one: once for each of two new cards, or twice for one key. */
export const oldSignsLines = (old: string, names: string[]): MadeLine[] => names.map((name) => line('certify-key', old, old, names.length > 1 ? 1 : 2, name));

/** The three keys of a day-to-day card end. */
export const endDayLines = (card: string): MadeLine[] => ['sign', 'login', 'mail'].map((which) => line('revoke-subkey', card, card, 1, which));

export const endLine = (card: string, touches: number): MadeLine[] => [line('end-key', card, card, touches)];

export const certificateLine = (card: string, service: string): MadeLine[] => [line('sign-certificate', card, card, 2, service)];
