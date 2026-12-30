// The address of a page inside the app: a hash, read and written here only. While the steps of a goal are open, they are on
// the screen whatever the address says.
import { useSyncExternalStore } from 'react';
import type { Place, Want, Way } from '../engine/types';
import { WAYS } from './words';

export type Route =
  | { page: 'keys' }
  | { page: 'cards' }
  /** The keys, beside a plan that is stopped. */
  | { page: 'look' }
  /** What you will have, and what we will do, before anything starts. */
  | { page: 'result' | 'plan'; way: Way }
  /** A page of one of the areas: its name, and what stands behind it in the address. */
  | { page: 'area'; name: string; rest: string[] };

export const to = {
  keys: '#/keys',
  cards: '#/cards',
  look: '#/look',
  result: (way: Way) => `#/make/${way}`,
  plan: (way: Way) => `#/make/${way}/plan`,
  area: (name: string, ...rest: string[]) => `#/${[name, ...rest].map(encodeURIComponent).join('/')}`,
};

function decoded(part: string): string {
  try {
    return decodeURIComponent(part);
  } catch {
    return part;
  }
}

/** The page of an address. What the person chose there is no part of it (wantIn). */
export function parse(hash: string): Route {
  const [name = '', ...rest] = pathIn(hash).split('/').filter(Boolean).map(decoded);
  if (name === '' || name === 'keys') return { page: 'keys' };
  if (name === 'cards') return { page: 'cards' };
  if (name === 'look') return { page: 'look' };
  if (name === 'make') {
    const way = WAYS.find((w) => w === rest[0]);
    if (way && rest.length === 1) return { page: 'result', way };
    if (way && rest.length === 2 && rest[1] === 'plan') return { page: 'plan', way };
  }
  return { page: 'area', name, rest };
}

/* ---- the choices of the person, in the address of the two pages before a goal starts ---- */

// The program loads its page anew after each question, also after the one that stands before the start. The page keeps
// nothing, so what the person chose stands behind the path: "#/make/gpg/plan?place=cards&days=2&old=false&cloudSign=false".

const pathIn = (hash: string) => hash.replace(/^#\/?/, '').split('?', 1)[0] ?? '';

export const withWant = (address: string, { way: _, ...rest }: Want): string =>
  `${address}?${new URLSearchParams(Object.entries(rest).flatMap(([name, value]) => (value === undefined ? [] : [[name, String(value)]])))}`;

const PLACES: readonly Place[] = ['cards', 'cloud', 'file'];
const FLAGS = new Map([
  ['true', true],
  ['false', false],
]);

/** What was chosen, or nothing when the address does not say all of it in the right form. ritueel judges what it means. */
export function wantIn(hash: string): Want | undefined {
  const route = parse(hash);
  if (route.page !== 'result' && route.page !== 'plan') return undefined;
  const query = new URLSearchParams(hash.split('?')[1]);
  const place = (name: string) => PLACES.find((one) => one === query.get(name));
  const flag = (name: string) => FLAGS.get(query.get(name) ?? '');
  const [home, days, old, cloudSign] = [place('place'), query.get('days') ?? '', flag('old'), flag('cloudSign')];
  if (!home || !/^\d{1,2}$/.test(days) || old === undefined || cloudSign === undefined) return undefined;
  const [signPlace, sharedAccount, newCards, oldSaid] = [place('signPlace'), flag('sharedAccount'), flag('newCards'), flag('oldSaid')];
  return {
    way: route.way,
    place: home,
    days: Number(days),
    old,
    ...(oldSaid !== undefined && { oldSaid }),
    cloudSign,
    ...(signPlace && { signPlace }),
    ...(sharedAccount !== undefined && { sharedAccount }),
    ...(newCards !== undefined && { newCards }),
  };
}

/** Writes the address of the page that is open anew. It is the same page, so nothing is told of it. */
export function keepAddress(address: string): void {
  if (window.location.hash !== address) window.history.replaceState(window.history.state, '', address);
}

/* ---- the address of now ---- */

const subscribe = (changed: () => void) => {
  window.addEventListener('hashchange', changed);
  return () => window.removeEventListener('hashchange', changed);
};

/** The hash of now. A test without a window gets the first page. */
export const useHash = (): string =>
  useSyncExternalStore(
    subscribe,
    () => window.location.hash,
    () => '',
  );

let trail = { now: '', before: '' };

/** The address of the page before the one with `hash`, or nothing on the first page. */
export function cameFrom(hash: string): string {
  if (hash !== trail.now) trail = { now: hash, before: trail.now };
  return trail.before;
}

/** Goes to a page without leaving the last one in the history. */
export function swapTo(address: string): void {
  if (window.location.hash !== address) window.location.replace(address);
}
