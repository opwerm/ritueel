// Small checks for the form of an answer of the program. A Check is tied to its type: the compiler refuses a table that
// forgets a member of the type, a word of a choice, or that takes one that the type does not have (form.ts).

/** Looks at a value. Gives nothing when its form is right, and else where it is wrong. `of` is never set: it holds the type. */
export interface Check<T> {
  (value: unknown): string | undefined;
  of?: (value: T) => T;
}
/** A member that can be left out. A null is no such thing: the program sends none. */
export interface Maybe<T> {
  maybe: Check<T>;
}
export type Members<T> = { [K in keyof T]-?: undefined extends T[K] ? Maybe<Exclude<T[K], undefined>> : Check<T[K]> };

type Bag = Record<string, unknown>;
const isBag = (value: unknown): value is Bag => typeof value === 'object' && value !== null && !Array.isArray(value);

export const text: Check<string> = (value) => (typeof value === 'string' ? undefined : ' is no text');
export const flag: Check<boolean> = (value) => (typeof value === 'boolean' ? undefined : ' is not true or false');
/** Every number is a count, a place in a list or a time. */
export const count: Check<number> = (value) => (Number.isSafeInteger(value) && (value as number) >= 0 ? undefined : ' is no whole number');

export const maybe = <T>(check: Check<T>): Maybe<T> => ({ maybe: check });

/** One word of a closed list. */
export const word =
  <T extends string>(all: Record<T, 1>): Check<T> =>
  (value) =>
    typeof value === 'string' && Object.hasOwn(all, value) ? undefined : ' is not a word that this page knows';

export const list =
  <T>(each: Check<T>): Check<T[]> =>
  (value) => {
    if (!Array.isArray(value)) return ' is no list';
    for (const [i, one] of value.entries()) {
      const wrong = each(one);
      if (wrong) return `[${i}]${wrong}`;
    }
    return undefined;
  };

function look(all: Record<string, Check<unknown> | Maybe<unknown>>, value: Bag): string | undefined {
  for (const name of Object.keys(value)) if (!Object.hasOwn(all, name)) return `.${name} is not known`;
  for (const [name, check] of Object.entries(all)) {
    const there = Object.hasOwn(value, name);
    if (!there && 'maybe' in check) continue;
    if (!there) return `.${name} is missing`;
    const wrong = ('maybe' in check ? check.maybe : check)(value[name]);
    if (wrong) return `.${name}${wrong}`;
  }
  return undefined;
}

/** An object with these members and no other. */
export const members =
  <T extends object>(all: Members<T>): Check<T> =>
  (value) =>
    isBag(value) ? look(all as unknown as Record<string, Check<unknown>>, value) : ' is no object';

/** For each word of the member W: the other members of the object that has it. */
type ByWord<T, W extends keyof T> = { [K in T[W] & string]: Members<Omit<Extract<T, Record<W, K>>, W>> };

/** One of several objects, told apart by the word in one member. */
export const kinds =
  <T extends object, W extends keyof T & string>(which: W, all: ByWord<T, W>): Check<T> =>
  (value) => {
    if (!isBag(value)) return ' is no object';
    const { [which]: name, ...rest } = value;
    if (typeof name !== 'string' || !Object.hasOwn(all, name)) return `.${which} is not a word that this page knows`;
    const wrong = look((all as Record<string, Record<string, Check<unknown>>>)[name] ?? {}, rest);
    return wrong && ` (${name})${wrong}`;
  };

/** The one or the other. */
export const either =
  <A, B>(one: Check<A>, other: Check<B>): Check<A | B> =>
  (value) =>
    one(value) && other(value);
