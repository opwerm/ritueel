// The keys of the made-up world as the area "changes" sees them: every main and root key of every owner in one shape, what a
// card holds for whom, and the facts that the sheets show.
//
// `keysOf` is the one place that knows where the keys are kept: a person's own GPG key is in world.gpg, the certificate root
// and the software key that were made here are with their areas, and the others are in world.areas.changes.more.
import type { Account, CardFacts, ChangesLeft, ChangesView, Day, Gone, KeyFacts } from '../../engine/changes';
import type { FirstLeft } from '../../engine/first';
import type { Limits, ProgramId } from '../../engine/sign';
import type { KeyGroup, KeyTile, Owner, PinWanted, Place, Thing, View, Way } from '../../engine/types';
import { catalogue } from '../../lists/catalogue';
import { list, WAY_WORDS } from '../../lib/words';
import { colourOf, freeNames, LONG, OLD_KEY, pinOf, RENEW_BY, SHORT, TODAY, type MadeCard, type SignKey, type World } from '../world';
import { isOut } from './publishState';

/** The key that a new one took the place of. It is valid until the person ends it. */
export interface MadeOld {
  place: Place;
  main: string[];
  /** The day-to-day cards whose keys it signed. */
  days: string[];
  end?: Day;
}

/** An intermediate that a root signed. */
export interface MadeService {
  name: string;
  /** Where the key lives, from the proof of its request. After a plain request nobody knows. */
  place?: Place;
  /** Without one it is sluis. */
  program?: ProgramId;
  /** The limits that the person set for a plain request. */
  limits?: Limits;
  /** The key is in the cloud account of the root. */
  shared?: boolean;
  until?: Day;
}

/** One main key or root of one owner. */
export interface MadeKey {
  owner: string;
  /** The name of the owner. */
  who: string;
  way: Way;
  /** The name of the root or of the project. */
  title: string;
  address?: string;
  place: Place;
  /** What holds it, the published card first. */
  main: string[];
  days: string[];
  /** Day-to-day cards whose keys ended. They stay in the list. */
  ended: string[];
  signs: SignKey[];
  services: MadeService[];
  /** Where the person saved the root certificate file, when that was here. */
  savedIn?: string;
  old?: MadeOld;
  /** The GPG key from before ritueel, while it is valid. */
  brought?: { end?: Day };
}

type Extra = Pick<MadeKey, 'ended' | 'old' | 'brought'>;

export interface ChangesWorld {
  today: Day;
  /** What world.gpg does not say about the person's own GPG key. */
  mine: Extra;
  more: MadeKey[];
  /** By the name of a card. */
  gone: Record<string, Gone>;
  told: Record<string, string>;
  /** The names of lost day-to-day cards whose login key the person did not say is off GitHub and the servers. */
  oldLogins: string[];
  lacks: Record<string, string>;
  /** The names of root cards whose key was replaced and is not ended yet. */
  replaced: string[];
  done: { day: string; text: string }[];
  folder?: string;
  /** The folder that is chosen holds the person's own GPG key with its day-to-day card, as on another computer. */
  elsewhere?: boolean;
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
export const dayText = ({ year, month, day }: Day) => `${day} ${MONTHS[month - 1]} ${year}`;
export const number = ({ year, month, day }: Day) => year * 10_000 + month * 100 + day;
const [firstDay = '', firstMonth = '', firstYear = ''] = TODAY.split(' ');

export const freshChanges = (): ChangesWorld => ({
  today: { year: Number(firstYear), month: MONTHS.indexOf(firstMonth) + 1, day: Number(firstDay) },
  mine: { ended: [] },
  more: [],
  gone: {},
  told: {},
  oldLogins: [],
  lacks: {},
  replaced: [],
  done: [],
});
/** The day some months and days later. */
export function later({ year, month, day }: Day, months: number, days = 0): Day {
  const at = new Date(Date.UTC(year, month - 1 + months, day + days));
  return { year: at.getUTCFullYear(), month: at.getUTCMonth() + 1, day: at.getUTCDate() };
}
export const now = (world: World) => dayText(world.areas.changes.today);
export const note = (world: World, text: string) => void world.areas.changes.done.unshift({ day: now(world), text });

/* ---- the keys ---- */

/** The owner of the keys that were made here. A root or a project alone gives the owner its name: nobody was asked for one. */
const personOf = ({ person, gpg, areas: { root, places } }: World) =>
  person?.name ?? (gpg ? OLD_KEY.name : root.made ? root.name : (places.software?.name ?? OLD_KEY.name));

export function keysOf(world: World): MadeKey[] {
  const { gpg, areas } = world;
  const { mine, more } = areas.changes;
  const { made, name, savedIn, services } = areas.root;
  const { software } = areas.places;
  const me = { owner: 'me', who: personOf(world), days: [], ended: [], signs: [], services: [] };
  const own: MadeKey[] = [];
  if (gpg) own.push({ ...me, way: 'gpg', title: '', place: gpg.place ?? 'cards', main: gpg.main, days: gpg.days, signs: gpg.sign ?? [], ...mine });
  if (made) own.push({ ...me, way: 'root', title: name, place: made.place, main: made.names, savedIn, services });
  if (software) own.push({ ...me, way: 'software', title: software.name, address: software.address, place: software.place, main: software.main, signs: software.sign });
  return [...own, ...more];
}

export function setKey(world: World, key: MadeKey, change: Partial<MadeKey>): void {
  const { changes, root, places } = world.areas;
  const next = { ...key, ...change };
  const { main, days, place, signs, services, ended, old, brought } = next;
  const mine = key.owner === 'me' ? key.way : undefined;
  if (mine === 'gpg' && world.gpg) {
    world.gpg = { ...world.gpg, main, days, place, sign: signs };
    changes.mine = { ended, old, brought };
    // A new root or a new software key beside an old one is only a plan to read, so these two have no old key to keep.
  } else if (mine === 'root' && root.made) Object.assign(root, { made: { place, names: main }, services });
  else if (mine === 'software' && places.software) places.software = { ...places.software, place, main, sign: signs };
  else changes.more = changes.more.map((k) => (sameKey(k, key) ? next : k));
}

export const sameKey = (a: MadeKey, b: MadeKey) => a.owner === b.owner && a.way === b.way;
export const several = (world: World) => new Set(keysOf(world).map((k) => k.owner)).size > 1;
/** The name that a person types as a yes. */
export const nameOf = (key: MadeKey) => key.title || key.who;

/** One key on a root card. `first`: the published one of the two. */
export interface Held {
  key: MadeKey;
  old: boolean;
  first: boolean;
}

export function holds(world: World, card: string): Held[] {
  return keysOf(world).flatMap((key) => [
    ...(key.main.includes(card) ? [{ key, old: false, first: key.main[0] === card }] : []),
    ...(key.old?.main.includes(card) ? [{ key, old: true, first: key.old.main[0] === card }] : []),
  ]);
}

/** The other card of a pair of root cards. */
export function partnerOf(world: World, card: string): string | undefined {
  for (const { key, old } of holds(world, card)) {
    const mate = (old ? key.old?.main : key.main)?.find((name) => name !== card);
    if (mate) return mate;
  }
  return undefined;
}

export const ownersOf = (held: Held[]) => [...new Set(held.map((h) => h.key.who))];

/** A free name for a key in the cloud or in a file. */
export const freeSoft = (world: World, place: 'cloud' | 'file'): string => freeNames(world, place, 1)[0] ?? `${place}-z`;

/** The two root cards of a key of the person. They can take one more key. A lost card, or one with an old key only, is not in it. */
export const pairOf = (world: World): string[] | undefined => keysOf(world).find((k) => k.owner === 'me' && k.place === 'cards' && k.main.length === 2)?.main;

/* ---- words ---- */

export const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
export const atHome = (place: Place, names: string[]) =>
  place === 'cards' ? `on the root cards ${list(names)}` : place === 'cloud' ? 'in a cloud key service' : 'in a locked file on this computer';
const IN: Record<Place, string> = { cards: 'on a card', cloud: 'in a cloud key service', file: 'in a locked file' };
/** The words for an old key. Two old root keys were both valid. */
export const oldWord = (key: MadeKey) => (key.way === 'root' && (key.old?.main.length ?? 0) > 1 ? 'root keys' : WAY_WORDS[key.way].key);

/** One key on a root card. With one owner nobody reads a name. */
export function heldText({ key, old, first }: Held, many: boolean): string {
  const of = many ? ` of ${key.who}` : '';
  const your = many ? 'the' : 'your';
  if (old) return `an old ${WAY_WORDS[key.way].key}${of}, valid until you end it`;
  if (key.way === 'root') return many ? `a root key${of}` : 'a root key of your certificate root';
  const which = `${your} ${first ? 'published' : 'standby'} main key`;
  return key.way === 'software' ? `${which} of “${key.title}”` : `${which}${of}`;
}

/* ---- what the screens draw ---- */

export const thingOf = (name: string, place: Place, role: Thing['role'], world?: World): Thing => ({
  name,
  kind: place === 'cards' ? 'card' : place,
  role,
  colour: colourOf(name),
  lost: world?.areas.changes.gone[name]?.why === 'lost' ? true : undefined,
});
const broughtThing: Thing = { name: 'old key', kind: 'old', role: 'old', colour: 'slate' };

const idOf = (key: MadeKey, tile: string) => `${key.owner}/${tile}`;
const tileOf = (key: MadeKey, tile: 'main' | 'old') => (key.way === 'gpg' ? tile : `${key.way}-${tile}`);

/** Fingerprints that the drawings of the guide show too, and made-up ones for every other name. */
const KNOWN: Record<string, string> = {
  'root-a': '7C1E 44B0 9A3F 21D8 5E60 B7A2 0C94 D1F3 6A58 E2B9',
  'root-b': 'D03A 8F17 6C2E 59B4 A1D0 3E7C 94F2 08B6 C5A1 7D3E',
  'root-c': '58E1 C09B 3D74 F6A2 1B8D 40E9 A7C5 6F12 D83B 9E60',
};
export function fingerprint(name: string): string {
  const known = KNOWN[name];
  if (known) return known;
  let h = [...name].reduce((sum, letter) => (sum * 131 + letter.charCodeAt(0)) >>> 0, 0);
  return Array.from({ length: 10 }, () => {
    h = (Math.imul(h, 1_103_515_245) + 12_345) >>> 0;
    return (h >>> 16).toString(16).toUpperCase().padStart(4, '0');
  }).join(' ');
}

const cardOf = (world: World, name: string) => world.cards.find((c) => c.name === name);
/** The root cards that are not in their places. */
const outOf = (world: World, names: string[]) => names.filter((name) => cardOf(world, name)?.placed === false);

/** Where a new key can be made: first the same kind of place as today. */
function placesOf(world: World, key: MadeKey): KeyFacts['places'] {
  const roots = freeNames(world, 'root', 1)[0] ?? 'root-z';
  const at = (place: Place, account?: Account) => ({ place, account, thing: thingOf(place === 'cards' ? roots : freeSoft(world, place), place, 'root') });
  const others = (['cards', 'cloud', 'file'] as const).filter((p) => p !== key.place).map((p) => at(p));
  return [...(key.place === 'cloud' ? [at('cloud', 'same'), at('cloud', 'other')] : [at(key.place)]), ...others];
}

export const programName = (id: ProgramId): string => catalogue().requests.find((r) => r.id === id)?.title ?? id;
/** From how many days before its end a certificate "ends soon". */
const SOON = 60;
const endsSoon = (today: Day, until?: Day) => !!until && number(until) <= number(later(today, 0, SOON));

function factsOf(world: World, key: MadeKey): KeyFacts[] {
  const state = world.areas.changes;
  const many = several(world);
  const base = { way: key.way, owner: many ? key.who : undefined, title: key.title, renewBy: RENEW_BY, fingerprints: [], out: [], cards: [], places: [] };
  const facts: KeyFacts[] = [];
  const root = (names: string[], old: boolean) => ({
    names,
    cards:
      (old ? key.old?.place : key.place) === 'cards'
        ? names.map((name) => ({
            id: cardOf(world, name)?.id ?? '',
            name,
            others: holds(world, name)
              .filter((h) => !(sameKey(h.key, key) && h.old === old))
              .map((h) => heldText(h, many)),
          }))
        : [],
    out: outOf(world, names),
  });
  const ending = (end?: Day) => end && { day: end, text: dayText(end), due: number(end) <= number(state.today) };

  facts.push({
    ...base,
    ...root(key.main, false),
    id: idOf(key, tileOf(key, 'main')),
    kind: 'top',
    place: key.place,
    address: key.address,
    things: key.main.map((name) => thingOf(name, key.place, 'root', world)),
    until: LONG,
    // The published main key has the fingerprint that others know. The two root keys of a certificate root are both valid.
    fingerprints: (key.way === 'root' ? key.main : key.main.slice(0, 1)).map((name) => ({ name, text: fingerprint(key.way === 'root' ? `${name}.root` : name) })),
    savedIn: key.savedIn,
    old: key.old && { names: key.old.main },
    places: key.old ? [] : placesOf(world, key),
  });
  if (key.old) {
    const { place, main, end } = key.old;
    facts.push({ ...base, ...root(main, true), id: idOf(key, tileOf(key, 'old')), kind: 'old', place, things: main.map((name) => thingOf(name, place, 'root', world)), until: '', end: ending(end) });
  }
  if (key.brought) {
    facts.push({
      ...base,
      id: idOf(key, 'brought'),
      kind: 'brought',
      place: 'file',
      names: ['old key'],
      things: [broughtThing],
      until: '',
      end: ending(key.brought.end),
      fingerprints: [{ name: 'old key', text: OLD_KEY.fingerprint }],
    });
  }
  for (const name of [...key.days, ...(key.old?.days ?? []), ...key.ended]) {
    facts.push({
      ...base,
      id: idOf(key, name),
      kind: 'day',
      place: 'cards',
      names: [name],
      things: [thingOf(name, 'cards', 'day', world)],
      until: SHORT,
      gone: state.gone[name],
      under: key.old?.days.includes(name) || undefined,
    });
  }
  for (const { name, place } of key.signs) facts.push({ ...base, id: idOf(key, name), kind: 'sign', place, names: [name], things: [thingOf(name, place, 'sign')], until: SHORT });
  for (const { name, place = 'file', program = 'sluis', limits, shared = false, until } of key.services) {
    facts.push({
      ...base,
      id: idOf(key, `service-${name}`),
      kind: 'service',
      place,
      names: [name],
      things: [{ name, kind: 'certificate', role: 'sign', colour: colourOf(key.main[0] ?? '') }],
      until: until ? dayText(until) : SHORT,
      service: { program: programName(program), plain: limits, shared, soon: endsSoon(state.today, until) },
    });
  }
  return facts;
}

function topText(world: World, key: MadeKey, facts: KeyFacts): string {
  if (key.place !== 'cards') return `${capital(atHome(key.place, key.main))}. Valid until ${LONG}.`;
  const [a = '', b = ''] = key.main;
  const others = [
    ...new Set(
      holds(world, a)
        .filter((h) => !h.old && !sameKey(h.key, key))
        .map(({ key: other }) => (other.owner === key.owner ? `your ${WAY_WORDS[other.way].whole}` : `the ${WAY_WORDS[other.way].whole} of ${other.who}`)),
    ),
  ];
  const two = key.way === 'root' ? `, both valid until ${LONG}.` : `: ${a} is published, ${b} is the standby. Valid until ${LONG}.`;
  const { out } = facts;
  return [
    `On two root cards${two}`,
    others.length ? `The same cards as for ${list(others)}.` : '',
    out.length ? `${list(out)} ${out.length > 1 ? 'are not yet in their places.' : 'is not yet in its place.'}` : '',
  ]
    .filter(Boolean)
    .join(' ');
}

function tileText(world: World, key: MadeKey, facts: KeyFacts): string {
  const until = `Valid until ${facts.until}.`;
  switch (facts.kind) {
    case 'top':
      return topText(world, key, facts);
    case 'old':
      return `${capital(atHome(facts.place, facts.names))}. Valid until you end ${oldWord(key) === 'root keys' ? 'them' : 'it'}${facts.end ? `, on ${facts.end.text}` : ''}.`;
    case 'brought':
      return `Your old GPG key, made in 2019. Valid until you end it${facts.end ? `, on ${facts.end.text}` : ''}.`;
    case 'day':
      if (facts.gone) return `${facts.gone.why === 'lost' ? 'Lost. Its keys were ended on' : 'Old card. Its keys ended on'} ${facts.gone.day}.`;
      return facts.under ? 'Old day-to-day card. Its keys belong to the old main key, and end with it.' : `Day-to-day card. It signs, logs in and opens mail. ${until}`;
    case 'sign':
      return `Signing key, ${IN[facts.place]}. ${key.way === 'gpg' ? 'It signs only.' : facts.place === 'cloud' ? 'It signs releases without a person.' : 'It signs releases.'} ${until}`;
    case 'service': {
      const { program, plain, soon } = facts.service ?? {};
      const lives = plain ? `Its key is in ${program}. ritueel cannot check where this key lives.` : `Its key lives ${IN[facts.place]}.`;
      return `${lives} Its certificate ${soon ? 'ends soon, on' : 'is valid until'} ${facts.until}.`;
    }
  }
}

const TILE_TITLE = { top: (key: MadeKey) => (key.way === 'root' ? (key.main.length > 1 ? 'Root keys' : 'Root key') : 'Main key'), old: (key: MadeKey) => `Old ${oldWord(key)}`, brought: () => 'Old GPG key' };

function groupOf(world: World, key: MadeKey): KeyGroup {
  const tiles = factsOf(world, key).map((facts): KeyTile => {
    const title =
      facts.kind === 'service' ? `Intermediate of ${facts.names[0]}` : facts.kind === 'top' || facts.kind === 'old' || facts.kind === 'brought' ? TILE_TITLE[facts.kind](key) : undefined;
    return { id: facts.id.slice(key.owner.length + 1), title: title ?? facts.names[0] ?? '', named: title === undefined, text: tileText(world, key, facts), things: facts.things };
  });
  const until = `valid until ${LONG}`;
  // A person can go on in a plan without sending anything.
  const out = isOut(world, idOf(key, tileOf(key, 'main')));
  const about: Record<Way, string> = {
    gpg: `Your main key is ${until}, your day-to-day keys until ${SHORT}. Renew them every year, in about 10 minutes.`,
    root: `“${key.title}” is ${until}. Renew the certificates of your services every year: it takes about 10 minutes, and extends your root.`,
    software: `“${key.title}” is ${out ? '' : 'not '}published${out ? '' : ' yet'}. Its main key is ${until}, its signing keys until ${SHORT}. Renew them every year, in about 10 minutes.`,
  };
  return { way: key.way, name: key.title, state: key.way === 'root' ? '' : out ? 'Published.' : 'Not published yet.', about: about[key.way], tiles };
}

const NUMBER = ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight'];
export const count = (n: number) => NUMBER[n] ?? String(n);

/** "New cards that you need: 3 (one root card and two day-to-day cards)." */
export function cardsText(roots: number, days: number): string {
  if (!roots && !days) return 'You need no new card.';
  const what = [roots ? `${count(roots)} root card${roots > 1 ? 's' : ''}` : '', days ? `${count(days)} day-to-day card${days > 1 ? 's' : ''}` : ''].filter(Boolean);
  return `New cards that you need: ${roots + days} (${what.join(' and ')}).`;
}

/** What a loss of this card would take. */
export function lossOf(world: World, name: string): { ends: Held[]; stays: Held[]; days: { owner: string; old: string; fresh: string }[] } {
  const ends = holds(world, name);
  const stays = ends.filter((h) => !h.old);
  // The day-to-day keys below a main key that ends go onto new cards: a card has one place for each kind of key.
  const under = stays.filter((h) => h.first && h.key.way === 'gpg').flatMap((h) => h.key.days.map((old) => ({ owner: h.key.owner, old })));
  const fresh = freeNames(world, 'day', under.length);
  return { ends, stays, days: under.map((d, i) => ({ ...d, fresh: fresh[i] ?? 'day-z' })) };
}

const pinFacts = ({ which, shortest, longest }: PinWanted): CardFacts['pin'] => ({ which, shortest, longest });

function cardFacts(world: World, card: MadeCard): CardFacts & { lines: string[]; state: string; good: boolean } {
  const { name, id, role } = card;
  const state = world.areas.changes;
  const many = several(world);
  const gone = state.gone[name];
  const held = holds(world, name);
  const own = keysOf(world).find((k) => [...k.days, ...(k.old?.days ?? []), ...k.ended, ...k.signs.map((s) => s.name)].includes(name));
  const of = many && own ? ` of ${own.who}` : '';
  const said = (keys: CardFacts['keys'], text: string, good: boolean, more: Partial<CardFacts> = {}) => ({
    id,
    keys,
    owners: many ? (own ? [own.who] : ownersOf(held)) : [],
    gone,
    pin: keys.length ? pinFacts(pinOf(name, role, card.tries)) : undefined,
    lines: keys.map((k) => `${k.text}.`),
    state: text,
    good,
    ...more,
  });
  if (gone?.why === 'lost') return said([], `Lost. Its keys were ended on ${gone.day}.`, false);
  if (role === 'root') {
    const keys = held.map((h) => ({ id: idOf(h.key, tileOf(h.key, h.old ? 'old' : 'main')), text: capital(heldText(h, many)) }));
    if (!keys.length) return said([], gone ? `Old card. Its keys were ended on ${gone.day}.` : 'It holds no valid key.', false);
    const { ends, stays, days } = lossOf(world, name);
    const lost = partnerOf(world, name) ? { keys: ends.length, cards: cardsText(stays.length ? 1 : 0, days.length) } : undefined;
    const placed = card.placed || card.plugged;
    return said(keys, placed ? 'Up to date.' : 'Not in its place yet.', placed, { lost });
  }
  if (gone) return said([], `Old card. Its keys ended on ${gone.day}, with the main key that signed for them.`, false);
  if (!own) return said([], 'It holds no valid key.', false);
  const sheet = (text: string) => [{ id: idOf(own, name), text }];
  if (role === 'sign') return said(sheet(`A signing key for the releases of “${own.title}”`), 'Up to date.', true);
  if (own.old?.days.includes(name)) {
    return said(sheet(`Keys to sign, to log in and to open mail${of}, under the old main key`), 'Its keys end on the day that the old main key ends.', false, { under: true });
  }
  const lacks = state.lacks[name];
  return said(sheet(`Keys to sign, to log in and to open mail${of}`), lacks ? `Has no ${lacks.replace(/^the /, '')}.` : 'Up to date.', !lacks, {
    lacks,
    lost: { keys: 3, cards: cardsText(0, 1) },
    told: state.told[name] ?? '',
  });
}

const slug = (name: string) => name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'keys';
export const FOLDER = '~/backup/ritueel/example-club';

/** Adds the keys to a View: every owner, what each card holds and its state, and the facts for the sheets. */
export function look(world: World, view: View): View {
  const keys = keysOf(world);
  const cards = world.cards.filter((c) => c.name).map((c) => ({ ...cardFacts(world, c), lostCard: !!c.lost }));
  const owners: Owner[] = [];
  for (const key of keys) {
    let owner = owners.find((o) => o.id === key.owner);
    if (!owner) owners.push((owner = { id: key.owner, name: key.who, groups: [] }));
    owner.groups.push(groupOf(world, key));
  }
  const ORDER: Way[] = ['gpg', 'root', 'software'];
  for (const owner of owners) owner.groups.sort((a, b) => ORDER.indexOf(a.way) - ORDER.indexOf(b.way));
  // With several owners "Main key" stands there twice, so each title says whose it is. A card has a name of its own.
  if (owners.length > 1) for (const owner of owners) for (const group of owner.groups) group.tiles = group.tiles.map((t) => (t.named ? t : { ...t, title: `${t.title}, ${owner.name}` }));
  const { today, done, folder } = world.areas.changes;
  const changes: ChangesView = {
    today,
    todayText: dayText(today),
    keys: keys.flatMap((k) => factsOf(world, k)),
    cards: cards.map(({ lines: _lines, state: _state, good: _good, lostCard: _lost, ...facts }) => facts),
    nextDay: thingOf(freeNames(world, 'day', 1)[0] ?? 'day-z', 'cards', 'day'),
    folders: [...new Set(keys.map((k) => k.who))].map((owner) => ({ owner, path: `~/.local/share/ritueel/${slug(owner)}` })),
    settings: '~/.config/ritueel',
    backups: world.places,
    done,
    found: !folder
      ? undefined
      : world.areas.changes.elsewhere
        ? { folder, owner: world.person?.name ?? 'Example Person', keys: 'GPG key', place: 'cards', until: LONG, days: ['day-a'] }
        : { folder, owner: 'Example Club', keys: 'Certificate root “Example Club Root”', place: 'cloud', until: LONG },
  };
  return {
    ...view,
    owners,
    cards: view.cards.map((card) => {
      const facts = cards.find((c) => c.id === card.id);
      return facts ? { ...card, holds: facts.lines, state: facts.state, good: facts.good, lost: facts.lostCard || undefined } : card;
    }),
    changes,
  };
}

/** What is left to do with keys and cards that exist. */
export function left(world: World): (ChangesLeft | FirstLeft)[] {
  const keys = keysOf(world);
  const many = several(world);
  const state = world.areas.changes;
  const lines: (ChangesLeft | FirstLeft)[] = state.oldLogins.map((card) => ({ kind: 'old-login', card }));
  for (const key of keys) {
    const owner = many ? key.who : undefined;
    const olds = [
      ...(key.brought ? [{ id: idOf(key, 'brought'), names: ['old key'], brought: true, end: key.brought.end }] : []),
      ...(key.old ? [{ id: idOf(key, tileOf(key, 'old')), names: oldWord(key) === 'root keys' ? key.old.main : key.old.main.slice(0, 1), brought: false, end: key.old.end }] : []),
    ];
    for (const { id, names, brought, end } of olds) {
      const line = { key: id, way: key.way, names, brought, owner };
      if (!end) lines.push({ kind: 'old-key-day', ...line });
      else if (number(end) <= number(state.today)) lines.push({ kind: 'old-key-due', ...line, day: dayText(end), past: number(end) < number(state.today) });
    }
    if (key.way === 'gpg' && !key.days.length) lines.push({ kind: 'no-day-card', key: idOf(key, 'main') });
    for (const name of key.days) {
      const lacks = state.lacks[name];
      if (lacks) lines.push({ kind: 'card-behind', card: cardOf(world, name)?.id ?? '', name, lacks: lacks.replace(/^the /, ''), owner });
    }
    for (const { name, until } of key.services) if (until && endsSoon(state.today, until)) lines.push({ kind: 'service-soon', key: idOf(key, `service-${name}`), name, until: dayText(until), owner });
  }
  // The root cards of the person's own GPG key have their line in the area "first".
  for (const { name, role, placed } of world.cards) {
    if (role !== 'root' || placed || world.gpg?.main.includes(name) || !holds(world, name).length) continue;
    const mate = partnerOf(world, name);
    lines.push({ kind: 'card-place', card: name, apartFrom: mate && mate < name ? mate : undefined });
  }
  // One calendar for all dates. With a GPG key its line is in the area "first" too.
  if (!world.calendar && !world.gpg && keys.some((k) => k.owner === 'me')) lines.push({ kind: 'calendar', day: RENEW_BY });
  return lines;
}
