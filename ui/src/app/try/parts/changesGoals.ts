// What can happen to keys and cards that exist, as plans and as steps. A goal is written once, part by part: the title and the
// sentence of the plan, and beside them the steps that do it. So the plan and the steps cannot say two things.
//
// What to have ready, who must act and what is not built come from the lists of the program, where they have the goal. The
// lists know one owner with one key. A card with keys of several owners has its words here.
import type { ChangesPreview, ChangesRun, ChangesWant } from '../../engine/changes';
import type { Sends } from '../../engine/publish';
import type { Ask, Place, Step, Thing, Way } from '../../engine/types';
import { goalOf, planOf, type Answers, type Names } from '../../lists/catalogue';
import { list, WAY_WORDS } from '../../lib/words';
import { bindLines, dayLines, endDayLines, endLine, oldSignsLines, pairLines, rootCardLines, touchesOf, type MadeLine } from '../lines';
import { colourOf, freeNames, SHORT, type MadeGoal, type MadeStep, type World } from '../world';
import {
  capital,
  cardsText,
  count,
  dayText,
  freeSoft,
  heldText,
  holds,
  keysOf,
  lossOf,
  nameOf,
  note,
  now,
  number,
  oldWord,
  ownersOf,
  partnerOf,
  sameKey,
  setKey,
  several,
  thingOf,
  type Held,
  type MadeKey,
} from './changesKeys';
import { signingKeySteps } from './aws';
import { askPlaces } from './first';
import { olderOf } from './publish';
import { publishStep, setSent } from './publishState';
import * as sign from './sign';

const NOT_PLAYED = 'This goal is described here, but it cannot be played yet.';

/* ---- a goal, written once ---- */

interface Part {
  title: string;
  /** The sentence of the plan. */
  does: string;
  steps?: MadeStep[];
}

interface Draft extends Omit<ChangesPreview, 'rows' | 'canStart' | 'ask' | 'guide'> {
  id: string;
  title: string;
  way: Way;
  place: Place;
  parts: Part[];
  /** The slug of the guide, from the goal of the lists. */
  guide?: string;
  /** The name for the one yes before the first step that signs. Without one, the steps that end a key ask for it. */
  yes?: string;
  finish?: (world: World) => void;
}

const place = (made: MadeStep, part: number): MadeStep => ({ ...made, step: { ...made.step, part } as Step });

function stepsOf(draft: Draft): MadeStep[] {
  let nth = 0;
  const steps = draft.parts
    .flatMap((part, i) => (part.steps ?? []).map((made) => place(made, i)))
    .map((made) => (made.step.kind === 'new-card' ? { ...made, step: { ...made.step, nth: (nth += 1) } } : made));
  const at = steps.findIndex(({ step }) => step.kind === 'touch' || step.kind === 'by-itself');
  const first = steps[at];
  if (draft.yes === undefined || !first) return askPlaces(steps);
  const covers = steps.slice(at).filter(({ step }) => step.kind === 'touch' || step.kind === 'by-itself' || step.kind === 'publish');
  steps.splice(at, 0, { step: { kind: 'yes', part: first.step.part, title: 'Say yes to this plan', needs: 'the name, typed', covers: covers.map((s) => s.step.title) } });
  return askPlaces(steps);
}

const canStart = (draft: Draft) => draft.parts.some((p) => p.steps?.length);

function previewOf(world: World, want: ChangesWant, draft: Draft): ChangesPreview {
  const { lead, warn, result, ready, who, notBuilt, guide } = draft;
  const plays = canStart(draft);
  return {
    lead,
    warn,
    result,
    ready,
    who,
    notBuilt: notBuilt && `${notBuilt} ${plays ? 'Here you can click through it.' : 'Here you can read the plan.'}`,
    rows: draft.parts.map(({ title, does }) => ({ title, does })),
    guide: guide === undefined ? undefined : { page: 'guide', slug: guide },
    canStart: plays,
    // "Not built yet. Here you can read the plan." says it already.
    why: plays || notBuilt ? undefined : (draft.why ?? NOT_PLAYED),
    ask: plays && world.locked ? { kind: 'open', then: { do: 'change', want } } : undefined,
  };
}

const guideOf = (goal: string) => goalOf(goal)?.guide.replace(/^guides\//, '');

/** What the lists say about a goal, or nothing when they do not have it. */
function fromLists(answers: Answers, names: Names): { ready: string; who: string; notBuilt?: string } | undefined {
  const plan = planOf(answers, names);
  if (!plan) return undefined;
  // Some of these lines have a comma and an "and" of their own. A line that is a whole sentence comes after the list.
  const sentences = plan.ready.filter((line) => line.endsWith('.'));
  const things = plan.ready.filter((line) => !line.endsWith('.'));
  return { ready: [`${things.join('; ')}.`, ...sentences].join(' '), who: plan.who, notBuilt: plan.built ? undefined : plan.why };
}

/* ---- the steps ---- */

const root = (name: string): Thing => thingOf(name, 'cards', 'root');

const newCard = (name: string, role: 'root' | 'day'): MadeStep => ({
  step: { kind: 'new-card', part: 0, title: `Make ${name} ready`, needs: 'a new card and 1 touch', card: name, role, colour: colourOf(name), nth: 1 },
});

interface Touch {
  run: ChangesRun;
  title: string;
  needs: string;
  lines: MadeLine[];
  card?: string;
  only?: boolean;
  /** The key that signs, when it lives in no card. */
  key?: Thing;
  about?: string[];
  /** The step ends a key: what happens after the yes, and the name that is typed. */
  ends?: { sure: string[]; name: string };
  done?: (world: World) => void;
}
const touch = ({ run, title, needs, lines, card, only, key, about, ends, done }: Touch): MadeStep => {
  const touches = touchesOf(lines);
  return {
    step: { kind: 'touch', part: 0, title, needs, run, card, cards: [...new Set(touches)], only: only ?? false, touches: touches.length, beside: key && { thing: key, signs: true }, about, sure: ends?.sure },
    lines,
    asks: ends && ((pins): Ask => ({ kind: 'end', pins, name: ends.name })),
    done,
  };
};

/** The step "Publish" of a key: the id of the key is the address of its page. */
const publish = (key: MadeKey, sends: Omit<Sends, 'id'>): MadeStep => publishStep({ id: `${key.owner}/${key.way === 'gpg' ? 'main' : `${key.way}-main`}`, ...sends });
/** The first copy was written while the keys were made. */
const newFiles: MadeStep = { step: { kind: 'files', part: 0, title: 'Save the new files that can end a key', needs: 'the second of your two places', isNew: true, second: true } };
/** A new key in a file: the key and the file that can end it go to both places at once. */
const newKeyFile = (title: string): MadeStep => ({ step: { kind: 'files', part: 0, title, needs: 'your two places for files', isNew: true } });
/** The page of the area "root", for any two root cards. */
const putAway = (cards: string[]): MadeStep => ({ step: { kind: 'root-away', part: 0, title: 'Put the root cards away', needs: 'two different places', cards } });
/** The page of the area "root" for a root that exists: `signer` is the root key that stays, and gives the drawing its colour. */
const certificate = (name: string, signer: string): MadeStep => ({
  step: { kind: 'root-certificate', part: 0, title: 'Take your new root certificate', needs: 'a place for a file', colour: colourOf(signer), both: true, newOf: name },
});
/** `lost`: the other card of the pair, when it is the one that was lost. */
const back = (world: World, card: string, lost?: string): Part => {
  const mate = partnerOf(world, card);
  return {
    title: `Put ${card} back`,
    does: 'In its place.',
    steps: [{ step: { kind: 'card-back', part: 0, title: `Put ${card} back in its place`, needs: 'its place', card, apartFrom: mate === lost ? undefined : mate } }],
  };
};

/** Makes a day-to-day card and its keys. `by` is the main key that signs: a card, or a key that signs by itself. */
function dayCard(name: string, by: { name: string; place: Place }, about?: string[], short = false): MadeStep[] {
  const soft = by.place !== 'cards';
  const r = by.name;
  const lines = dayLines(name, by, short);
  const { length } = touchesOf(lines);
  return [
    newCard(name, 'day'),
    touch({
      run: 'day-keys-below',
      title: `Make the keys of ${name}`,
      needs: `${soft ? name : `${name} and ${r}`}, about ${length} touches, ${length > 4 ? 3 : 2} minutes`,
      lines,
      card: name,
      key: soft ? thingOf(r, by.place, 'root') : undefined,
      about,
    }),
  ];
}

/* ---- a card is lost or stolen ---- */

function endCard(world: World, name: string, why: 'lost' | 'main-key'): void {
  world.areas.changes.gone[name] = { why, day: now(world) };
  const card = world.cards.find((c) => c.name === name);
  if (card && why === 'lost') Object.assign(card, { lost: true, plugged: false });
  const { oldLogins } = world.areas.changes;
  if (card?.role === 'day' && why === 'lost' && !oldLogins.includes(name)) oldLogins.push(name);
}

function lostDayCard(world: World, key: MadeKey, name: string): Draft {
  const [signer = ''] = key.main;
  const soft = key.place !== 'cards';
  const mains = key.main.length > 1 ? 'Your main keys' : 'Your main key';
  const [fresh = ''] = freeNames(world, 'day', 1);
  const lists = fromLists({ goal: 'lost-card', key: 'gpg', place: key.place, dailyCards: 1, lost: '{daily-1}' }, { '{root-1}': signer, '{daily-1}': name, '{new-daily-1}': fresh });
  return {
    id: 'lost-card',
    title: 'A card is lost or stolen',
    way: 'gpg',
    place: key.place,
    lead: `After this everybody can see that the keys of ${name} are ended. ${mains} and your other cards stay as they are.`,
    parts: [
      {
        title: `End the keys of ${name}`,
        does: soft ? 'Your main key signs this. No touches. This cannot be taken back.' : `You need ${signer} and its PIN. 3 touches. This cannot be taken back.`,
        steps: [
          touch({
            run: 'end-day-keys',
            title: `End the keys of ${name}`,
            needs: soft ? 'your yes' : `${signer} and its PIN, 3 touches`,
            lines: soft ? [] : endDayLines(signer),
            card: name,
            key: soft ? thingOf(signer, key.place, 'root') : undefined,
            ends: {
              name: nameOf(key),
              sure: [
                `The keys of ${name} are ended, with the date of today.`,
                'ritueel publishes this, so that everybody can see that these keys must not be trusted any more.',
                `${mains} and your other cards stay as they are.`,
              ],
            },
            done: (w) => {
              endCard(w, name, 'lost');
              note(w, `Keys of ${name} ended, because the card was lost.`);
              const at = keysOf(w).find((k) => sameKey(k, key));
              if (at) setKey(w, at, { days: at.days.filter((d) => d !== name), ended: [...at.ended, name] });
            },
          }),
        ],
      },
      {
        title: 'New card',
        does: 'Make a new day-to-day card, now or later.',
        steps: [{ step: { kind: 'new-card-now', part: 0, title: 'Make a new day-to-day card', needs: 'a new card, now or later', card: name, here: soft ? undefined : signer } }],
      },
      ...(soft ? [] : [back(world, signer)]),
    ],
    ready: lists?.ready ?? (soft ? 'your passphrase.' : `${signer} and its PIN.`),
    who: [{ text: `${lists?.who ?? 'Others fetch your public key again.'} Take the old login key off each server.` }],
    notBuilt: lists?.notBuilt,
    guide: guideOf('lost-card'),
  };
}

/** The steps that a new day-to-day card adds, when the person wants it now. The card is in use when its keys are made. */
export function newDaySteps(world: World, part: number): MadeStep[] {
  const key = keysOf(world).find((k) => k.owner === 'me' && k.way === 'gpg');
  const [name = ''] = freeNames(world, 'day', 1);
  if (!key) return [];
  const steps = [...dayCard(name, { name: key.main[0] ?? '', place: key.place }), publish(key, { which: 'new-day', main: key.main[0] ?? '', names: [name] })];
  const made = steps[1];
  if (made) made.done = (w) => addDay(w, key, name);
  return steps.map((s) => place(s, part));
}

function addDay(world: World, key: MadeKey, name: string): void {
  const at = keysOf(world).find((k) => sameKey(k, key));
  if (at && !at.days.includes(name)) {
    setKey(world, at, { days: [...at.days, name] });
    note(world, `${name} added.`);
  }
}

/** The name of the part of a plan that belongs to one key. */
const partName = ({ key }: Held, many: boolean) =>
  many ? `${key.who}: ${{ gpg: 'GPG key', root: 'certificate root', software: 'software key' }[key.way]}` : { gpg: 'Your GPG key', root: 'Your certificate root', software: 'Your software key' }[key.way];

/**
 * A lost root card, once for the card: every key on it ends, for every owner, each with its own yes, and one new card takes
 * its place beside the card that is left.
 */
function lostRootCard(world: World, name: string): Draft | undefined {
  const mate = partnerOf(world, name);
  const { ends, stays, days } = lossOf(world, name);
  if (!mate || !ends.length) return undefined;
  const many = several(world);
  const [fresh = ''] = freeNames(world, 'root', 1);
  const of = (key: MadeKey) => (many ? ` of ${key.who}` : '');
  const what = (h: Held) => (h.old ? `${many ? 'the' : 'your'} old ${WAY_WORDS[h.key.way].key}${of(h.key)}` : h.key.way === 'root' ? `${many ? 'the' : 'your'} root key${of(h.key)}` : heldText(h, many));
  const gets = stays.map(({ key }) => (key.way === 'root' ? `a second root key${of(key)}` : `a new standby main key${key.way === 'software' ? ` of “${key.title}”` : of(key)}`));
  const daysOf = (h: Held) => (h.first && h.key.way === 'gpg' ? days.filter((d) => d.owner === h.key.owner) : []);
  const newDays = (h: Held) => {
    const fresh = daysOf(h).map((d) => d.fresh);
    return `The day-to-day keys go onto ${fresh.length > 1 ? `${count(fresh.length)} new day-to-day cards, ` : 'a new day-to-day card, '}${list(fresh)}.`;
  };
  const dayLine = (h: Held) => {
    const olds = daysOf(h).map((d) => d.old);
    return `${newDays(h)} A card has one place for each kind of key: ${list(olds)} ${olds.length > 1 ? 'keep their old keys, which end' : 'keeps its old keys, which end'} today.`;
  };

  const sure = (h: Held): string[] => {
    const lines = [`${capital(what(h))} ends today. ritueel uses the files that you saved, and ${mate} signs.`];
    if (h.old) return lines;
    lines.push(`A new card, ${fresh}, gets ${h.key.way === 'root' ? 'a second root key' : 'a new standby main key'}. ${mate} signs for it.`);
    if (daysOf(h).length) lines.push(`${mate} holds the published main key now. ${newDays(h)}`);
    if (h.first && h.key.way === 'software') lines.push(`${mate} holds the published main key now, and signs for the signing keys again.`);
    return lines;
  };
  const endSteps = ends.map((h) =>
    touch({
      run: 'end-card-key',
      title: `End ${what(h)} on ${name}`,
      needs: `${mate} and its PIN, one USB stick with the saved files, 1 touch`,
      lines: endLine(mate, 1),
      card: name,
      about: [what(h)],
      ends: { name: nameOf(h.key), sure: sure(h) },
      // The first yes that is given already means that the card is out of use.
      done: (w) => endCard(w, name, 'lost'),
    }),
  );
  const takeover = (h: Held): MadeStep[] => {
    if (h.key.way === 'gpg') return daysOf(h).flatMap((d) => dayCard(d.fresh, { name: mate, place: 'cards' }, [`${mate} holds your published main key now, and signs them.`], true));
    if (!h.first || h.key.way !== 'software' || !h.key.signs.length) return [];
    const keys = h.key.signs.map((s) => s.name);
    const lines = keys.length === 2 ? bindLines(mate, keys, 1) : bindLines(mate, [list(keys)], 2);
    return [touch({ run: 'sign-below', title: `${mate} signs for your signing keys`, needs: `${mate}, 2 touches`, lines, about: keys })];
  };
  const makeRoot = [
    newCard(fresh, 'root'),
    touch({
      run: 'root-card-keys',
      title: `Make the keys of ${fresh}`,
      needs: `${fresh} and ${mate}, about ${stays.length > 1 ? 12 : 6} touches`,
      lines: rootCardLines(fresh, mate, stays.slice(0, 2).map((h) => h.key.way)),
      card: fresh,
      about: gets,
    }),
  ];

  /** What others see of one key: the end of the lost main key, the new standby, and the day-to-day keys that are signed again. */
  const publishLost = (h: Held): MadeStep => {
    const daily = daysOf(h);
    const lost = { card: name, standby: fresh, took: h.first, ended: daily.map((d) => d.old), days: daily.map((d) => d.fresh), owner: many ? h.key.who : undefined };
    return publish(h.key, { which: 'lost-card', main: mate, names: [mate], lost });
  };

  const parts: Part[] = [
    {
      title: `End the keys of ${name}`,
      does: [
        `${ends.length > 1 ? `${capital(count(ends.length))} keys end` : 'One key ends'}: ${list(ends.map((h) => heldText(h, many)))}.`,
        `ritueel uses the files that you saved, and ${mate} signs. You need one of your two USB sticks, and ${mate} with its PIN.`,
        ends.length > 1 ? 'ritueel asks for a yes for each key: you type the name that it belongs to.' : '',
        'This cannot be taken back.',
      ]
        .filter(Boolean)
        .join(' '),
      steps: endSteps,
    },
  ];
  const [only] = stays;
  const newRoot = `A new card, ${fresh}, gets ${list(gets)}. ${mate} signs for ${gets.length > 1 ? 'them' : 'it'}. About ${stays.length > 1 ? 12 : 6} touches.`;
  if (!only) parts.push(back(world, mate, name));
  else if (stays.length === 1) {
    const { key, first } = only;
    if (first && key.way !== 'root') parts.push({ title: `${mate} takes over`, does: `${mate} holds the published main key${of(key)} now.${daysOf(only).length ? ` ${dayLine(only)}` : ''}`, steps: takeover(only) });
    parts.push({ title: 'New root card', does: newRoot, steps: makeRoot });
    if (key.way === 'root') {
      parts.push({ title: 'Save', does: 'ritueel saves the new files that can end a key.', steps: [newFiles] });
      parts.push({ title: 'Root certificate', does: `Take the new file. It holds ${mate} and ${fresh}, and no longer ${name}. Every machine needs it.`, steps: [certificate(key.title, mate)] });
    } else parts.push({ title: 'Save and publish', does: `ritueel saves the new files that can end a key. It publishes what changed${of(key)}.`, steps: [newFiles, publishLost(only)] });
    parts.push({ title: 'Put away', does: 'Both root cards, in two different places.', steps: [putAway([mate, fresh])] });
  } else {
    // More than one valid key: after the new card, one part for each key says what happens and who must act.
    parts.push({ title: 'New root card', does: newRoot, steps: makeRoot });
    parts.push({ title: 'Save', does: 'ritueel saves the new files that can end a key, on your two USB sticks.', steps: [newFiles] });
    for (const h of stays) {
      const { key, first } = h;
      const does =
        key.way === 'root'
          ? `Take the new root certificate file. It holds ${mate} and ${fresh}, and no longer ${name}. Your machines already trust the root key of ${mate}; later every machine needs the new file.`
          : first
            ? `${mate} holds the published main key now. ${daysOf(h).length ? `${dayLine(h)} ` : ''}${key.way === 'software' && key.signs.length ? 'It signs for the signing keys again. ' : ''}ritueel publishes what changed. Everybody who ${key.way === 'software' ? 'checks the releases' : 'trusts the key'} gets the public key of ${mate}.`
            : `The standby was on ${name}. The published main key stays on ${mate}. ritueel publishes what changed. Nobody else must do anything.`;
      parts.push({ title: partName(h, many), does, steps: key.way === 'root' ? [certificate(key.title, mate)] : [...takeover(h), publishLost(h)] });
    }
    parts.push({ title: 'Put away', does: 'Both root cards, in two different places.', steps: [putAway([mate, fresh])] });
  }

  const single = !many && stays.length === 1 && ends.length === 1 ? only : undefined;
  const lists =
    single?.key.way === 'gpg'
      ? fromLists(
          { goal: 'lost-card', key: 'gpg', place: 'cards', dailyCards: days.length, lost: single.first ? '{root-1}' : '{root-2}' },
          { '{root-1}': single.key.main[0] ?? '', '{root-2}': single.key.main[1] ?? '', '{new-root}': fresh, ...Object.fromEntries(days.map((d, i) => [`{new-daily-${i + 1}}`, d.fresh])) },
        )
      : undefined;
  const newCards = [...(stays.length ? [fresh] : []), ...days.map((d) => d.fresh)];
  const ready = [`${mate} with its PIN`, 'one USB stick with the saved files', ...(newCards.length ? [newCards.length > 1 ? `${newCards.length} new cards, for ${list(newCards)}` : `a new card, for ${fresh}`] : [])];
  const owners = ownersOf(ends);
  /** For each owner in one line. Each part of the plan says it in full. */
  const whoOf = (owner: string): string => {
    const lines = stays
      .filter((h) => h.key.who === owner)
      .flatMap(({ key, first }) =>
        key.way === 'root'
          ? ['every machine needs the new root certificate file, later']
          : first
            ? [`everybody who ${key.way === 'software' ? 'checks the releases' : 'trusts the key'} gets the public key of ${mate}`]
            : [],
      );
    return lines.length ? `${lines.join('; ')}.` : 'nobody.';
  };
  return {
    id: 'lost-card',
    title: 'A card is lost or stolen',
    way: only?.key.way ?? ends[0]?.key.way ?? 'gpg',
    place: 'cards',
    lead: stays.length
      ? `After this every key on ${name} is ended, and a new card takes its place beside ${mate}. ${cardsText(1, days.length)}${owners.length > 1 ? ` ${name} holds keys of ${list(owners)}: this is done once for the card, with a yes for each key.` : ''}`
      : `After this every key on ${name} is ended. ${name} held only old keys: no new card is needed.`,
    parts,
    ready: lists?.ready ?? `${list(ready)}.`,
    who: stays.length
      ? owners.map((owner) => (many ? { owner, text: whoOf(owner) } : { text: capital(whoOf(owner)) }))
      : [{ text: 'Nobody, when everybody has your new public key or your new root certificate.' }],
    notBuilt: lists ? lists.notBuilt : 'A lost root card with these keys is not built yet.',
    guide: guideOf('lost-card'),
    finish: (w) => {
      for (const { key } of ends) {
        const at = keysOf(w).find((k) => sameKey(k, key));
        if (!at) continue;
        const under = days.filter((d) => d.owner === key.owner && key.way === 'gpg');
        const main = at.main.includes(name) ? [...at.main.filter((n) => n !== name), fresh] : at.main;
        const old = at.old && { ...at.old, main: at.old.main.filter((n) => n !== name) };
        setKey(w, at, {
          main,
          old: old?.main.length ? old : undefined,
          days: under.length ? under.map((d) => d.fresh) : at.days,
          ended: under.length ? [...at.ended, ...under.map((d) => d.old)] : at.ended,
        });
        for (const { old: day } of under) {
          endCard(w, day, 'main-key');
          delete w.areas.changes.lacks[day];
        }
      }
      note(w, `Keys of ${name} ended, because the card was lost.${stays.length ? ` ${fresh} made.` : ''}`);
    },
  };
}

/* ---- one more day-to-day card ---- */

function addCard(world: World, key: MadeKey): Draft {
  const [name = ''] = freeNames(world, 'day', 1);
  const [signer = ''] = key.main;
  const soft = key.place !== 'cards';
  const lists = fromLists({ goal: 'add-card', key: 'gpg', place: key.place }, { '{root-1}': signer, '{new-daily-1}': name });
  return {
    id: 'add-card',
    title: 'Add a key',
    way: 'gpg',
    place: key.place,
    lead: 'After this you have one more day-to-day card. Your other cards stay as they are.',
    parts: [
      {
        title: 'New card',
        does: soft ? `Make ${name} ready and make its keys. About 5 touches.` : `Make ${name} ready and make its keys. You need a new card and ${signer}. About 9 touches.`,
        steps: dayCard(name, { name: signer, place: key.place }),
      },
      { title: 'Publish', does: 'Publish the keys of the new card. This cannot be taken back.', steps: [publish(key, { which: 'new-day', main: signer, names: [name] })] },
      ...(soft ? [] : [back(world, signer)]),
    ],
    ready: lists?.ready ?? `a new card${soft ? '' : `, ${signer} and its PIN`}.`,
    who: [{ text: lists?.who ?? 'Others fetch your public key again. The new login key goes onto each server.' }],
    notBuilt: lists?.notBuilt,
    guide: guideOf('add-card'),
    yes: nameOf(key),
    finish: (w) => addDay(w, key, name),
  };
}

/* ---- a new key in the same or in another place ---- */

const FILE_RISK = (way: Way) =>
  `A file can be copied without a trace. Whoever has a copy and its passphrase can ${way === 'root' ? 'act as your root' : 'use your main key'}. ritueel opens the file on this computer: whoever controls this computer in that moment can copy the key.`;

function haveText(way: Way, to: Place): [string, string?] {
  const { key } = WAY_WORDS[way];
  if (to === 'cloud') return [`It holds your new ${key}, in the cloud key service. The service makes the key itself, and the key never leaves it. A copy is in a second region.`];
  if (to === 'file') return [`It holds your new ${key}, in a file locked with your passphrase. ritueel keeps backups in two places. A key in a file is replaced within three years.`];
  if (way === 'root') return ['A root card. It holds your new root key.', 'A root card. It holds a second new root key. Both are valid.'];
  return [`A root card. It holds your new ${key}, the one you publish. It stays locked away.`, `A root card. It holds a new standby ${key}, for the day the first card is lost. It stays in another place.`];
}

function replace(world: World, facts: MadeKey, want: Extract<ChangesWant, { goal: 'replace' }>): Draft {
  const { place: to, account } = want;
  const { way, place: from, main: olds, signs, services } = facts;
  const { key: word, keys: words } = WAY_WORDS[way];
  const soft = to !== 'cards';
  const oldSoft = from !== 'cards';
  const same = to === from;
  const names = to === 'cards' ? freeNames(world, 'root', 2) : [freeSoft(world, to)];
  const [a = '', b = ''] = names;
  const [old = ''] = olds;
  const days = freeNames(world, 'day', facts.days.length);
  const isRoot = way === 'root';
  const one = isRoot && !soft ? 'the new ones' : 'the new one';
  // A key in the cloud needs the page of the cloud account, a root needs its certificate page: the areas "places" and "root".
  const plays = way === 'gpg' && to !== 'cloud' && from !== 'cloud';
  const steps = (made: () => MadeStep[]) => (plays ? made() : undefined);
  const oldThing = thingOf(old, from, 'root');
  const newThing = thingOf(a, to, 'root');
  const others = [...new Set(olds.flatMap((n) => holds(world, n)).filter((h) => !h.old && !sameKey(h.key, facts)).map((h) => heldText({ ...h, first: true }, true)))];

  const parts: Part[] = [
    {
      title: soft ? `New ${word}` : 'New root cards',
      does:
        to === 'cloud'
          ? `${same ? (account === 'same' ? `In the same account as ${old}.` : 'Check the other cloud account.') : 'Check the cloud account.'} The cloud service makes the new ${word} itself. No touches.`
          : to === 'file'
            ? `ritueel makes the new ${word} in a ${same ? 'new ' : ''}locked file. No touches.`
            : `Make two new root cards and the two new ${words}. About 22 touches.`,
      steps: steps(() =>
        soft
          ? [
              {
                step: {
                  kind: 'by-itself',
                  part: 0,
                  title: `Make the new ${word}`,
                  needs: 'nothing. ritueel does it',
                  thing: newThing,
                  lead: 'In a file on this computer, locked with your passphrase.',
                  done: `Your new ${word} is made.`,
                  after: 'Only your passphrase opens the file.',
                  working: 'is being made',
                  ready: 'is made',
                },
                done: (w) => void w.soft.push(a),
              },
            ]
          : [
              ...(way === 'gpg' && !oldSoft ? [{ step: { kind: 'overlap-day' as const, part: 0, title: 'Choose the last day of the overlap', needs: 'a day', card: old, gpg: true } }] : []),
              newCard(a, 'root'),
              newCard(b, 'root'),
              touch({ run: 'new-main-keys', title: `Make the two new ${words}`, needs: `${a} and ${b}, about 20 touches, 5 minutes`, lines: pairLines([a, b], way), only: true }),
            ],
      ),
    },
    // The files come before the old key signs: the order of the lists.
    {
      title: 'Save',
      does: to === 'file' ? `ritueel saves the new ${word} in your two places, with the file that can end it.` : 'ritueel saves the new files that can end a key, in your two places.',
      steps: steps(() => [to === 'file' ? newKeyFile(`Save your new ${word} in two places`) : newFiles]),
    },
    {
      title: 'The old key signs',
      does: `The old ${word} signs for ${one}, so that whoever trusts the old key can trust ${one}. ${oldSoft ? 'No touches.' : `You need ${old} and its PIN. 2 touches.`}`,
      steps: steps(() => [
        oldSoft
          ? {
              step: {
                kind: 'by-itself',
                part: 0,
                title: `The old ${word} signs for ${one}`,
                needs: 'nothing. ritueel does it',
                thing: oldThing,
                lead: 'ritueel does this by itself. You need no card.',
                done: `The old ${word} has signed.`,
                after: `Whoever trusts the old key can now trust ${one}.`,
                working: 'signs',
                ready: 'has signed',
              },
            }
          : touch({ run: 'old-key-signs', title: `The old ${word} signs for ${one}`, needs: `${old} and its PIN, 2 touches`, lines: oldSignsLines(old, names), about: [word, one] }),
      ]),
    },
  ];
  if (days.length) {
    parts.push({
      title: days.length > 1 ? 'New day-to-day cards' : 'New day-to-day card',
      does: `Make ${list(days)} on ${days.length > 1 ? `${count(days.length)} new cards` : 'a new card'}, with keys signed by the new main key. A card has one place for each kind of key: ${list(facts.days)} ${facts.days.length > 1 ? 'keep their old keys' : 'keeps its old keys'}, until the old main key ends. About ${(soft ? 5 : 9) * days.length} touches.`,
      steps: steps(() => days.flatMap((d) => dayCard(d, { name: a, place: to }, ['Your new main key signs them.', 'your new main key']))),
    });
  }
  if (signs.length) {
    const keys = signs.map((s) => s.name);
    parts.push({
      title: signs.length > 1 ? 'Signing keys' : 'Signing key',
      does: `Your new main key signs for ${list(keys)}. ${signs.length > 1 ? 'Each signing key' : 'The signing key'} stays where it is. ${soft ? 'No touches.' : `${signs.length} ${signs.length > 1 ? 'touches' : 'touch'}.`}`,
      steps: steps(() => (soft ? [] : [touch({ run: 'sign-below', title: 'The new main key signs for your signing keys', needs: `${a}, ${signs.length} touches`, lines: bindLines(a, keys, 1), about: keys })])),
    });
  }
  if (services.length) {
    const many = services.length > 1;
    parts.push({
      title: many ? 'Services' : 'Service',
      does: `${many ? 'Each service sends' : `${services[0]?.name} sends`} a new request file, made with its same key. Your new ${word} signs ${many ? 'them' : 'it'}, and you take the answer ${many ? 'files' : 'file'} back.`,
    });
  }
  parts.push(
    isRoot
      ? { title: 'Root certificate', does: 'Take your new root certificate. Every machine that trusts your old root needs it before the old root ends.' }
      : { title: 'Publish', does: 'Publish your new main key. This cannot be taken back. Then take your new public key.', steps: steps(() => [publish(facts, { which: 'new-main', main: a, names: [a, ...days], oldSigns: true })]) },
  );
  if (!soft) {
    parts.push({
      title: 'Put away',
      does: `The new root cards go to two different places.${oldSoft ? '' : ` ${old} goes back to its place: you need it once more, on the day that you end the old key.`}`,
      steps: steps(() => [putAway(names)]),
    });
  } else if (!oldSoft) {
    const part = back(world, old);
    parts.push({ ...part, does: 'In its place. You need it once more, on the day that you end the old key.', steps: plays ? part.steps : undefined });
  } else parts.push({ title: 'Put away', does: 'The two USB sticks go back to their two places.' });

  const [first, second] = haveText(way, to);
  const have = [
    { thing: newThing, text: `${first}${same && to === 'cloud' ? ` It is in ${account === 'same' ? 'the same account as' : 'another account than'} ${old}.` : ''}` },
    ...(second ? [{ thing: root(b), text: second }] : []),
    ...(days.length
      ? [
          {
            thing: { ...thingOf(days[0] ?? '', 'cards', 'day'), name: list(days) },
            text: `${days.length > 1 ? 'New day-to-day cards. Each gets' : 'A new day-to-day card. It gets'} keys to sign, to log in and to open mail, signed by your new main key. ${list(facts.days)} ${facts.days.length > 1 ? 'keep their old keys' : 'keeps its old keys'}, until the old main key ends: a card has one place for each kind of key.`,
          },
        ]
      : []),
    ...services.slice(0, 1).map((s) => ({
      thing: { name: list(services.map((x) => x.name)), kind: 'certificate', role: 'sign', colour: colourOf(s.name) } satisfies Thing,
      text: `${services.length > 1 ? 'The same keys of your services. Each gets' : 'The same key of your service. It gets'} a certificate from your new root key.`,
    })),
    ...signs.slice(0, 1).map((s) => ({
      thing: { ...thingOf(s.name, s.place, 'sign'), name: list(signs.map((x) => x.name)) },
      text: `${signs.length > 1 ? 'The same signing keys. Each stays where it is' : 'The same signing key. It stays where it is'}, and your new main key signs for it.`,
    })),
  ];
  const oldText = `Your old ${word}. It signs for the new one, and stays valid until you end it, on a day that you choose.`;
  const lists = fromLists({ goal: 'replace', key: way, place: from, newPlace: to }, { '{root-1}': old });
  const ready = [
    ...(to === 'cards' ? ['two empty cards'] : to === 'cloud' && account !== 'same' ? [`${same ? 'another' : 'a'} cloud account that runs nothing else, with its two roles`] : []),
    ...(oldSoft ? (from === 'cloud' ? ['the sign-in to the cloud account of your old key'] : []) : [`${old} and its PIN`]),
    ...(days.length ? [`${days.length > 1 ? `${count(days.length)} empty cards` : 'an empty card'} for ${list(days)}`] : []),
    ...(services.length ? [`${services.length > 1 ? 'new request files' : 'a new request file'} from ${list(services.map((s) => s.name))}`] : []),
    'your two USB sticks',
  ];
  return {
    id: 'replace',
    title: `Make a new key${same ? { cards: ' on two new cards', cloud: account === 'same' ? ' in the same cloud account' : ' in another cloud account', file: ' in a new file' }[to] : ' in another place'}`,
    way,
    place: to,
    lead: `After this your new ${word} is in use, and the old one is still valid beside it. You end the old one later, on a day that you choose.`,
    result: {
      have,
      stays: [
        { thing: oldThing, text: oldText },
        ...olds.slice(1).map((n) => ({ thing: root(n), text: `${isRoot ? 'Your second old root key, also valid' : `Your old standby ${word}`}. It ends together with ${old}.` })),
        ...(facts.brought ? [{ thing: { name: 'old key', kind: 'old', role: 'old' } satisfies Thing, text: 'Your old GPG key also stays valid until you end it.' }] : []),
      ],
      cards: !soft || days.length ? cardsText(soft ? 0 : 2, days.length) : undefined,
      also: [
        isRoot
          ? 'For a while the old and the new root keys are valid. Every machine that trusts your old root needs your new root certificate before the old root ends.'
          : 'For a while both main keys are valid. Everybody who trusts the old one needs time to learn the new one.',
        ...(others.length ? [`${list(olds)} also hold ${list(others)}. ${others.length > 1 ? 'Those keys stay' : 'That key stays'} there.`] : []),
      ],
      // Said once, when a file is chosen, and not again for a new file after a file.
      risk: to === 'file' && !same ? FILE_RISK(way) : undefined,
    },
    parts,
    ready: `${list(ready)}.`,
    who: [
      {
        text: isRoot
          ? `Every machine needs your new root certificate before the old root ends.${services.length ? ' Each service installs its new certificate.' : ''}`
          : `Everybody who ${way === 'software' ? 'checks your releases' : 'trusts your old main key'} gets your new public key and trusts it.${days.length ? ' The new login key goes onto each server.' : ''}`,
      },
    ],
    notBuilt: lists?.notBuilt,
    guide: guideOf('replace'),
    yes: nameOf(facts),
    finish: (w) => {
      const at = keysOf(w).find((k) => sameKey(k, facts));
      if (!at) return;
      setKey(w, at, { place: to, main: names, days, old: { place: from, main: olds, days: at.days } });
      // What was sent to the key servers has its own line.
      note(w, `New ${word} made: ${list(names)}. ${old} signed for it.`);
    },
  };
}

/* ---- the end of an old key ---- */

function endOld(world: World, key: MadeKey, brought: boolean): Draft | undefined {
  const old = key.old;
  const end = brought ? key.brought?.end : old?.end;
  if (brought ? !key.brought : !old) return undefined;
  const today = world.areas.changes.today;
  const isRoot = key.way === 'root';
  const word = brought ? 'GPG key' : oldWord(key);
  const names = old?.main ?? [];
  const [o = ''] = names;
  const soft = brought || old?.place !== 'cards';
  const shared = !brought && !soft && names.some((n) => holds(world, n).some((h) => !(h.old && sameKey(h.key, key))));
  const early = !end || number(end) > number(today);
  const sure = brought
    ? ['Your old GPG key ends today.', 'ritueel publishes this. Everybody can see that only your new main key counts.', 'Your new keys and your cards stay as they are. You can still open old mail with the old key.']
    : isRoot
      ? [
          names.length > 1 ? `The old root keys ${list(names)} end today.` : `The old root key ${o} ends today.`,
          'A machine that has only the old root certificate stops trusting your services.',
          `Your new root ${key.place === 'cards' ? 'keys' : 'key'} and the certificates of your services stay as they are.`,
        ]
      : [
          `The old main key ${o} ends today.`,
          'ritueel publishes this. Everybody can see that only your new main key counts.',
          old?.days.length ? 'The keys on your old day-to-day cards end with it. Your new cards stay as they are.' : 'Your new main key and the keys below it stay as they are.',
        ];
  const lists = fromLists({ goal: 'end', key: key.way, place: old?.place ?? 'file' }, {});
  const signer = shared
    ? [back(world, o)]
    : soft
      ? []
      : [
          {
            title: 'Old cards',
            does: 'They hold no valid key after this. ritueel does not erase them.',
            steps: [{ step: { kind: 'old-cards', part: 0, title: 'Mark the old cards', needs: 'a pen', cards: names } }],
          } satisfies Part,
        ];
  return {
    id: 'end',
    title: 'End an old key',
    way: key.way,
    place: old?.place ?? 'file',
    lead: brought
      ? 'After this only your new main key counts. Everybody can see that your old GPG key is ended.'
      : isRoot
        ? `After this only your new root ${key.place === 'cards' ? 'keys count' : 'key counts'}. A machine that has only the old root certificate trusts nothing new.`
        : 'After this only your new main key counts. Everybody can see that the old one is ended.',
    warn: early
      ? `${end ? `You chose ${dayText(end)}, and today is ${dayText(today)}.` : 'You have not chosen a day yet.'} ${isRoot ? 'A machine that does not have your new root certificate yet stops trusting your services when your old root ends.' : 'Whoever has not learned your new main key yet cannot check what you sign after the old one ends.'}`
      : undefined,
    parts: [
      {
        title: brought ? 'End the old GPG key' : 'End the old key',
        does: brought
          ? 'ritueel publishes the end of your old GPG key. No card and no touches. This cannot be taken back.'
          : `${isRoot && names.length > 1 ? `${o} signs the end of both old root keys.` : `The old ${word} signs its own end.`} ${soft ? 'No touches.' : `You need ${o} and its PIN. 3 touches.`} This cannot be taken back.`,
        steps: [
          touch({
            run: 'end-old-key',
            title: `End the old ${word}`,
            needs: soft ? 'your yes' : `${o} and its PIN, 3 touches`,
            lines: soft ? [] : endLine(o, 3),
            key: brought ? { name: 'old key', kind: 'old', role: 'old', colour: 'slate' } : soft ? thingOf(o, old?.place ?? 'file', 'root') : undefined,
            about: [word],
            ends: { name: nameOf(key), sure },
            done: (w) => {
              const at = keysOf(w).find((k) => sameKey(k, key));
              if (!at) return;
              if (brought) {
                setKey(w, at, { brought: undefined });
                return note(w, 'Old GPG key ended.');
              }
              // The day-to-day keys that the old main key signed end with it. The old cards are kept as they are.
              for (const day of old?.days ?? []) if (!w.areas.changes.gone[day]) endCard(w, day, 'main-key');
              if (!shared && !soft) for (const n of names) w.areas.changes.gone[n] = { why: 'main-key', day: now(w) };
              setKey(w, at, { old: undefined, ended: [...at.ended, ...(old?.days ?? [])] });
              note(w, `Old ${word} ended: ${list(names)}.`);
            },
          }),
        ],
      },
      ...signer,
    ],
    ready: brought ? 'nothing but your yes.' : soft ? (old?.place === 'cloud' ? 'the sign-in to the cloud account of your old key.' : 'your passphrase.') : `${o} and its PIN.`,
    who: [{ text: isRoot ? 'Nobody, when every machine has your new root certificate.' : (lists?.who ?? 'Nobody, when everybody has your new key.') }],
    notBuilt: lists?.notBuilt ?? 'This is not built yet.',
    guide: guideOf('end'),
  };
}

/* ---- a certificate root on cards: one more key, and the end of a replaced one ---- */

function replaceRootKey(world: World, key: MadeKey, old: string): Draft | undefined {
  if (!key.main.includes(old)) return undefined;
  const [fresh = ''] = freeNames(world, 'root', 1);
  const three = key.main.length >= 3;
  const parts: Part[] = [
    {
      title: 'New root card',
      does: three
        ? 'Your root has three keys. End one before you add another.'
        : `A new card, ${fresh}, gets a new root key. Your root keys that are there sign for it. Until a day that you choose, ${old} signs too.`,
      steps: three
        ? undefined
        : [
            newCard(fresh, 'root'),
            { step: { kind: 'overlap-day', part: 0, title: 'Choose the last day', needs: 'a day', card: old } },
            touch({
              run: 'add-root-key',
              title: 'Make the new root key',
              needs: `${fresh} and ${old}, about 6 touches`,
              lines: rootCardLines(fresh, old, ['root']),
              card: fresh,
            }),
          ],
    },
    { title: 'Save', does: 'ritueel saves the new file that can end the key.', steps: three ? undefined : [newFiles] },
    { title: 'Root certificate', does: `Take the new file. It holds the certificates of your root keys, with ${fresh}. Every machine needs it before ${old} ends.`, steps: three ? undefined : [certificate(key.title, old)] },
    { title: 'Put away', does: 'The root cards, in different places.', steps: three ? undefined : [putAway([old, fresh])] },
  ];
  return {
    id: 'replace',
    title: 'Replace a root key',
    way: 'root',
    place: 'cards',
    lead: `A new root key on a new card, beside the ones that are there. ${old} keeps its key until you end it, after the day that you choose.`,
    parts,
    why: three ? 'Your root has three keys. End one before you add another.' : undefined,
    ready: 'a new card; your root cards and their PINs; two places for files.',
    who: [{ text: 'Your machines need the new files of your root.' }],
    guide: guideOf('replace'),
    finish: (w) => {
      setKey(w, key, { main: [...key.main, fresh] });
      w.areas.changes.replaced.push(old);
      note(w, `New root key on ${fresh}, beside ${old}.`);
    },
  };
}

function endRootKey(world: World, key: MadeKey): Draft {
  const old = world.areas.changes.replaced.find((name) => key.main.includes(name));
  const stays = key.main.filter((name) => name !== old);
  const [signer = ''] = stays;
  const why = 'No root key here was replaced. Replace one first.';
  return {
    id: 'end',
    title: 'End a root key',
    way: 'root',
    place: 'cards',
    lead: old
      ? `The root key on ${old} goes off the list of your root. The other keys stay. In “Try it” no time passes: this plan takes its last day as over.`
      : 'A root key ends after it was replaced and its last day is over.',
    warn: old ? 'This cannot be taken back. ritueel cannot see which machines still trust only the certificate of this key.' : undefined,
    why: old ? undefined : why,
    parts: old
      ? [
          {
            title: 'End the old root key',
            does: `${signer} signs the new list of your root. This cannot be taken back.`,
            steps: [
              touch({
                run: 'end-root-key',
                title: `End the root key on ${old}`,
                needs: `${signer} and its PIN, 1 touch`,
                lines: endLine(signer, 1),
                card: old,
                about: ['root key'],
                ends: { name: nameOf(key), sure: [`The root key on ${old} ends today.`, `A machine that trusts only the certificate of ${old} stops trusting your services.`, 'Your other root keys stay.'] },
              }),
            ],
          },
          { title: 'Put away', does: 'The root cards, in different places.', steps: [putAway(stays)] },
        ]
      : [{ title: 'End the old root key', does: why }],
    ready: 'your root cards that stay, and their PINs.',
    who: [{ text: 'Nobody, when every machine has your new root certificates.' }],
    guide: guideOf('end'),
    finish: (w) => {
      if (!old) return;
      setKey(w, key, { main: stays });
      w.areas.changes.replaced = w.areas.changes.replaced.filter((name) => name !== old);
      w.areas.changes.gone[old] = { why: 'main-key', day: now(w) };
      note(w, `Root key of ${old} ended.`);
    },
  };
}

/* ---- goals that are a plan to read ---- */

type Read = Pick<Draft, 'lead' | 'parts' | 'ready' | 'who'> & Partial<Draft>;
const toRead = (id: string, way: Way, at: Place, draft: Read): Draft => ({ id, title: '', way, place: at, ...draft });

function renew(key: MadeKey): Draft {
  const { way, place: at } = key;
  const [a = '', b = ''] = key.main;
  const soft = at !== 'cards';
  const lists = fromLists({ goal: 'renew', key: way, place: at }, { '{root-1}': a, '{root-2}': b });
  const common = { ready: lists?.ready ?? '', who: [{ text: lists?.who ?? '' }], notBuilt: lists?.notBuilt, guide: guideOf('renew') };
  if (way === 'root') {
    return toRead('renew', way, at, {
      ...common,
      lead: 'After this the certificates of your services are valid for 13 more months, and your root for three more years.',
      parts: [
        { title: 'New dates', does: `ritueel gives your root a new last day. ${soft ? 'No touches.' : 'You need the root cards and their PINs.'}` },
        { title: 'Certificates of your services', does: 'Your root signs a new certificate for each service, valid for 13 months.' },
        { title: 'Root certificate', does: 'Take the new file: the same key, with a later last day. Your machines need it before the old file ends, not at once.' },
        ...(soft ? [] : [{ title: 'Put the cards back', does: 'In their places.' }]),
      ],
    });
  }
  const below = way === 'software' ? 'signing keys' : 'day-to-day keys';
  return toRead('renew', way, at, {
    ...common,
    lead: `After this your ${below} are valid for 13 more months${way === 'gpg' ? '. Your main key is extended only when it would end before them.' : ', and your main key for three more years.'}`,
    parts: [
      { title: 'New dates', does: `ritueel gives every key a new last day. ${soft ? 'No touches.' : `You need ${a} and its PIN. 3 touches.`}` },
      way === 'software'
        ? { title: 'Keyring file', does: 'ritueel saves a new keyring file. You publish it in place of the old one.' }
        : { title: 'Publish', does: 'Publish the new dates. This cannot be taken back.' },
      ...(soft ? [] : [{ title: `Put ${a} back`, does: 'In its place.' }]),
    ],
  });
}

function practise(way: Way): Draft {
  const isRoot = way === 'root';
  const root1 = freeNamesFor(isRoot);
  // A practice needs an old key too: a test key takes its place, and ritueel makes it.
  const lists = fromLists({ goal: 'practise', key: way, place: 'cards', dailyCards: way === 'gpg' ? 1 : 0, oldKey: way === 'gpg' }, root1);
  const cards = isRoot ? 'Two' : 'Three';
  return toRead('practise', way, 'cards', {
    lead: 'Only for spare cards. Every key is marked TEST ONLY, nothing is sent to a server, and the files are kept apart from your real keys. A card in use, or a card that holds any key, is refused. Without cards, use “Try it” on the website.',
    parts: [
      { title: 'Test cards', does: `${cards} spare cards that you keep for this. ritueel refuses your real cards.` },
      isRoot
        ? { title: 'The same four parts', does: 'Name, root cards, root certificate, put away.' }
        : { title: 'The same five parts', does: way === 'software' ? 'Project, root cards, signing key, public key, put away.' : 'Old key, root cards, day-to-day card, public key, put away.' },
      isRoot ? { title: 'Nothing to rely on', does: 'Use the certificate of the test root on test machines only.' } : { title: 'No publishing', does: 'At the end ritueel shows what it would publish.' },
    ],
    ready: isRoot || !lists ? `${cards.toLowerCase()} spare cards.` : lists.ready,
    who: [{ text: lists?.who ?? 'Nobody.' }],
    notBuilt: lists?.notBuilt,
    guide: guideOf('practise'),
  });
}
/** The names of the spare cards say what they are for. */
const freeNamesFor = (isRoot: boolean): Names => (isRoot ? {} : { '{root-1}': 'the first root card', '{root-2}': 'the second root card', '{daily-1}': 'the day-to-day card' });

function cardUp(card: string, lacks: string): Draft {
  return toRead('card-up', 'gpg', 'cards', {
    lead: `After this ${card} has ${lacks}, like your other cards. Its other keys stay as they are.`,
    parts: [
      { title: `Plug in ${card}`, does: 'ritueel reads which keys the card has. It needs no PIN for that.' },
      { title: capital(lacks), does: 'ritueel puts it on the card, from its locked backup. You need your passphrase and the GPG PIN of the card.' },
    ],
    ready: `${card}, its GPG PIN and your passphrase.`,
    who: [{ text: 'Nobody.' }],
    guide: guideOf('renew'),
  });
}

function stolen(key: MadeKey, name: string, service: boolean): Draft {
  const { way, place: at } = key;
  const [a = ''] = key.main;
  const opens = at === 'cards' ? `${a} and its PIN` : at === 'cloud' ? 'the sign-in to the cloud account of your key' : 'your passphrase';
  if (service) {
    const runsOut = key.services.find((s) => s.name === name)?.until;
    return toRead('stolen', way, at, {
      lead: `After this the certificate of ${name} is ended, and ${name} has a certificate for a new key. Your root stays as it is.`,
      parts: [
        {
          title: 'End its certificate',
          does: `Your root ends the certificate of ${name}, as stolen, and ritueel writes the new list of ended certificates. ${at === 'cards' ? 'You need the root card that signed this certificate: ritueel names it. If that card is lost, say first that the card is lost.' : 'This cannot be taken back.'}`,
        },
        { title: 'A new key for the service', does: `On ${name}: make a new key and a new request file. ritueel cannot do that: it does not hold the key of a service.` },
        { title: 'Sign for the new key', does: 'The same steps as “Sign an intermediate”, with the new request file.' },
      ],
      ready: `${at === 'cards' ? `the root card that signed the certificate of ${name}, with its PIN` : opens}, and the new request file of ${name}.`,
      who: [
        {
          text: `Every machine that talks to ${name} needs the new list of ended certificates. A machine that does not read it trusts the stolen key until its certificate runs out, on ${runsOut ? dayText(runsOut) : SHORT}. ${name} installs its new certificate.`,
        },
      ],
      notBuilt: 'This is not built yet.',
      guide: guideOf('lost-card'),
    });
  }
  return toRead('stolen', way, at, {
    lead: `After this everybody can see that ${name} is ended, and a new signing key signs in its place. Your main key stays as it is.`,
    warn: way === 'software' ? `${name} is ended as stolen: others then distrust every release that it signed, also your good ones. Sign again each release that people still use, and tell them to fetch it again.` : undefined,
    parts: [
      { title: `End ${name}`, does: `Your main key ends ${name}, as stolen. This cannot be taken back.` },
      { title: 'New signing key', does: 'ritueel makes a new one in the same kind of place, and your main key signs for it.' },
      { title: 'Publish', does: 'Publish what changed. This cannot be taken back.' },
    ],
    ready: `${opens}.`,
    who: [{ text: `Others fetch your public key again. Your ${way === 'software' ? 'release ' : ''}workflow gets the new signing key.` }],
    notBuilt: 'This is not built yet.',
    guide: guideOf('lost-card'),
  });
}

/* ---- a signing key in AWS KMS for a software key that is there ---- */

function addSigningKey(world: World, key: MadeKey): Draft {
  const [a = ''] = key.main;
  const made = key.signs.find((s) => s.place === 'cloud');
  const [name = ''] = made ? [made.name] : freeNames(world, 'sign', 1);
  return {
    id: 'signing-key',
    title: 'Add a signing key',
    way: 'software',
    place: key.place,
    lead: made
      ? `${name} is made already. Nothing new is made: you see what your release workflow needs, and save the keyring file again.`
      : 'After this your release workflow can sign with a key in AWS KMS, under your main key. Your main key stays as it is.',
    warn: 'This was never run against the real AWS KMS.',
    parts: made
      ? [
          { title: 'What the workflow needs', does: 'The key, the Region and the signing role, to copy by hand.' },
          { title: 'Keyring file', does: 'Save the file that checks your releases. You publish it yourself.' },
        ]
      : [
          {
            title: 'Signing key',
            does: `You say the account, the Region and three roles, and sign in with the admin role. AWS KMS makes the key, and ${a} signs for it with one touch. AWS asks about USD 1 a month for the key.`,
            steps: signingKeySteps(0, a, thingOf(name, 'cloud', 'sign'), () => nameOf(key)),
          },
          {
            title: 'Keyring file',
            does: 'Save the file that checks your releases: it holds the new signing key now.',
            steps: [{ step: { kind: 'keyring', part: 0, title: 'Save the file that checks your releases', needs: 'a place for a file' } }],
          },
        ],
    ready: made ? 'nothing.' : `an AWS account with three roles, the sign-in to AWS, ${a} and its PIN.`,
    who: [{ text: 'Nobody. You publish the new keyring file.' }],
    guide: 'openpgp-sign-releases',
    finish: made
      ? undefined
      : (w) => {
          const at = keysOf(w).find((k) => sameKey(k, key));
          if (at) setKey(w, at, { signs: [...at.signs, { name, place: 'cloud' }] });
        },
  };
}

/* ---- keys that were found on a key server ---- */

const OLD_MAIL = 'An ended encryption key still opens old mail: keep the key, its backup and its card.';

/** The same as the program: add the keys that the person made, and end those that they do not use or lost. */
function foundKeys(world: World, key: MadeKey): Draft | undefined {
  const id = `${key.owner}/main`;
  const all = olderOf(world, id).found?.keys ?? [];
  const added = all.filter((one) => one.made === true);
  const ended = all.filter((one) => one.why && one.which !== 'ended');
  // A main key that somebody else can use is another step.
  if (all.some((one) => one.made === false) || !(added.length + ended.length)) return undefined;
  const [signer = ''] = key.main;
  // Only the end of a key is signed by a root card.
  const card = ended.length && key.place === 'cards' ? signer : '';
  const words = (one: { name: string; key: string }) => `${one.name}, ${one.key}`;
  const encrypts = ended.some((one) => one.name.includes('encrypt'));
  const title = !ended.length ? 'Add keys to your public key' : added.length ? 'Add and end keys' : 'End keys';
  const some = (n: number, one: string, more: string) => `${n} ${n === 1 ? one : more}`;
  const touches = some(ended.length, 'touch', 'touches');
  const does = [
    added.length ? `Add ${some(added.length, 'key', 'keys')} that you made.` : '',
    ended.length ? `End ${some(ended.length, 'key', 'keys')}.` : '',
    card ? `You need ${card} and its PIN. ${touches}.` : 'No card and no touch.',
  ].filter(Boolean);
  const sure = [
    ...added.map((one) => `Added: ${words(one)}. You say that you made it.`),
    ...ended.map((one) => `Ended: ${words(one)}: ${one.why === 'lost' ? 'it is lost or stolen' : 'you do not use it any more'}.`),
    ...(encrypts ? [OLD_MAIL] : []),
    'Others see it when you publish your public key, later in this plan.',
  ];
  const parts: Part[] = [
    {
      title,
      does: does.join(' '),
      steps: [
        touch({
          run: 'change-keys',
          title,
          needs: card ? `${card} and its PIN, ${touches}` : 'your yes',
          lines: card ? endLine(card, ended.length) : [],
          ends: { name: nameOf(key), sure },
          // what was found and said is about the public key as it was
          done: (w) => setSent(w, id, { older: undefined }),
        }),
      ],
    },
    { title: 'Publish', does: 'Publish your public key again. This cannot be taken back.', steps: [publish(key, { which: 'found-keys', main: card, names: [...added, ...ended].map(words) })] },
  ];
  return {
    id: 'found-keys',
    title: 'Your older keys',
    way: 'gpg',
    place: key.place,
    lead: 'Your public key changes as you decided. A key that ends stays in it, marked as ended.',
    warn: encrypts ? `${OLD_MAIL} After you publish the change, it cannot be taken back.` : 'After you publish it, this cannot be taken back.',
    ready: card ? `${card} and the PIN.` : 'your yes.',
    who: [],
    guide: 'main-keys-on-cards',
    parts: card ? [...parts, back(world, card)] : parts,
  };
}

/* ---- all of them ---- */

/** Signing an intermediate is written in sign.ts. */
function draftOf(world: World, want: Exclude<ChangesWant, { goal: 'sign' }>): Draft | undefined {
  if (want.goal === 'practise') return practise(want.way);
  const keys = keysOf(world);
  if (want.goal === 'lost-card' || want.goal === 'lost-root' || want.goal === 'card-up') {
    const { name = '', role } = world.cards.find((c) => c.id === want.card) ?? {};
    if (!name || world.areas.changes.gone[name]) return undefined;
    if (want.goal === 'card-up') {
      const lacks = world.areas.changes.lacks[name];
      return lacks ? cardUp(name, lacks) : undefined;
    }
    if (role === 'root') return lostRootCard(world, name);
    const key = keys.find((k) => k.way === 'gpg' && k.days.includes(name));
    return key && lostDayCard(world, key, name);
  }
  const [owner, tile = ''] = want.key.split('/');
  const way: Way = /^(root|service)-/.test(tile) ? 'root' : /^software(-|$)/.test(tile) ? 'software' : 'gpg';
  const own = keys.filter((k) => k.owner === owner);
  const key = own.find((k) => k.signs.some((s) => s.name === tile)) ?? own.find((k) => k.way === way);
  if (!key) return undefined;
  switch (want.goal) {
    case 'signing-key':
      return key.way === 'software' ? addSigningKey(world, key) : undefined;
    case 'found-keys':
      return foundKeys(world, key);
    case 'add-card':
      return key.way === 'gpg' ? addCard(world, key) : undefined;
    case 'renew':
      return renew(key);
    case 'replace':
      if (way === 'root' && key.place === 'cards' && want.card) return replaceRootKey(world, key, world.cards.find((c) => c.id === want.card)?.name ?? '');
      return key.old ? undefined : replace(world, key, want);
    case 'end':
      return tile === 'root-main' ? endRootKey(world, key) : endOld(world, key, tile === 'brought');
    case 'stolen': {
      if (tile === 'brought') return endOld(world, key, true);
      const service = tile.startsWith('service-');
      const name = service ? tile.slice('service-'.length) : tile;
      return key.signs.some((s) => s.name === name) || key.services.some((s) => s.name === name) ? stolen(key, name, service) : undefined;
    }
  }
}

export function preview(world: World, want: ChangesWant): ChangesPreview {
  if (want.goal === 'sign') return sign.preview(world, want);
  const draft = draftOf(world, want);
  if (!draft) throw new Error(`there is no plan for ${want.goal}`);
  return previewOf(world, want, draft);
}

/** The goal itself, or nothing when it can only be read. */
export function goal(world: World, want: ChangesWant): MadeGoal | undefined {
  if (want.goal === 'sign') return sign.goal(world, want);
  const draft = draftOf(world, want);
  if (!draft || !canStart(draft)) return undefined;
  return {
    id: draft.id,
    title: draft.title,
    way: draft.way,
    place: draft.place,
    parts: draft.parts.map((p) => p.title),
    steps: stepsOf(draft),
    at: 0,
    open: true,
    now: { phase: 'form' },
    finish: (w) => draft.finish?.(w),
  };
}

