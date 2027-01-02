// The form of what the program sends, member by member: a View, a Preview, a ChangesPreview. The types are those of engine/, and
// the compiler holds each table to its type. The page and the program are one build, so an answer in another form is a
// fault, and nothing of it is drawn (engine.ts). The same tables look at the recorded states of the program in the tests.
//
// A View is JSON without null: a member that is not set is left out, and an empty list is a list.
import type * as Aws from '../engine/aws';
import type * as Cards from '../engine/cards';
import type * as Changes from '../engine/changes';
import type * as Choice from '../engine/choose';
import type { TouchLine } from '../engine/lines';
import type * as Places from '../engine/places';
import type * as Publish from '../engine/publish';
import type { RootNow } from '../engine/root';
import type * as Sign from '../engine/sign';
import type * as App from '../engine/types';
import { count, either, flag, kinds, list, maybe, members, text, word, type Check } from './check';

const texts = list(text);

/* ---- the words ---- */

const way = word<App.Way>({ gpg: 1, root: 1, software: 1 });
const place = word<App.Place>({ cards: 1, cloud: 1, file: 1 });
const colour = word<App.Colour>({ blue: 1, gold: 1, rose: 1, teal: 1, slate: 1, olive: 1, plum: 1 });
const role = word<App.Thing['role']>({ root: 1, day: 1, sign: 1, old: 1, new: 1 });
const use = word<Sign.Use>({ servers: 1, clients: 1, both: 1 });
const program = word<Sign.ProgramId>({ sluis: 1, openbao: 1, 'cert-manager': 1 });
const published = word<Publish.Published>({ first: 1, 'new-main': 1, 'new-day': 1, 'lost-card': 1, changed: 1, 'found-keys': 1 });
const has = word<Publish.Has>({ ok: 1, none: 1, old: 1, mail: 1, silent: 1, refused: 1, ask: 1, looking: 1, unread: 1, more: 1 });
const took = word<Publish.Took>({ file: 1, key: 1, fingerprint: 1, 'login-key': 1 });
const whichPin = word<App.PinWanted['which']>({ 'root-card': 1, gpg: 1 });
const run = word<App.Run>({
  'main-keys': 1,
  'day-keys': 1,
  'root-keys': 1,
  'sign-request': 1,
  'sign-key': 1,
  'bind-key': 1,
  'cloud-key': 1,
  'end-day-keys': 1,
  'change-keys': 1,
  'end-card-key': 1,
  'end-old-key': 1,
  'new-main-keys': 1,
  'old-key-signs': 1,
  'day-keys-below': 1,
  'root-card-keys': 1,
  'sign-below': 1,
  'renew-dates': 1,
  'renew-root': 1,
  'add-root-key': 1,
  'end-root-key': 1,
});

const cardPinName = word<Cards.CardPinName>({ piv: 1, puk: 1, management: 1, gpg: 1, 'gpg-admin': 1 });
const cardEmptying = word<Cards.CardEmptying>({ empty: 1, 'gpg-on': 1 });
const cardLine = members<Cards.CardLine>({ text, warn: maybe(flag) });
const cardPage = members<Cards.CardPage>({
  id: text,
  name: text,
  number: maybe(text),
  busy: maybe(word<NonNullable<Cards.CardPage['busy']>>({ reading: 1, working: 1, emptying: 1 })),
  why: list(text),
  about: list(members<Cards.CardRow>({ name: text, text })),
  parts: list(members<Cards.CardPart>({ name: text, lines: list(cardLine), summary: maybe(text), why: list(text), act: maybe(cardEmptying) })),
  pins: list(members<Cards.CardPinRow>({ pin: cardPinName, name: text, text, test: maybe(flag), change: maybe(flag) })),
  marked: maybe(flag),
  markable: maybe(flag),
  nameable: maybe(flag),
  markLost: maybe(text),
  waiting: maybe(text),
  ask: list(cardLine),
  askAct: maybe(cardEmptying),
  said: maybe(members<Cards.CardSaid>({ words: text, why: list(text), warn: maybe(flag) })),
});

/* ---- cards and keys ---- */

const thing = members<App.Thing>({
  name: text,
  kind: word<App.Thing['kind']>({ card: 1, cloud: 1, file: 1, old: 1, certificate: 1, document: 1 }),
  role,
  colour: maybe(colour),
  lost: maybe(flag),
  unsigned: maybe(flag),
});
const things = list(thing);
const shown = list(members<{ thing: App.Thing; text: string }>({ thing, text }));

const card = members<App.Card>({
  id: text,
  name: text,
  kind: word<'card'>({ card: 1 }),
  role,
  colour: maybe(colour),
  lost: maybe(flag),
  unsigned: maybe(flag),
  plugged: flag,
  holds: texts,
  state: text,
  good: flag,
  use: maybe(members<NonNullable<App.Card['use']>>({ address: text, file: text, saved: maybe(members<{ folder: string; files: string[] }>({ folder: text, files: texts })) })),
  number: maybe(text),
  firmware: maybe(text),
  form: maybe(word<App.Form>({ a: 1, 'a-nano': 1, c: 1, 'c-nano': 1, 'c-lightning': 1, 'a-bio': 1, 'c-bio': 1 })),
  shape: maybe(word<App.Shape>({ full: 1, '5c': 1, nano: 1, bio: 1 })),
  look: maybe(text),
  note: maybe(text),
});

const owner = members<App.Owner>({
  id: text,
  name: text,
  groups: list(
    members<App.KeyGroup>({
      way,
      name: text,
      state: text,
      about: text,
      tiles: list(members<App.KeyTile>({ id: text, title: text, named: flag, text, things })),
      noSign: maybe(flag),
    }),
  ),
});

/* ---- what the person can ask for ---- */

const want = members<App.Want>({
  way,
  place,
  days: count,
  old: flag,
  oldSaid: maybe(flag),
  cloudSign: flag,
  signPlace: maybe(place),
  sharedAccount: maybe(flag),
  newCards: maybe(flag),
});
const account = word<Changes.Account>({ same: 1, other: 1 });
const changesWant = kinds<Changes.ChangesWant, 'goal'>('goal', {
  'lost-card': { card: text },
  'lost-root': { card: text },
  'card-up': { card: text },
  'add-card': { key: text },
  renew: { key: text },
  replace: { key: text, place, account: maybe(account), card: maybe(text) },
  end: { key: text, card: maybe(text) },
  stolen: { key: text, card: maybe(text) },
  'signing-key': { key: text },
  'found-keys': { key: text },
  sign:{ key: text, service: maybe(text) },
  practise: { way },
});
const day = members<Changes.Day>({ year: count, month: count, day: count });
const linkName = kinds<App.LinkName, 'page'>('page', {
  guide: { slug: text, place: maybe(place) },
  learn: { slug: text },
  help: { code: text },
  github: { kind: word<'keys' | 'gpg' | 'ssh'>({ keys: 1, gpg: 1, ssh: 1 }) },
  shop: { kind: word<'full' | '5c'>({ full: 1, '5c': 1 }) },
  try: {},
  'another-card': {},
});

/* ---- choosing a folder or a file ---- */

/** A name of a file or a folder, as ritueel lists it: never hidden, never more than one step. */
const entryName: Check<string> = (value) =>
  typeof value === 'string' && value !== '' && !value.startsWith('.') && !value.includes('/') ? undefined : ' is no name of a file';
/** The folders from a place, no more than places.MaxDepth. */
const namesDown: Check<string[]> = (value) => {
  const wrong = list(entryName)(value);
  return wrong ?? ((value as string[]).length > 33 ? ' goes too deep' : undefined);
};
const path: Check<string> = (value) => (typeof value === 'string' && value.startsWith('/') ? undefined : ' is no path of a place');

const chooseForm = members<Choice.ChooseView>({
  kind: word<Choice.ChooseKind>({ 'old-key': 1, 'backup-place': 1, 'keys-folder': 1, 'certificate-place': 1, request: 1, 'answer-place': 1, 'end-place': 1, 'keyring-place': 1 }),
  nth: maybe(count),
  places: list(
    members<Choice.ChoosePlace>({ kind: word<Choice.PlaceKind>({ stick: 1, disk: 1, desktop: 1, documents: 1, downloads: 1, home: 1 }), name: text, path }),
  ),
  folder: maybe(
    members<Choice.ChooseFolder>({
      place: path,
      names: namesDown,
      entries: list(members<Choice.ChooseEntry>({ name: entryName, folder: flag })),
      notShown: count,
      more: flag,
    }),
  ),
  why: maybe(word<NonNullable<Choice.ChooseView['why']>>({ gone: 1, closed: 1, same: 1 })),
  dropped: maybe(texts),
  hint: maybe(text),
});
/** A folder that is shown is in one of the places. */
const chooseView: Check<Choice.ChooseView> = (value) => {
  const wrong = chooseForm(value);
  if (wrong) return wrong;
  const { places, folder } = value as Choice.ChooseView;
  return folder && !places.some((p) => p.path === folder.place) ? '.folder is in no place' : undefined;
};

export const act: Check<App.Act> = kinds<App.Act, 'do'>('do', {
  'choose-places': {},
  'choose-open': { place: path, names: namesDown },
  'choose-use': { place: path, names: namesDown },
  'choose-back': {},
  'end-choose': {},
  start: { want },
  stop: {},
  continue: {},
  'end-plan': {},
  'stop-practising': {},
  again: {},
  next: {},
  ask: {
    kind: word<Exclude<App.Ask['kind'], 'open'>>({ 'new-passphrase': 1, 'old-key': 1, 'new-pin': 1, begin: 1, yes: 1, send: 1, end: 1, unlock: 1 }),
    id: maybe(text),
    card: maybe(text),
  },
  link: { to: linkName },
  'old-key-from': { from: word<'gpg' | 'file'>({ gpg: 1, file: 1 }) },
  'old-key-file': {},
  'old-key-other': {},
  'old-key-none': {},
  who: { name: text, address: text },
  'change-place': { at: count },
  'places-chosen': {},
  'save-files': {},
  'card-placed': { card: text },
  pick: { card: text, change: maybe(flag) },
  look: { card: text, look: text, note: text },
  unlock: { card: text },
  'save-calendar': {},
  'use-save': { card: text },
  'card-used': { card: text },
  'card-use-later': { card: text },
  'publish-open': { id: text },
  'publish-look': { id: text, at: maybe(text) },
  'publish-tick': { id: text, server: text, on: flag },
  'publish-add': { id: text, address: text },
  'publish-off': { id: text, server: text },
  'publish-take': { id: text, kind: took },
  'publish-older': { id: text },
  'publish-made': { id: text, key: text, made: flag },
  'publish-say': { id: text, key: text, why: word<Extract<Publish.PublishAct, { do: 'publish-say' }>['why']>({ '': 1, unused: 1, lost: 1 }) },
  'publish-github': { id: text, name: text },
  'publish-github-use': { id: text, used: flag },
  'publish-next': {},
  change: { want: changesWant },
  'card-now': { now: flag },
  'card-is-back': { placed: flag },
  'cards-marked': {},
  'end-day': { key: text, day },
  'overlap-day': { day },
  'card-told': { card: text, told: flag },
  'login-off': { card: text },
  'open-folder': {},
  'open-keys': {},
  'folder-off-look': { path: text },
  'folder-off': { path: text },
  'blink-pick': {},
  'blink-card': { card: text },
  'blink-all': {},
  'blink-stop': {},
  'card-page': { card: text },
  'card-name': { card: text, name: text },
  'card-mark': { card: text },
  'card-unmark': { card: text },
  'card-pin': { card: text, pin: cardPinName, change: flag },
  'card-empty': { card: text },
  'card-gpg-on': { card: text },
  'card-empty-yes': { card: text },
  'root-name': { name: text },
  'root-certificate-place': {},
  'root-certificate-save': {},
  'keyring-place': {},
  'keyring-save': {},
  'root-installed': { root: text },
  'root-away': { there: texts },
  'sign-program': { id: program },
  'sign-other-program': {},
  'sign-save-steps': {},
  'sign-have-files': {},
  'sign-choose': {},
  'sign-drop': { files: texts },
  'sign-request-yes': {},
  'sign-limits': { names: texts, ranges: texts, use },
  'sign-compared': { same: flag },
  'sign-end': {},
  'sign-unlocked': {},
  'sign-answer-place': {},
  'sign-answer-save': {},
  'sign-installed': {},
  project: { name: text, address: text },
  'account-yes': {},
  'account-other': {},
  'use-read': {},
  'aws-signing-settings': { account: text, region: text, adminRole: text, signingRole: text, deletionRole: text },
  'aws-settings': { account: text, region: text, replicaRegion: text, adminRole: text, ceremonyRole: text, breakGlassRole: text, deletionRole: text },
  'aws-profiles': { admin: text, ceremony: text },
  'aws-yes': {},
  'aws-other': {},
});

/** What a page can ask the plan of. */
export const wanted: Check<App.Want | Changes.ChangesWant> = either(want, changesWant);

/* ---- what ritueel asks ---- */

const pin = members<App.PinWanted>({ card: text, which: whichPin, shortest: count, longest: count, triesLeft: count });
const send = { id: text, which: word<Publish.PublishAsk['which']>({ first: 1, 'new-main': 1, 'new-day': 1, 'lost-card': 1, all: 1, changed: 1, 'found-keys': 1 }), names: texts, servers: texts };
const ask = kinds<App.Ask, 'kind'>('kind', {
  open: { then: act },
  'new-passphrase': { shortest: count },
  'old-key': {},
  'new-pin': { pin },
  begin: { pins: list(pin), oldKey: flag },
  yes: { name: text },
  send,
  end: { pins: list(pin), name: text },
  unlock: { card: text, pin },
});

/* ---- the plans ---- */

export const preview: Check<App.Preview> = members<App.Preview>({
  have: shown,
  also: text,
  risk: maybe(text),
  notBuilt: maybe(texts),
  pair: maybe(texts),
  cards: maybe(members<NonNullable<App.Preview['cards']>>({ now: count, advised: maybe(count) })),
  plan: members<App.Plan>({
    minutes: count,
    rows: list(members<App.Plan['rows'][number]>({ title: text, does: text, needs: text })),
    ready: text,
    who: maybe(text),
    guide: maybe(linkName),
    canStart: flag,
    why: maybe(text),
  }),
  ask: maybe(ask),
});

export const change: Check<Changes.ChangesPreview> = members<Changes.ChangesPreview>({
  lead: text,
  warn: maybe(text),
  notBuilt: maybe(text),
  result: maybe(members<NonNullable<Changes.ChangesPreview['result']>>({ have: shown, stays: shown, cards: maybe(text), also: texts, risk: maybe(text) })),
  rows: list(members<Changes.ChangesPreview['rows'][number]>({ title: text, does: text })),
  ready: text,
  who: list(members<Changes.ChangesPreview['who'][number]>({ owner: maybe(text), text })),
  guide: maybe(linkName),
  canStart: flag,
  why: maybe(text),
  ask: maybe(ask),
});

/* ---- the steps of a goal ---- */

const base = { part: count, title: text, needs: text };
const sends = {
  id: text,
  which: published,
  main: text,
  names: texts,
  oldSigns: maybe(flag),
  gone: maybe(text),
  adopted: maybe(flag),
  lost: maybe(members<NonNullable<Publish.Sends['lost']>>({ card: text, standby: text, took: flag, ended: texts, days: texts, owner: maybe(text) })),
};

const firstSteps = {
  'old-key': base,
  who: base,
  passphrase: base,
  'new-card': { ...base, card: text, role: word<'root' | 'day' | 'sign'>({ root: 1, day: 1, sign: 1 }), colour, nth: count },
  yes: { ...base, covers: texts },
  touch: {
    ...base,
    run,
    card: maybe(text),
    cards: texts,
    only: flag,
    touches: count,
    beside: maybe(members<{ thing: App.Thing; signs: boolean }>({ thing, signs: flag })),
    about: maybe(texts),
    sure: maybe(texts),
    local: maybe(flag),
    publishNext: maybe(flag),
  },
  'end-places': { ...base, isNew: maybe(flag) },
  files: { ...base, isNew: maybe(flag), second: maybe(flag) },
  'use-card': { ...base, card: text },
};
const rootSteps = {
  'root-name': { ...base, labels: maybe(texts), test: maybe(flag) },
  'root-make': { ...base, thing },
  'root-certificate': { ...base, colour: maybe(colour), both: flag, newOf: maybe(text) },
  'root-away': { ...base, cards: texts, useNotSaved: maybe(text) },
  'sign-program': base,
  'sign-get': base,
  'sign-open': base,
  'sign-limits': base,
  'sign-compare': base,
  'sign-unlock': { ...base, thing },
  'sign-answer': base,
  'sign-install': base,
};
const changeSteps = {
  'new-card-now': { ...base, card: text, here: maybe(text) },
  'card-back': { ...base, card: text, apartFrom: maybe(text), useNotSaved: maybe(text) },
  'end-key': { ...base, card: text, sure: texts },
  'old-cards': { ...base, cards: texts },
  'overlap-day': { ...base, card: text, gpg: maybe(flag) },
  'by-itself': { ...base, thing, lead: text, done: text, after: text, working: text, ready: text },
};
const placeSteps = {
  project: base,
  'cloud-account': base,
  'sign-account': { ...base, key: text, own: flag },
  'make-key': { ...base, which: word<'main' | 'old' | 'sign' | 'bind'>({ main: 1, old: 1, sign: 1, bind: 1 }), thing, binds: maybe(text), signer: maybe(text) },
  'use-key': { ...base, key: thing, own: flag },
  keyring: base,
};
const awsRole = word<Aws.AwsRole>({ admin: 1, ceremony: 1 });
const awsSteps = {
  'aws-settings': base,
  'aws-signing-settings': base,
  'aws-sign-in': { ...base, account: text, region: text, replicaRegion: text, roles: list(members<{ key: Aws.AwsRole; name: string; arn: string; does: string }>({ key: awsRole, name: text, arn: text, does: text })) },
  'aws-run': {
    ...base,
    run: word<Aws.AwsRun>({ 'cloud-root': 1, 'cloud-renew': 1, 'cloud-sign': 1 }),
    account: text,
    region: text,
    replicaRegion: text,
    facts: list(members<{ name: string; text: string }>({ name: text, text })),
    sure: texts,
  },
};
const step = kinds<App.Step, 'kind'>('kind', { ...firstSteps, ...rootSteps, ...changeSteps, ...placeSteps, ...awsSteps, publish: { ...base, ...sends } });

/* ---- the step of now ---- */

const line = members<TouchLine>({
  code: word<TouchLine['code']>({
    'check-management-key': 1,
    'delete-half-born-key': 1,
    'write-placeholder': 1,
    'make-key': 1,
    'seal-card-secrets': 1,
    'set-puk': 1,
    'set-management-key': 1,
    'otp-off': 1,
    'make-subkey': 1,
    'make-encryption-key': 1,
    'seal-backup': 1,
    'sign-own-names': 1,
    'sign-end-notices': 1,
    'certify-key': 1,
    'renew-certification': 1,
    'confirm-subkey': 1,
    'extend-key': 1,
    'bind-subkey': 1,
    'bind-encryption-key': 1,
    'renew-subkey': 1,
    'renew-encryption-key': 1,
    'revoke-subkey': 1,
    'unlock-pin': 1,
    'read-keys': 1,
    'set-up-card': 1,
    'sign-own-certificate': 1,
    'sign-root-list': 1,
    'sign-certificate': 1,
    'end-key': 1,
  }),
  card: text,
  key: text,
  subject: maybe(text),
  touches: count,
  done: count,
  finished: flag,
  again: maybe(flag),
});

const unlock = members<App.Unlock>({
  card: text,
  end: word<App.UnlockEnd>({
    asks: 1,
    working: 1,
    done: 1,
    'one-try': 1,
    'not-locked': 1,
    'puk-low': 1,
    'puk-locked': 1,
    'other-keys': 1,
    'keys-differ': 1,
    passphrase: 1,
    'wrong-puk': 1,
    unknown: 1,
    unchecked: 1,
    failed: 1,
  }),
  why: maybe(text),
  lines: list(line),
  ask: maybe(ask),
});

const oldKey = members<App.OldKey>({ name: text, address: text, fingerprint: text, made: text });

const oneProgram = members<Sign.Program>({ id: program, title: text, summary: text, plain: flag, note: maybe(text), notTried: flag, tried: maybe(text), have: text });
const signNow = members<Sign.SignNow>({
  programs: maybe(list(oneProgram)),
  program: maybe(oneProgram),
  service: maybe(text),
  again: maybe(members<{ until: string }>({ until: text })),
  steps: maybe(
    members<NonNullable<Sign.SignNow['steps']>>({ list: list(members<Sign.HowStep>({ text, command: maybe(text) })), saved: maybe(text) }),
  ),
  request: maybe(
    members<Sign.SignRequest>({
      service: text,
      files: texts,
      names: maybe(text),
      lives: maybe(members<NonNullable<Sign.SignRequest['lives']>>({ place, shared: flag })),
      subject: maybe(text),
      keyType: maybe(text),
      asks: maybe(members<NonNullable<Sign.SignRequest['asks']>>({ which: use })),
      sameKey: maybe(flag),
    }),
  ),
  limits: maybe(members<NonNullable<Sign.SignNow['limits']>>({ names: texts, ranges: maybe(texts), which: use })),
  opened: maybe(count),
  refused: maybe(
    members<{ why: Sign.Refused }>({ why: word<Sign.Refused>({ 'key-type': 1, damaged: 1, 'no-proof': 1, several: 1, 'other-service': 1, 'other-program': 1 }) }),
  ),
  allowFile: maybe(flag),
  until: maybe(text),
  fingerprint: maybe(text),
  keyId: maybe(text),
  differs: maybe(flag),
  answer: maybe(members<NonNullable<Sign.SignNow['answer']>>({ files: texts, savedIn: text })),
  hint: maybe(text),
});

const now = members<App.Now>({
  phase: word<App.Phase>({ form: 1, plug: 1, pick: 1, look: 1, pin: 1, touch: 1, cards: 1, ready: 1, run: 1, work: 1, missed: 1, done: 1 }),
  ask: maybe(ask),
  missing: maybe(texts),
  extra: maybe(texts),
  wrong: maybe(texts),
  fresh: maybe(text),
  freshSeen: maybe(count),
  pick: maybe(list(members<App.PickCard>({ id: text, inUse: maybe(text), why: maybe(text), reading: maybe(flag), back: maybe(flag) }))),
  gone: maybe(flag),
  chose: maybe(flag),
  waits: maybe(members<NonNullable<App.Now['waits']>>({ id: text, name: text, until: count })),
  touched: maybe(count),
  lines: maybe(list(line)),
  stop: maybe(
    either(
      members<{ why: 'late' | 'stopped' | 'signed-out' }>({ why: word<'late' | 'stopped' | 'signed-out'>({ late: 1, stopped: 1, 'signed-out': 1 }) }),
      members<{ why: 'unplugged' | 'locked'; card: string }>({ why: word<'unplugged' | 'locked'>({ unplugged: 1, locked: 1 }), card: text }),
    ),
  ),
  oldKey: maybe(
    members<NonNullable<App.Now['oldKey']>>({ from: word<'gpg' | 'file'>({ gpg: 1, file: 1 }), inGpg: oldKey, file: maybe(text), noFile: maybe(flag), opened: maybe(oldKey), none: maybe(flag) }),
  ),
  places: maybe(texts),
  keyring: maybe(
    members<Places.Keyring>({ project: text, address: text, savedIn: text, file: text, prints: list(members<{ name: string; text: string }>({ name: text, text })) }),
  ),
  root: maybe(
    members<RootNow>({
      certificate: maybe(
        members<NonNullable<RootNow['certificate']>>({ root: text, until: text, savedIn: text, prints: list(members<{ name: string; text: string }>({ name: text, text })) }),
      ),
      sign: maybe(signNow),
    }),
  ),
  cloud: maybe(
    members<Aws.AwsNow>({
      profiles: members<Aws.AwsNow['profiles']>({ admin: maybe(text), ceremony: maybe(text) }),
      sessions: list(members<Aws.AwsNow['sessions'][number]>({ key: awsRole, profile: text, who: text })),
      problem: maybe(text),
    }),
  ),
  signing: maybe(members<Aws.AwsSigning>({ account: text, region: text, adminRole: text, signingRole: text, deletionRole: text, problem: maybe(text) })),
  account: maybe(
    members<Places.CloudAccount>({
      name: text,
      number: text,
      service: maybe(text),
      makes: text,
      signs: text,
      proposed: maybe(flag),
      only: maybe(text),
      withMain: maybe(flag),
    }),
  ),
  use: maybe(members<Places.KeyUse>({ at: maybe(text), publicKey: text })),
});

const goalForm = members<App.Goal>({ id: text, title: text, way, place, parts: texts, steps: list(step), at: count, open: flag, stopped: maybe(text), now, about: maybe(text), owners: maybe(texts), behind: maybe(text), end: maybe(members<NonNullable<App.Goal['end']>>({ stays: texts, later: maybe(text) })), practising: maybe(flag) });
const menuGoal = members<App.MenuGoal>({ id: text, title: text, summary: text, ways: list(way), built: flag });

/** The page draws the step of now with its part, so both must be there. */
const goal: Check<App.Goal> = (value) => {
  const wrong = goalForm(value);
  if (wrong) return wrong;
  const { steps, at, parts } = value as App.Goal;
  if (at >= steps.length) return '.at is no step';
  return steps.some(({ part }) => part >= parts.length) ? '.steps name a part that is not there' : undefined;
};

/* ---- "Left to do" ---- */

const left = kinds<App.Left, 'kind'>('kind', {
  'card-place': { card: maybe(text), apartFrom: maybe(text) },
  calendar: { day: text, failed: maybe(flag) },
  'use-card': { card: text },
  'install-root': { root: text, renewed: maybe(flag) },
  'release-workflow': { key: text, region: text, role: text },
  'signing-key-left': {
    key: maybe(text),
    account: text,
    region: text,
    role: text,
    name: text,
    created: maybe(text),
    not: maybe(text),
    why: word<Aws.KeyLeftWhy>({ stands: 1, unused: 1, entry: 1, apply: 1 }),
  },
  publish: {
    key: text,
    why: word<Publish.PublishLeft['why']>({ new: 1, changed: 1, servers: 1, silent: 1, nowhere: 1, github: 1, mail: 1 }),
    owner: maybe(text),
    server: maybe(text),
  },
  'old-key-day': { key: text, way, names: texts, brought: flag, owner: maybe(text) },
  'old-key-due': { key: text, way, names: texts, brought: flag, day: text, past: flag, owner: maybe(text) },
  'no-day-card': { key: text },
  'old-login': { card: text },
  'publish-ended': { key: word<'gpg' | 'root'>({ gpg: 1, root: 1 }), publish: maybe(text) },
  'end-replaced': { card: text, key: text, name: maybe(text), day: text },
  'card-behind': { card: text, name: text, lacks: text, owner: maybe(text) },
  'end-stopped': {
    why: word<Extract<Changes.ChangesLeft, { kind: 'end-stopped' }>['why']>({ lost: 1, end: 1, stolen: 1, elsewhere: 1 }),
    key: maybe(text),
    card: maybe(text),
    on: maybe(text),
    either: maybe(flag),
    owner: maybe(text),
  },
  'service-soon': { key: text, name: text, until: text, owner: maybe(text) },
});

/* ---- the sheets ---- */

const gone = members<Changes.Gone>({ why: word<Changes.Gone['why']>({ lost: 1, 'main-key': 1 }), day: text });
const key = members<Changes.KeyFacts>({
  id: text,
  kind: word<Changes.KeyFacts['kind']>({ top: 1, old: 1, brought: 1, day: 1, sign: 1, service: 1 }),
  way,
  place,
  owner: maybe(text),
  title: text,
  address: maybe(text),
  names: texts,
  things,
  until: text,
  renewBy: text,
  fingerprints: list(members<{ name: string; text: string }>({ name: text, text })),
  out: texts,
  cards: list(members<Changes.KeyFacts['cards'][number]>({ id: text, name: text, others: texts })),
  savedIn: maybe(text),
  old: maybe(members<{ names: string[] }>({ names: texts })),
  end: maybe(members<NonNullable<Changes.KeyFacts['end']>>({ day, text, due: flag })),
  fixedDay: maybe(flag),
  gone: maybe(gone),
  under: maybe(flag),
  places: list(members<Changes.KeyFacts['places'][number]>({ place, account: maybe(account), thing })),
  service: maybe(
    members<Changes.ServiceFacts>({ program: text, plain: maybe(members<NonNullable<Changes.ServiceFacts['plain']>>({ names: texts, ranges: maybe(texts), which: use })), shared: flag, soon: flag }),
  ),
  cloud: maybe(members<NonNullable<Changes.KeyFacts['cloud']>>({ account: text, region: text, replicaRegion: text, name: maybe(text), key: maybe(text), signingRole: maybe(text) })),
});

const changes = members<Changes.ChangesView>({
  today: day,
  todayText: text,
  keys: list(key),
  cards: list(
    members<Changes.CardFacts>({
      id: text,
      keys: list(members<Changes.CardFacts['keys'][number]>({ id: text, text })),
      owners: texts,
      gone: maybe(gone),
      under: maybe(flag),
      pin: maybe(members<NonNullable<Changes.CardFacts['pin']>>({ which: whichPin, shortest: count, longest: count })),
      lacks: maybe(text),
      lost: maybe(members<NonNullable<Changes.CardFacts['lost']>>({ keys: count, cards: text, root: maybe(flag) })),
      told: maybe(text),
    }),
  ),
  nextDay: thing,
  folders: list(members<Changes.ChangesView['folders'][number]>({ owner: text, path: text, off: maybe(flag) })),
  off: maybe(members<NonNullable<Changes.ChangesView['off']>>({ owner: text, path: text, lines: texts, why: maybe(text), done: maybe(texts) })),
  settings: text,
  backups: texts,
  done: list(members<Changes.ChangesView['done'][number]>({ day: text, text })),
  found: maybe(members<NonNullable<Changes.ChangesView['found']>>({ folder: text, owner: text, keys: text, place, until: text, days: maybe(texts) })),
  refused: maybe(text),
});

/* ---- the Publish page ---- */

const entry = members<Publish.GitHubEntry>({ which: has, lines: texts, remove: maybe(text), standby: maybe(texts) });
const facts = members<Publish.PublishFacts>({
  id: text,
  way,
  owner: maybe(text),
  fingerprint: text,
  file: text,
  looked: text,
  again: maybe(flag),
  servers: list(
    members<Publish.PublishServer>({
      name: text,
      which: has,
      lines: texts,
      ticked: maybe(flag),
      mails: maybe(flag),
      read: maybe(flag),
      says: maybe(text),
      standby: maybe(texts),
    }),
  ),
  github: members<Publish.PublishFacts['github']>({ name: text, unused: flag, gpg: entry, login: maybe(entry) }),
  older: maybe(
    members<Publish.Older>({
      asks: texts,
      found: maybe(
        members<NonNullable<Publish.Older['found']>>({
          silent: texts,
          keys: list(
            members<Publish.FoundKey>({
              key: text,
              name: text,
              which: word<Publish.FoundIn>({ 'on-a-card': 1, 'place-unknown': 1, 'only-on-github': 1, ended: 1 }),
              places: texts,
              ends: maybe(text),
              own: flag,
              made: maybe(flag),
              why: maybe(word<NonNullable<Publish.FoundKey['why']>>({ unused: 1, lost: 1 })),
            }),
          ),
        }),
      ),
    }),
  ),
  backups: texts,
  notAdded: maybe(members<NonNullable<Publish.PublishFacts['notAdded']>>({ name: text, why: word<Publish.NotAdded>({ form: 1, there: 1, silent: 1, other: 1 }) })),
  took: maybe(members<{ kind: Publish.Took }>({ kind: took })),
  sent: maybe(members<NonNullable<Publish.PublishFacts['sent']>>({ to: texts, refused: texts, notShown: maybe(texts), unsure: maybe(texts) })),
  noYes: maybe(text),
  practice: maybe(flag),
  noCopy: maybe(flag),
  sending: maybe(flag),
  ask: maybe(members<Publish.PublishAsk>({ kind: word<'send'>({ send: 1 }), ...send })),
});

export const view: Check<App.View> = members<App.View>({
  owners: list(owner),
  cards: list(card),
  left: list(left),
  goal: maybe(goal),
  just: maybe(
    members<NonNullable<App.View['just']>>({ made: maybe(way), calendar: maybe(flag), ended: maybe(members<{ title: string; steps: App.Step[]; notes: string[] }>({ title: text, steps: list(step), notes: texts })), unlock: maybe(unlock) }),
  ),
  goals: maybe(list(menuGoal)),
  changes: maybe(changes),
  publish: maybe(list(facts)),
  choose: maybe(chooseView),
  practice: maybe(members<App.PracticeView>({ folders: texts, cards: texts })),
  cardPage: maybe(cardPage),
  blink: maybe(members<Cards.BlinkView>({ of: word<Cards.BlinkView['of']>({ pick: 1, card: 1, all: 1 }), on: maybe(flag), waits: texts, found: maybe(text), lines: texts })),
  noBlink: maybe(flag),
});
