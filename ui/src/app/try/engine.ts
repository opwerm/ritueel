// The engine of "Try it": the same interface as the one of the program, with made-up cards in memory. It asks nothing of the
// browser: no network, no USB, no storage. What a visitor types as a PIN or a passphrase stays in this closure and is never
// in a View.
import { pinField, pinProblem } from '../engine/pin';
import type { Act, Ask, Engine, Now, PinWanted, Problem, View, Way } from '../engine/types';
import { catalogue } from '../lists/catalogue';
import { linesOf, touchesOf } from './lines';
import type { Machine } from './part';
import { freshAreas, PARTS } from './parts';
import { colourOf, mayStart, newCard, park, pinOf, TODAY, type MadeCard, type MadeStep, type World } from './world';

/** How long a card waits for a touch. */
export const WAIT = 15_000;

const parts = Object.values(PARTS);

/** What the strip "Try it" and the drawn cards can do. The program has nothing like it: there the person has real cards. */
export interface Controls {
  plug(id: string): void;
  touch(id: string): void;
  allTouches(): void;
  timeRunsOut(): void;
  oneMoreCard(): void;
  otherCard(): void;
  jump(id: string): void;
  /** Pulls the made-up USB stick out, or plugs it in again. */
  pullStick(): void;
}

export interface TryEngine {
  engine: Engine;
  /** Takes the answer of a question. */
  answer(ask: Ask, fields: Record<string, string>): Problem[];
  controls: Controls;
}

const freshWorld = (): World => ({ cards: [newCard()], soft: [], locked: false, places: ['USB stick SAFE-1', 'USB stick SAFE-2'], calendar: false, areas: freshAreas(), waiting: [] });

/** The owners of every plan that is stopped. Nothing when one of them says no owner: then nobody can start beside it. */
function stoppedOwners({ goal, waiting }: World): string[] | undefined {
  const all = [...waiting, ...(goal ? [goal] : [])].map((g) => g.owners);
  return all.some((owners) => !owners) ? undefined : [...new Set(all.flatMap((owners) => owners ?? []))];
}

/** The root cards first, then the others by name, and a card without a name last. */
const ROLES: MadeCard['role'][] = ['root', 'day', 'sign', 'old', 'new'];
const inOrder = (a: MadeCard, b: MadeCard) => ROLES.indexOf(a.role) - ROLES.indexOf(b.role) || a.name.localeCompare(b.name, 'en');

export function createTryEngine(): TryEngine {
  let world = freshWorld();
  let view: View | undefined;
  const listeners = new Set<() => void>();

  /** What was typed: to tell a wrong answer from the right one. Gone with the page. */
  let passphrase: string | undefined;
  let pins = new Map<string, string>();
  /** What was opened since the start of the goal, or since it goes on again. */
  let open = { ritueel: false, oldKey: false, pins: new Set<string>() };
  const closeAll = () => {
    open = { ritueel: false, oldKey: false, pins: new Set() };
  };

  /** What the step of a new card keeps of which card it takes: the same rules as the program has. */
  const noChoice = () => ({ picked: '', held: '', listed: false, lost: false, gone: false, back: '', change: '', looked: new Set<string>(), out: new Set<string>() });
  let choice = noChoice();

  let beat: ReturnType<typeof setTimeout> | undefined;
  let wait: ReturnType<typeof setTimeout> | undefined;
  const stopBeat = () => {
    clearTimeout(beat);
    beat = undefined;
  };
  const stopWait = () => {
    clearTimeout(wait);
    wait = undefined;
  };

  /* ---- what the screens see ---- */

  function look(): View {
    const { goal } = world;
    const made = goal?.steps[goal.at];
    // The part "changes" fills in the owners with their keys, and what each card holds.
    const view: View = {
      owners: [],
      cards:[...world.cards].sort(inOrder).map(({ id, name, role, plugged, number, firmware, form, shape, look, note }) => ({
        ...(plugged ? { number, firmware, form, shape } : {}),
        ...(look ? { look } : {}),
        ...(note ? { note } : {}),
        id,
        name,
        kind: 'card',
        role,
        colour: name ? colourOf(name) : undefined,
        plugged,
        holds: [],
        state: '',
        good: true,
      })),
      left: parts.flatMap((p) => p.left?.(world) ?? []),
      just: world.just,
      goal: goal && {
        id: goal.id,
        title: goal.practising ? `Practice: ${goal.title}` : goal.title,
        practising: goal.practising,
        way: goal.way,
        place: goal.place,
        parts: goal.parts,
        steps: goal.steps.map((s) => s.step),
        at: goal.at,
        open: goal.open,
        stopped: goal.stopped,
        about: goal.about,
        owners: goal.open ? undefined : stoppedOwners(world),
        behind: world.waiting.at(-1)?.title,
        now: made ? { ...goal.now, lines: linesOf(made, goal.now) } : goal.now,
      },
    };
    // The list of the first page. "Try it" plays every goal of it.
    if (!goal?.open) view.goals = catalogue().goals.map(({ id, title, summary, keys }) => ({ id, title, summary, ways: keys.map((k) => k.key as Way), built: true }));
    return parts.reduce((seen, p) => p.look?.(world, seen) ?? seen, view);
  }

  function changed(): void {
    view = undefined;
    for (const listener of [...listeners]) listener();
  }

  /* ---- the steps ---- */

  const current = (): MadeStep | undefined => (world.goal?.open ? world.goal.steps[world.goal.at] : undefined);
  const byName = (name: string) => world.cards.find((c) => c.name === name);

  function show(now: Now): void {
    if (!world.goal) return;
    world.goal.now = now;
    changed();
  }

  function enter(): void {
    stopWait();
    stopBeat();
    world.choosing = undefined;
    const made = current();
    if (!made || !world.goal) return;
    const { step } = made;
    if (step.kind === 'new-card') {
      if (world.cards.every((c) => c.name)) world.cards.push(newCard());
      world.goal.now = { phase: 'plug' };
      choice = noChoice();
      seeNewCard();
    } else if (step.kind === 'touch') {
      world.goal.now = { phase: 'cards' };
      seeCards();
    } else {
      const first = parts.map((p) => p.enter?.[step.kind]).find(Boolean);
      show(first ? first(machine, made) : { phase: 'form' });
    }
  }

  function next(): void {
    const { goal } = world;
    if (!goal) return;
    goal.at += 1;
    if (goal.at < goal.steps.length) return enter();
    stopBeat();
    stopWait();
    goal.finish(world);
    // A plan that was stopped before this one started comes back.
    world.goal = world.waiting.pop();
    closeAll();
    changed();
  }

  function finishStep(milliseconds: number, now: Partial<Now> = {}): void {
    stopWait();
    stopBeat();
    beat = setTimeout(next, milliseconds);
    current()?.done?.(world);
    show({ phase: 'done', ...now });
  }

  /** A card came or went while a step makes a new card ready. */
  function seeNewCard(): void {
    const made = current();
    const now = world.goal?.now;
    if (made?.step.kind !== 'new-card' || !now || now.phase === 'done') return;
    let gone: Now['stop'];
    if (now.phase === 'touch' || now.phase === 'missed') {
      if (world.cards.some((c) => c.id === now.fresh && c.plugged)) return changed();
      stopWait();
      gone = { why: 'unplugged', card: made.step.card };
    }
    const plugged = world.cards.filter((c) => !c.name && c.plugged);
    // The card of the step was taken out: the person picks again, also when one card is left.
    if (choice.held && !plugged.some((c) => c.id === choice.held)) Object.assign(choice, { picked: '', held: '', listed: true, lost: true });
    choice.listed ||= plugged.length > 1;
    const stop: Now['stop'] = choice.lost ? { why: 'unplugged', card: made.step.card } : gone;
    const taken = choice.listed ? plugged.find((c) => c.id === choice.picked) : plugged[0];
    if (taken) {
      choice.held = taken.id;
      // How the card looks is asked once, before its PIN.
      if (choice.change === taken.id || (!choice.looked.has(taken.id) && !taken.look && !taken.note)) {
        return show({ phase: 'look', fresh: taken.id, chose: choice.listed || undefined });
      }
      const ask: Ask = { kind: 'new-pin', pin: pinOf(made.step.card, made.step.role, 3) };
      return show({ phase: 'pin', fresh: taken.id, chose: choice.listed || undefined, ask });
    }
    choice.held = '';
    if (!plugged.length) return show({ phase: 'plug', freshSeen: 0, stop: stop ?? now.stop });
    const pick = plugged.map(({ id }) => ({ id, back: id === choice.back || undefined }));
    show({ phase: 'pick', pick, gone: choice.gone || undefined, stop });
  }

  /** A card came or went while a step waits for known cards, or uses them. */
  function seeCards(): void {
    const made = current();
    const now = world.goal?.now;
    if (made?.step.kind !== 'touch' || !now || now.phase === 'done' || now.phase === 'missed') return changed();
    const { cards: needed, only } = made.step;
    const missing = needed.filter((name) => !byName(name)?.plugged);
    if (now.phase === 'run') {
      const [card] = missing;
      if (card === undefined) return changed();
      stopWait();
      return show({ phase: 'missed', touched: now.touched, stop: { why: 'unplugged', card } });
    }
    const others = world.cards.filter((c) => c.plugged && !needed.includes(c.name)).map((c) => c.name);
    const extra = only ? others : [];
    if (missing.length || extra.length) return show({ phase: 'cards', missing, extra, wrong: others.filter(Boolean) });
    // A locked root card takes no PIN: the step stops, and the page offers its unlock.
    const locked = needed.find((name) => byName(name)?.role === 'root' && (byName(name)?.tries ?? 1) < 1);
    if (locked) return show({ phase: 'missed', stop: { why: 'locked', card: locked } });
    const wanted = needed.filter((name) => !open.pins.has(name)).flatMap(machine.pinOf);
    show({ phase: 'ready', ask: made.asks?.(wanted) ?? { kind: 'begin', pins: wanted, oldKey: !!made.oldKey && !open.oldKey } });
  }

  /* ---- touches ---- */

  function waitFor(card: MadeCard, name: string, now: Now): void {
    stopWait();
    wait = setTimeout(late, WAIT);
    show({ ...now, waits: { id: card.id, name, until: Date.now() + WAIT } });
  }

  function late(): void {
    stopWait();
    const { fresh, touched } = world.goal?.now ?? {};
    show({ phase: 'missed', stop: { why: 'late' }, fresh, touched });
  }

  function run(at: number): void {
    const made = current();
    const name = touchesOf(made?.lines ?? [])[at];
    const card = name === undefined ? undefined : byName(name);
    if (!card || name === undefined) return finishStep(1800);
    waitFor(card, name, { phase: 'run', touched: at });
  }

  function touch(id: string): void {
    // A touch on a card that blinks in the list of a step is the click on it.
    const blink = world.areas.cards.blink;
    if (blink?.on && blink.of === 'pick' && blink.waits.includes(id)) {
      delete world.areas.cards.blink;
      return act({ do: 'pick', card: id });
    }
    const made = current();
    const now = world.goal?.now;
    if (!made || !now?.waits) return;
    const card = world.cards.find((c) => c.id === id);
    // ritueel cannot see a touch on a card that does not blink, so nothing happens.
    if (!card?.plugged || id !== now.waits.id) return;
    if (made.step.kind === 'new-card') {
      Object.assign(card, { name: made.step.card, role: made.step.role, tries: 3 });
      return finishStep(1500, { fresh: card.id });
    }
    run((now.touched ?? 0) + 1);
  }

  function plug(id: string): void {
    const card = world.cards.find((c) => c.id === id);
    if (!card || card.lost) return;
    card.plugged = !card.plugged;
    if (card.plugged) card.placed = false;
    const kind = current()?.step.kind;
    if (!card.plugged) {
      choice.out.add(id);
      choice.gone = true;
    } else if (choice.out.delete(id)) {
      choice.back = id;
      choice.gone = choice.out.size > 0;
    }
    if (kind === 'new-card') seeNewCard();
    else if (kind === 'touch') seeCards();
    else changed();
  }

  /* ---- what the person does ---- */

  const machine: Machine = {
    get world() {
      return world;
    },
    current,
    show,
    changed,
    choose: (what) => {
      world.choosing = what;
      changed();
    },
    isOpen: () => !world.locked || open.ritueel,
    oldKeyIsOpen: () => open.oldKey,
    pinOf: (name) => {
      const card = byName(name);
      return card ? [pinOf(name, card.role, card.tries)] : [];
    },
    tryPins: (wanted, fields) => {
      const forms = pinForms(wanted, fields);
      return forms.length ? forms : tryPins(wanted, fields);
    },
    start: (goal) => {
      world.goal = { ...goal, open: true, stopped: undefined };
      world.just = undefined;
      enter();
    },
    forgetPins: () => {
      open = { ...open, oldKey: false, pins: new Set() };
    },
    begin: () => run(0),
    next,
    finishStep,
    later: (milliseconds, then) => {
      stopBeat();
      beat = setTimeout(then, milliseconds);
    },
  };

  function stop(): void {
    const { goal } = world;
    if (!goal?.open) return;
    const { phase, touched, stop: was } = goal.now;
    const step = current()?.step;
    const inUse = step?.kind === 'touch' ? step.cards : step?.kind === 'new-card' ? [step.card] : [];
    const locked = inUse.find((name) => (byName(name)?.tries ?? 1) < 1);
    const middle = current()?.step.kind === 'touch' && (phase === 'run' || phase === 'missed');
    stopWait();
    stopBeat();
    if (phase === 'done') goal.at += 1;
    if (goal.at >= goal.steps.length) {
      goal.at -= 1;
      return next();
    }
    // Before there is a passphrase nothing can be kept, so the goal starts again from its first step. A key that is made in
    // AWS KMS is kept without one.
    if (!world.locked && !goal.steps.slice(0, goal.at).some((made) => made.step.kind === 'aws-run')) goal.at = 0;
    closeAll();
    world.choosing = undefined;
    goal.open = false;
    goal.stopped = TODAY;
    const why: Now['stop'] = locked !== undefined ? { why: 'locked', card: locked } : middle ? (was ?? { why: 'stopped' }) : undefined;
    show(resting({ touched: middle ? touched : undefined, stop: why }));
  }

  /** Ends the plan that is stopped. What it made stays: ending erases no card and deletes no file. */
  function endPlan(): void {
    const { goal } = world;
    if (!goal || goal.open) return;
    world.just = { ended: { title: goal.title, steps: goal.steps.slice(0, goal.at).map((made) => made.step), notes: [] } };
    world.goal = world.waiting.pop();
    closeAll();
    changed();
  }

  /** The state of a goal that is not open. `middle`: it stopped in the middle of the touches, which start again. */
  const resting = (middle: Pick<Now, 'touched' | 'stop'>): Now => ({ ...middle, phase: 'form', ask: world.locked ? { kind: 'open', then: { do: 'continue' } } : undefined });

  function act(what: Act): void {
    const { goal } = world;
    switch (what.do) {
      case 'start': {
        const makes = parts.map((p) => p.makes?.[what.want.way]).find(Boolean);
        if (!mayStart(world, ['me']) || !makes || !machine.isOpen() || !makes.preview(world, what.want).plan.canStart) return;
        machine.forgetPins();
        const made = makes.goal(world, what.want);
        park(world);
        return machine.start({ ...made, owners: ['me'] });
      }
      case 'stop':
        return stop();
      case 'pick':
        if (current()?.step.kind !== 'new-card' || !['pick', 'look', 'pin'].includes(goal?.now.phase ?? '')) return;
        choice.picked = what.card;
        choice.change = what.change ? what.card : '';
        if (what.card) choice.lost = false;
        choice.held = '';
        return seeNewCard();
      case 'look': {
        const card = world.cards.find((c) => c.id === goal?.now.fresh);
        if (!card || card.id !== what.card || goal?.now.phase !== 'look') return;
        if (what.look || what.note) Object.assign(card, { look: what.look, note: what.note });
        choice.looked.add(card.id);
        choice.change = '';
        return seeNewCard();
      }
      case 'end-plan':
        return endPlan();
      case 'stop-practising':
        if (!goal?.practising) return;
        if (goal.open) stop();
        return endPlan();
      case 'unlock':
        return askUnlock(what.card);
      case 'continue':
        if (goal && !goal.open && machine.isOpen()) machine.start(goal);
        return;
      case 'again': {
        const made = current();
        if (!made || goal?.now.phase !== 'missed') return;
        const fresh = world.cards.find((c) => c.id === goal.now.fresh);
        if (made.step.kind === 'new-card') {
          if (fresh) waitFor(fresh, made.step.card, { phase: 'touch', fresh: fresh.id });
          return;
        }
        goal.now = { phase: 'cards' };
        seeCards();
        // The PINs are known already, and a yes was given for this step, so it begins at once when every card is there.
        const { ask } = goal.now as Now;
        if (((ask?.kind === 'begin' && !ask.oldKey) || ask?.kind === 'end') && !ask.pins.length) run(0);
        return;
      }
      case 'next':
        // A step that asks something, or that has no page yet, cannot be passed.
        // The keyring file is saved, and the person goes on.
        if (goal?.open && (goal.now.oldKey?.opened || (goal.now.keyring && goal.now.phase === 'done'))) next();
        return;
      default: {
        const does = parts.map((p) => p.acts?.[what.do]).find(Boolean) as ((m: Machine, a: Act) => void) | undefined;
        does?.(machine, what);
      }
    }
  }

  /* ---- a locked root card ---- */

  function sayUnlock(unlock: NonNullable<NonNullable<View['just']>['unlock']>): void {
    world.just = { ...world.just, unlock };
    changed();
  }

  /** "Unlock" on the page of a locked root card: the questions, or why there is nothing to unlock. */
  function askUnlock(name: string): void {
    const card = byName(name);
    if (card?.role !== 'root' || !card.plugged || (world.goal?.open && world.goal.now.phase !== 'missed')) return;
    const about = { card: name, lines: [] };
    if (card.tries > 0) return sayUnlock({ ...about, end: card.tries === 1 ? 'one-try' : 'not-locked' });
    sayUnlock({ ...about, end: 'asks', ask: { kind: 'unlock', card: name, pin: pinOf(name, 'root', 3) } });
  }

  function answerUnlock(ask: Extract<Ask, { kind: 'unlock' }>, fields: Record<string, string>): Problem[] {
    const card = byName(ask.card);
    // A question that is not on the screen any more is not answered.
    if (!card || world.just?.unlock?.ask !== ask) return [];
    const typed = fields.passphrase ?? '';
    const pin = fields[pinField(ask.card)] ?? '';
    const wrong: Problem[] = [];
    if (!typed) wrong.push({ field: 'passphrase', why: 'empty' });
    const why = pinProblem(ask.pin, pin);
    if (why) wrong.push({ field: pinField(ask.card), why });
    else if (fields['pin-again'] !== pin) wrong.push({ field: 'pin-again', why: 'not-same' });
    if ((fields['yes-name'] ?? '').trim() !== ask.card) wrong.push({ field: 'yes-name', why: 'other-name' });
    // The form of everything first, and only then the locked file.
    if (!wrong.length && passphrase !== undefined && passphrase !== typed) wrong.push({ field: 'passphrase', why: 'wrong' });
    if (wrong.length) return wrong;
    card.tries = 3;
    pins.set(ask.card, pin);
    open.ritueel = true;
    const line = (code: 'unlock-pin' | 'read-keys') => ({ code, card: ask.card, key: '', touches: 0, done: 0, finished: true });
    // The plan that stopped goes on, and the page of the unlock still says how it ended.
    if (world.goal) act({ do: world.goal.open ? 'again' : 'continue' });
    sayUnlock({ card: ask.card, end: 'done', lines: [line('unlock-pin'), line('read-keys')] });
    return [];
  }

  /* ---- answers ---- */

  function answer(ask: Ask, fields: Record<string, string>): Problem[] {
    const { goal } = world;
    // An area takes the answers to its own questions. They can stand outside a goal, for example on the page of a key.
    const takes = parts.map((p) => p.answers?.[ask.kind]).find(Boolean) as ((m: Machine, a: Ask, f: Record<string, string>) => Problem[]) | undefined;
    if (takes) return takes(machine, ask, fields);
    if (ask.kind === 'unlock') return answerUnlock(ask, fields);
    // A question that is not on the screen any more is not answered.
    if (ask.kind !== 'open' && goal?.now.ask !== ask) return [];
    switch (ask.kind) {
      case 'open': {
        const typed = fields.passphrase ?? '';
        if (!typed) return [{ field: 'passphrase', why: 'empty' }];
        if (passphrase !== undefined && passphrase !== typed) return [{ field: 'passphrase', why: 'wrong' }];
        open.ritueel = true;
        act(ask.then);
        return [];
      }
      case 'new-passphrase': {
        const typed = fields.passphrase ?? '';
        if (typed.length < ask.shortest) return [{ field: 'passphrase', why: 'short' }];
        if (fields['passphrase-again'] !== typed) return [{ field: 'passphrase-again', why: 'not-same' }];
        passphrase = typed;
        world.locked = true;
        open.ritueel = true;
        next();
        return [];
      }
      case 'old-key': {
        const old = goal?.now.oldKey;
        if (!goal || !old) return [];
        const noFile = old.from === 'file' && !old.file;
        const empty = !fields['old-passphrase'];
        if (noFile || empty) {
          show({ ...goal.now, oldKey: { ...old, noFile } });
          return [...(noFile ? [{ field: 'file', why: 'empty' } as const] : []), ...(empty ? [{ field: 'old-passphrase', why: 'empty' } as const] : [])];
        }
        open.oldKey = true;
        world.person = { name: old.inGpg.name, address: old.inGpg.address };
        if (old.from === 'gpg') next();
        else show({ phase: 'form', oldKey: { ...old, noFile: false, opened: old.inGpg } });
        return [];
      }
      case 'new-pin': {
        const made = current();
        const typed = fields[pinField(ask.pin.card)] ?? '';
        const why = pinProblem(ask.pin, typed);
        if (why) return [{ field: pinField(ask.pin.card), why }];
        const card = world.cards.find((c) => c.id === goal?.now.fresh);
        if (!card || made?.step.kind !== 'new-card') return [];
        pins.set(ask.pin.card, typed);
        open.pins.add(ask.pin.card);
        waitFor(card, ask.pin.card, { phase: 'touch', fresh: card.id });
        return [];
      }
      case 'begin':
        return begin(ask, fields);
      case 'yes':
        if ((fields['yes-name'] ?? '').trim() !== ask.name) return [{ field: 'yes-name', why: 'other-name' }];
        // A ceremony in AWS KMS asks the yes on its own page, and then works.
        if (current()?.step.kind === 'aws-run') {
          show({ phase: 'run' });
          machine.later(2000, () => machine.finishStep(1900));
          return [];
        }
        // A step with touches that asked for the yes itself begins its touches.
        if (current()?.step.kind === 'touch') run(0);
        else next();
        return [];
      default:
        return [];
    }
  }

  const pinForms = (wanted: PinWanted[], fields: Record<string, string>): Problem[] =>
    wanted.flatMap((pin) => {
      const why = pinProblem(pin, fields[pinField(pin.card)] ?? '');
      return why ? [{ field: pinField(pin.card), why }] : [];
    });

  function tryPins(wanted: PinWanted[], fields: Record<string, string>): Problem[] {
    const wrong: Problem[] = [];
    for (const pin of wanted) {
      const card = byName(pin.card);
      if (!card) continue;
      const right = pins.get(pin.card);
      const field = pinField(pin.card);
      if (card.tries < 1) wrong.push({ field, why: 'locked' });
      else if (right !== undefined && right !== fields[field]) {
        card.tries -= 1;
        wrong.push(card.tries ? { field, why: 'wrong', left: card.tries } : { field, why: 'locked' });
      }
    }
    if (wrong.length) return wrong;
    for (const pin of wanted) {
      open.pins.add(pin.card);
      const card = byName(pin.card);
      if (card) card.tries = 3;
    }
    return [];
  }

  function begin(ask: Extract<Ask, { kind: 'begin' }>, fields: Record<string, string>): Problem[] {
    // First the form of everything, and only then a try on a card.
    const forms = pinForms(ask.pins, fields);
    if (ask.oldKey && !fields['old-passphrase']) forms.push({ field: 'old-passphrase', why: 'empty' });
    if (forms.length) return forms;
    const wrong = tryPins(ask.pins, fields);
    // The last try is used: the step shows the page of the locked card.
    if (wrong.some((w) => w.why === 'locked') && ask.pins.some((p) => byName(p.card)?.role === 'root' && byName(p.card)?.tries === 0)) seeCards();
    if (wrong.length) return wrong;
    if (ask.oldKey) open.oldKey = true;
    // A step without touches begins its work: what it asked for is open now.
    if (current()?.step.kind === 'touch') run(0);
    else enter();
    return [];
  }

  /* ---- the strip "Try it" ---- */

  const controls: Controls = {
    pullStick: () => {
      world.stickOut = !world.stickOut;
      changed();
    },
    plug,
    touch,
    allTouches: () => {
      for (let i = 0; i < 60; i++) {
        const id = world.goal?.now.waits?.id;
        if (id === undefined || !world.goal?.open) return;
        touch(id);
      }
    },
    timeRunsOut: () => {
      if (world.goal?.open && world.goal.now.waits) late();
    },
    oneMoreCard: () => {
      let card = world.cards.find((c) => !c.name && !c.plugged);
      if (!card) {
        card = newCard();
        world.cards.push(card);
      }
      plug(card.id);
    },
    otherCard: () => {
      const step = current()?.step;
      const needed = step?.kind === 'touch' ? step.cards : [];
      const card = world.cards.find((c) => c.name && !c.plugged && !c.lost && !needed.includes(c.name));
      if (card) plug(card.id);
    },
    jump: (id) => {
      stopWait();
      stopBeat();
      world = freshWorld();
      passphrase = undefined;
      pins = new Map();
      open = { ritueel: true, oldKey: true, pins: new Set(['root-a', 'root-b', 'day-a']) };
      parts.flatMap((p) => p.jumps ?? []).find((j) => j.id === id)?.set(machine);
      if (!world.goal?.open) {
        closeAll();
        if (world.goal) world.goal.now = resting({ touched: world.goal.now.touched, stop: world.goal.now.stop });
      }
      changed();
    },
  };

  return {
    engine: {
      view: () => (view ??= look()),
      subscribe: (listener) => {
        listeners.add(listener);
        return () => void listeners.delete(listener);
      },
      preview: async (want) => {
        const makes = parts.map((p) => p.makes?.[want.way]).find(Boolean);
        if (!makes) throw new Error(`no plan for ${want.way} yet`);
        return makes.preview(world, want);
      },
      change: async (want) => {
        const plan = parts.map((p) => p.change).find(Boolean);
        if (!plan) throw new Error(`no plan for ${want.goal} yet`);
        return plan(world, want);
      },
      act: async (what) => act(what),
    },
    answer,
    controls,
  };
}

export const JUMPS = [{ id: 'start', title: 'First start' }, ...parts.flatMap((p) => p.jumps ?? []).map(({ id, title }) => ({ id, title }))];
