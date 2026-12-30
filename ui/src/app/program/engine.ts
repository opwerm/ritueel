// The engine of the program's own page: it asks the program behind the window, and knows nothing itself. The messages are those
// of internal/window (doc.go there):
//
//   GET /view?after=N   waits until the state is newer than N, then gives {"number":M,"view":{...}}
//   POST /act           one wish of the person, answered with 202 when it is taken
//   POST /preview       the plan of a wish: of a Want, or of a ChangesWant, which has the member "goal"
//
// The page keeps nothing. ritueel leaves it for each question and loads it anew, and then it starts with the view after 0.
import type { ChangesPreview, ChangesWant } from '../engine/changes';
import type { Act, Engine, Preview, View, Want } from '../engine/types';
import { count, type Check } from './check';
import * as form from './form';

/** Milliseconds. */
export const TIMES = {
  /** After an answer "not now", and after one that got lost. */
  again: 250,
  /** How long an answer that comes at once may take, until the page says that it waits. */
  slow: 5000,
  /** How long the same wish counts as the same press, when no new state came. */
  same: 1000,
};
/** How often in a row the program may fail to answer a view or a plan, and how often it may say "not now" to a wish. */
const TRIES = 4;

/**
 * How the page stands with the program: no view yet, none for too long, all is well, no answer any more, or an answer that
 * the page cannot use.
 */
export type Health = 'starting' | 'slow' | 'well' | 'lost' | 'broken';
/** What happened to the last wish or plan. It stands at the foot of the window until something else happens. */
export type Trouble = 'slow' | 'not-now' | 'not-known' | 'fault';
export interface Standing {
  health: Health;
  trouble?: Trouble;
}

export interface ProgramEngine {
  /** Its view() can be called once the health is "well". */
  engine: Engine;
  /** The same object until something changes. */
  standing: () => Standing;
  /** Asks for the first view, or once more after the program was lost. */
  start: () => void;
  /** The window goes to another page: nothing is asked and nothing is said any more. */
  end: () => void;
  /** The person went on: the last trouble is no news any more. */
  calm: () => void;
}

export interface Ways {
  /** The `fetch` of the browser. */
  ask: (path: string, how: RequestInit) => Promise<Response>;
  /** Calls `then` later. Gives the function that prevents it. */
  later?: (milliseconds: number, then: () => void) => () => void;
}

/** Status 0: there was no answer. */
interface Answer {
  status: number;
  text: string;
}

const byTimer = (milliseconds: number, then: () => void) => {
  const timer = setTimeout(then, milliseconds);
  return () => clearTimeout(timer);
};

function read<T>(text: string, check: Check<T>): T | undefined {
  try {
    const value: unknown = JSON.parse(text);
    return check(value) === undefined ? (value as T) : undefined;
  } catch {
    return undefined;
  }
}

/** A promise that never ends, for a plan that nobody waits for any more. */
const never = <T>() => new Promise<T>(() => undefined);

export function createProgramEngine({ ask, later = byTimer }: Ways): ProgramEngine {
  let view: View | undefined;
  let standing: Standing = { health: 'starting' };
  const listeners = new Set<() => void>();
  /** Counts the starts. What an older one still waits for is not used. */
  let run = 0;
  let live = false;

  const changed = () => {
    for (const listener of [...listeners]) listener();
  };
  function stand(next: Partial<Standing>): void {
    const { health, trouble } = { ...standing, ...next };
    if (health === standing.health && trouble === standing.trouble) return;
    standing = { health, trouble };
    changed();
  }
  const pause = (milliseconds: number) => new Promise<void>((end) => void later(milliseconds, end));

  async function say(path: string, message?: unknown): Promise<Answer> {
    try {
      const headers = { 'Content-Type': 'application/json' };
      const answer = await ask(path, message === undefined ? { headers } : { method: 'POST', headers, body: JSON.stringify(message) });
      return { status: answer.status, text: await answer.text() };
    } catch {
      return { status: 0, text: '' };
    }
  }

  /** Says that ritueel is slow, when it is. Gives the function that ends the wait. */
  function patience(): () => void {
    let told = false;
    const stop = later(TIMES.slow, () => {
      told = true;
      if (live) stand({ trouble: 'slow' });
    });
    return () => {
      stop();
      if (told && standing.trouble === 'slow') stand({ trouble: undefined });
    };
  }

  /* ---- the view ---- */

  const viewForm: Check<{ number: number; view: View }> = (value) => {
    const { number, view: shown, ...rest } = (value ?? {}) as Record<string, unknown>;
    return Object.keys(rest).length ? ' has a strange member' : (count(number) ?? form.view(shown));
  };

  async function follow(mine: number): Promise<void> {
    let number = 0;
    let failed = 0;
    while (live && mine === run) {
      const { status, text } = await say(`/view?after=${number}`);
      if (!live || mine !== run) return;
      if (status === 200) {
        const news = read(text, viewForm);
        if (!news || news.number <= number) return stand({ health: 'broken', trouble: undefined });
        failed = 0;
        ({ number, view } = news);
        standing = { health: 'well', trouble: standing.trouble === 'slow' ? 'slow' : undefined };
        changed();
        continue;
      }
      // While a question is open the program says nothing. It loads the page anew after that, or it is ready in a moment.
      if (status !== 409) {
        failed += 1;
        const passes = status === 0 || status === 500;
        if (!passes || failed >= TRIES) return stand({ health: status === 0 ? 'lost' : 'broken', trouble: undefined });
      }
      await pause(TIMES.again);
    }
  }

  function start(): void {
    live = true;
    run += 1;
    const mine = run;
    view = undefined;
    stand({ health: 'starting', trouble: undefined });
    later(TIMES.slow, () => {
      if (mine === run && standing.health === 'starting') stand({ health: 'slow' });
    });
    void follow(mine);
  }

  /* ---- a wish ---- */

  /** One wish after the other: the program refuses one beside another. */
  let line = Promise.resolve();
  /** The wishes that were pressed and brought no new state yet. A second press of the same button is not a second wish. */
  const pressed = new Set<string>();

  /** Whether the wish was taken. */
  async function send(wish: Act): Promise<boolean> {
    const before = view;
    const done = patience();
    let answer = await say('/act', wish);
    // "Not now" means that nothing was taken, so the wish can be said again, as long as the person still sees the same.
    for (let i = 1; answer.status === 409 && i < TRIES && live && view === before; i++) {
      await pause(TIMES.again);
      if (live && view === before) answer = await say('/act', wish);
    }
    done();
    const taken = answer.status === 202;
    // A wish that got lost is never said twice: nobody knows whether it was taken.
    const trouble = answer.status === 409 ? 'not-now' : answer.status === 400 || answer.status === 413 ? 'not-known' : 'fault';
    if (live) stand({ trouble: taken ? undefined : trouble });
    return taken;
  }

  function act(wish: Act): Promise<void> {
    const text = JSON.stringify(wish);
    if (!live || pressed.has(text)) return Promise.resolve();
    pressed.add(text);
    const from = view;
    line = line.then(async () => {
      const taken = live && (await send(wish));
      // After a new state, or after a refusal that the page tells of, the same press means it once more.
      if (!taken || view !== from) return void pressed.delete(text);
      later(TIMES.same, () => pressed.delete(text));
    });
    return line;
  }

  /* ---- a plan ---- */

  /** The newest question for a plan. The program ends an older one, and no page waits for it any more. */
  let asked = 0;

  async function plan<T>(want: Want | ChangesWant, check: Check<T>): Promise<T> {
    asked += 1;
    const mine = asked;
    const done = patience();
    for (let failed = 0; ; ) {
      const { status, text } = await say('/preview', want);
      if (!live || mine !== asked) {
        done();
        return never<T>();
      }
      const passes = status === 0 || status === 500;
      if (passes) failed += 1;
      if (status === 409 || (passes && failed < TRIES)) {
        await pause(TIMES.again);
        continue;
      }
      done();
      const right = status === 200 ? read(text, check) : undefined;
      stand({ trouble: right ? undefined : status === 400 ? 'not-known' : 'fault' });
      if (!right) throw new Error('there is no plan');
      return right;
    }
  }

  return {
    engine: {
      view: () => {
        if (!view) throw new Error('there is no view yet');
        return view;
      },
      subscribe: (listener) => {
        listeners.add(listener);
        return () => void listeners.delete(listener);
      },
      preview: (want) => plan<Preview>(want, form.preview),
      change: (want) => plan<ChangesPreview>(want, form.change),
      act,
    },
    standing: () => standing,
    start,
    end: () => {
      live = false;
      run += 1;
    },
    calm: () => {
      if (standing.trouble !== 'slow') stand({ trouble: undefined });
    },
  };
}
