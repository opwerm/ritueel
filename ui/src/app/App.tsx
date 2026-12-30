// The app: the head with its two tabs, one page, and the line that a screen reader hears. It talks to the engine of
// engine/types.ts and to nothing else.
import { useEffect, useRef, useState } from 'react';
import { areaPage, choicesOf } from './areas';
import { Eel } from './draw/marks';
import { AppProvider, useEngine, useOutfit, useView, type Outfit } from './engine/context';
import type { Engine, Goal, Phase, Want, Way } from './engine/types';
import { useFocusRules } from './lib/focus';
import { parse, swapTo, to, useHash, type Route } from './lib/route';
import { WAY_WORDS } from './lib/words';
import { Cards } from './screens/Cards';
import { Keys } from './screens/Keys';
import { Plan, Result, usePreview } from './screens/Make';
import { NotYet } from './screens/NotYet';
import { StepFrame } from './screens/StepFrame';
import { Button } from './ui/bits';
import { T } from './ui/T';

const FIRST_WANT: Omit<Want, 'way'> = { place: 'cards', days: 1, old: true, cloudSign: false };

/** Phases that differ only in what is plugged in. Between them the page stays the same. */
const SAME_PAGE: ReadonlySet<Phase> = new Set<Phase>(['plug', 'pin', 'cards', 'ready']);

function stepKey({ id, at, now }: Goal): string {
  return ['step', id, at, SAME_PAGE.has(now.phase) ? 'desk' : now.phase, now.oldKey?.opened ? 'opened' : ''].join(' ');
}

export function App({ engine, outfit }: { engine: Engine; outfit: Outfit }) {
  return (
    <AppProvider engine={engine} outfit={outfit}>
      <Shell />
    </AppProvider>
  );
}

function Shell() {
  const view = useView();
  const engine = useEngine();
  const { Bar } = useOutfit();
  const hash = useHash();
  const main = useRef<HTMLElement>(null);
  const live = useRef<HTMLDivElement>(null);
  const goal = view.goal;
  const onStep = !!goal?.open;
  const route = parse(hash);
  // A goal that is not finished comes first: until it is, the first page is the one that goes on with it.
  const pageKey = onStep ? stepKey(goal) : goal ? `stopped ${goal.id}` : JSON.stringify(route);
  useFocusRules(main, live, pageKey, goal?.now.phase ?? '');
  // When the goal is finished, the first page follows, and not the plan that started it.
  const goalId = goal?.id;
  useEffect(() => {
    if (goalId) swapTo(to.keys);
  }, [goalId]);
  const tabs = !goal && view.owners.length > 0;
  const onCards = route.page === 'cards' || (route.page === 'area' && route.name === 'card');

  return (
    <>
      <a
        className="skip"
        href="#main"
        onClick={(e) => {
          // The hash is the address of the page, so the link only sets the focus.
          e.preventDefault();
          main.current?.querySelector<HTMLElement>('h1')?.focus();
        }}
      >
        Go to the content
      </a>
      <header className="top">
        <span className="brand">
          <Eel />
          <span>ritueel</span>
        </span>
        {onStep && (
          <span className="top-goal">
            <T>{goal.title}</T>
          </span>
        )}
        {tabs && (
          <nav className="nav" aria-label="Your keys and your cards">
            <a href={to.keys} aria-current={onCards ? undefined : 'page'}>
              Keys
            </a>
            <a href={to.cards} aria-current={onCards ? 'page' : undefined}>
              Cards
            </a>
          </nav>
        )}
        {onStep && (
          <div className="stop">
            <Button small onClick={() => void engine.act({ do: 'stop' })}>
              Stop for now
            </Button>
          </div>
        )}
      </header>
      <main id="main" ref={main}>
        {onStep ? <StepFrame goal={goal} /> : goal ? <Keys /> : <Page route={route} />}
      </main>
      <div ref={live} className="vh" aria-live="polite" />
      {Bar && <Bar />}
    </>
  );
}

function Page({ route }: { route: Route }) {
  const [wants, setWants] = useState<Partial<Record<Way, Want>>>({});
  switch (route.page) {
    case 'keys':
      return <Keys />;
    case 'cards':
      return <Cards />;
    case 'result':
    case 'plan': {
      const { way } = route;
      if (!choicesOf(way)) return <NotYet title={`${WAY_WORDS[way].choice}.`} />;
      const want = wants[way] ?? wantOf(way);
      return <Make key={way} page={route.page} want={want} change={(next) => setWants({ ...wants, [way]: next })} />;
    }
    case 'area': {
      const Area = areaPage(route.name);
      return Area ? <Area rest={route.rest} /> : <NotYet />;
    }
  }
}

/** The same object each time, so that the Preview is asked for once. */
const FIRST: Partial<Record<Way, Want>> = {};
const wantOf = (way: Way): Want => (FIRST[way] ??= { way, ...FIRST_WANT });

function Make({ page, want, change }: { page: 'result' | 'plan'; want: Want; change: (want: Want) => void }) {
  const preview = usePreview(want);
  return page === 'result' ? <Result want={want} change={change} preview={preview} /> : <Plan want={want} preview={preview} />;
}
