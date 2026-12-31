// The app: the head with its two tabs, one page, and the line that a screen reader hears. It talks to the engine of
// engine/types.ts and to nothing else.
import { useEffect, useRef, useState } from 'react';
import Link from '@mui/material/Link';
import { areaPage, choicesOf } from './areas';
import { Eel } from './draw/marks';
import { AppProvider, useEngine, useOutfit, useView, type Outfit } from './engine/context';
import type { Engine, Goal, Phase, Want, Way } from './engine/types';
import { useFocusRules } from './lib/focus';
import { cameFrom, keepAddress, parse, swapTo, to, useHash, wantIn, withWant, type Route } from './lib/route';
import { WAY_WORDS } from './lib/words';
import { freeOwners } from './lib/waits';
import { Cards } from './screens/Cards';
import { Choose } from './screens/Choose';
import { EndPlan } from './screens/EndPlan';
import { WrongCard } from './screens/WrongCard';
import { WhichPage } from './screens/GoalList';
import { doingOf } from './lib/doing';
import { Kicker } from './ui/layout';
import { Keys } from './screens/Keys';
import { Plan, Result, usePreview } from './screens/Make';
import { NotYet } from './screens/NotYet';
import { StepFrame } from './screens/StepFrame';
import { Button } from './ui/bits';
import { T } from './ui/T';

const FIRST_WANT: Omit<Want, 'way'> = { place: 'cards', days: 1, old: true, cloudSign: false };

/** Phases that differ only in what is plugged in. Between them the page stays the same. */
const SAME_PAGE: ReadonlySet<Phase> = new Set<Phase>(['plug', 'pin', 'cards', 'ready']);

const withAbout = ({ title, about }: Goal) => (about ? `${title} · ${about}` : title);

function stepKey({ id, at, now }: Goal): string {
  const { opened, differs } = now.root?.sign ?? {};
  return ['step', id, at, SAME_PAGE.has(now.phase) ? 'desk' : now.phase, now.oldKey?.opened ? 'opened' : '', opened ?? '', differs ? 'differs' : ''].join(' ');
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
  // Each page is noted, so that a "Back" can go where the person came from.
  cameFrom(hash);
  // A goal that is not finished comes first: until it is, the first page is the one that goes on with it.
  const { choose } = view;
  // Each folder of a choice is a page of its own, so the focus goes to the heading.
  const chooseKey = choose && JSON.stringify(['choose', choose.kind, choose.nth, choose.folder?.place, choose.folder?.names, choose.why]);
  const pageKey = chooseKey ?? (onStep ? stepKey(goal) : goal ? `stopped ${goal.id} ${JSON.stringify(route)}` : JSON.stringify(route));
  useFocusRules(main, live, pageKey, goal?.now.phase ?? '');
  // When the goal is finished, the first page follows, and not the plan that started it.
  const goalId = goal?.id;
  useEffect(() => {
    if (goalId) swapTo(to.keys);
  }, [goalId]);
  // Beside a stopped plan the keys and the cards stay in reach, to look at. With several owners, the others can go on.
  const stopped = !!goal && !goal.open;
  const tabs = !onStep && !choose && (view.owners.length > 0 || (stopped && view.cards.some((c) => c.name)));
  // The tab stays where the person came from: only the pages of the two tabs themselves change it.
  const cardsPage = route.page === 'cards' || (route.page === 'area' && route.name === 'card');
  const keysPage = route.page === 'keys' || route.page === 'look' || (route.page === 'area' && route.name === 'key');
  const tab = useRef(cardsPage);
  if (cardsPage || keysPage) tab.current = cardsPage;
  const onCards = tab.current;
  const doing = onStep || choose ? undefined : doingOf(view, route);
  const inBar = onStep ? withAbout(goal) : doing;
  const beside = stopped && (freeOwners(view).length > 0 || route.page === 'cards' || route.page === 'look' || (route.page === 'area' && ['card', 'key', 'end-plan', 'wrong-card'].includes(route.name)));
  const onPlan = stopped && (route.page === 'keys' || !beside);

  return (
    <div className="flex min-h-screen flex-col">
      <a
        className="absolute -top-15 left-2 z-9 bg-ink px-3.5 py-2.5 text-bg underline focus:top-2"
        href="#main"
        onClick={(e) => {
          // The hash is the address of the page, so the link only sets the focus.
          e.preventDefault();
          main.current?.querySelector<HTMLElement>('h1')?.focus();
        }}
      >
        Go to the content
      </a>
      <header className="flex min-h-15 items-center gap-3.5 border-b border-line px-[clamp(16px,4vw,40px)] py-2">
        <span className="flex items-center gap-2.5 text-big font-semibold">
          <Eel />
          <span>ritueel</span>
        </span>
        {inBar && (
          <span className="border-l border-line pl-3.5 text-small text-dim max-sm:hidden">
            <T>{inBar}</T>
          </span>
        )}
        {tabs && (
          <nav className="ml-auto flex gap-0.5" aria-label="Your keys and your cards">
            <Tab href={stopped && view.owners.length ? to.look : to.keys} here={!onCards && !onPlan}>
              Keys
            </Tab>
            <Tab href={to.cards} here={onCards && !onPlan}>
              Cards
            </Tab>
          </nav>
        )}
        {onStep && (
          <div className="ml-auto flex flex-wrap justify-end gap-2">
            {goal.practising && (
              <Button small onClick={() => void engine.act({ do: 'stop-practising' })}>
                Stop practising
              </Button>
            )}
            <Button small onClick={() => void engine.act({ do: 'stop' })}>
              Stop for now
            </Button>
          </div>
        )}
      </header>
      <main id="main" ref={main} className="mx-auto w-full max-w-[1180px] flex-1 px-[clamp(16px,4vw,40px)] pt-[clamp(22px,4vw,44px)] pb-16">
        {inBar && !onPlan && <Kicker>{inBar}</Kicker>}
        {choose ? <Choose key={chooseKey} choose={choose} /> : onStep ? <StepFrame goal={goal} /> : onPlan ? <Keys /> : <Page route={route} hash={hash} />}
      </main>
      <div ref={live} className="sr-only" aria-live="polite" />
      {Bar && <Bar />}
    </div>
  );
}

const TAB = 'inline-flex min-h-11 items-center border-b-3 px-3.5 font-semibold';

/** The two entries on top are links to pages, so they are links for a screen reader too, and not tabs. */
const Tab = ({ href, here, children }: { href: string; here: boolean; children: string }) => (
  <Link href={href} underline="none" aria-current={here ? 'page' : undefined} className={`${TAB} ${here ? 'border-ink text-ink' : 'border-transparent text-dim'}`}>
    {children}
  </Link>
);

type Wants = Partial<Record<Way, Want>>;

/** What the address holds of an earlier loading of the page. */
function wantsOf(hash: string): Wants {
  const want = wantIn(hash);
  return want ? { [want.way]: want } : {};
}

function Page({ route, hash }: { route: Route; hash: string }) {
  const [wants, setWants] = useState(() => wantsOf(hash));
  switch (route.page) {
    case 'keys':
      return <Keys />;
    case 'cards':
      return <Cards />;
    case 'look':
      return <Keys look />;
    case 'result':
    case 'plan': {
      const { way } = route;
      if (!choicesOf(way)) return <NotYet title={`${WAY_WORDS[way].choice}.`} />;
      const want = wants[way] ?? wantOf(way);
      return <Make key={way} page={route.page} want={want} change={(next) => setWants({ ...wants, [way]: next })} />;
    }
    case 'area': {
      if (route.name === 'goal') return <WhichPage rest={route.rest} />;
      if (route.name === 'end-plan') return <EndPlan />;
      if (route.name === 'wrong-card') return <WrongCard rest={route.rest} />;
      const Area = areaPage(route.name);
      return Area ? <Area rest={route.rest} /> : <NotYet />;
    }
  }
}

/** The same object each time, so that the Preview is asked for once. */
const FIRST: Wants = {};
const wantOf = (way: Way): Want => (FIRST[way] ??= { way, ...FIRST_WANT });

function Make({ page, want, change }: { page: 'result' | 'plan'; want: Want; change: (want: Want) => void }) {
  const preview = usePreview(want);
  useEffect(() => keepAddress(withWant(to[page](want.way), want)), [page, want]);
  return page === 'result' ? <Result want={want} change={change} preview={preview} /> : <Plan want={want} preview={preview} />;
}
