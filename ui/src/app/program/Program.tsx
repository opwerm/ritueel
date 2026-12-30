// The page of the program: the app while ritueel answers, and else a plain page that says what to do.
import { Component, useEffect, useMemo, useSyncExternalStore, type ReactNode } from 'react';
import { App } from '../App';
import { Actions, Button, H1, Lead } from '../ui/bits';
import type { Health, ProgramEngine } from './engine';
import { programOutfit } from './outfit';

export const PLAIN: Record<Exclude<Health, 'starting' | 'well'>, { title: string; text: string[] }> = {
  slow: {
    title: 'ritueel does not answer yet.',
    text: ['This window waits for the program. If nothing changes in a minute, close the window and start ritueel again.'],
  },
  lost: {
    title: 'ritueel does not answer any more.',
    text: ['Perhaps the program was closed. If a card still blinks, leave it plugged in until it stops.', 'Then close this window and start ritueel again. It says what is kept, and where you go on.'],
  },
  broken: {
    title: 'This window cannot show what ritueel says.',
    text: ['That is a mistake in ritueel, and not something that you did. If a card still blinks, leave it plugged in until it stops.', 'Then close this window and start ritueel again. If this page comes back, please report it.'],
  },
};

export function PlainPage({ about, again }: { about: keyof typeof PLAIN; again?: () => void }) {
  const { title, text } = PLAIN[about];
  return (
    <main className="mx-auto w-full max-w-[1180px] px-[clamp(16px,4vw,40px)] pt-[clamp(22px,4vw,44px)] pb-16">
      <div role="alert">
        <H1>{title}</H1>
        {text.map((line) => (
          <Lead key={line}>{line}</Lead>
        ))}
      </div>
      {again && (
        <Actions>
          <Button onClick={again}>Ask again</Button>
        </Actions>
      )}
    </main>
  );
}

/** A page that cannot draw what it got is not left empty. */
class Fence extends Component<{ children: ReactNode }, { broken: boolean }> {
  override state = { broken: false };
  static getDerivedStateFromError = () => ({ broken: true });
  override render = () => (this.state.broken ? <PlainPage about="broken" /> : this.props.children);
}

/** The page is loaded anew after each question. The focus then goes to its heading, as on every other new page. */
function Start({ children }: { children: ReactNode }) {
  useEffect(() => document.querySelector<HTMLElement>('main h1')?.focus({ preventScroll: true }), []);
  return children;
}

export function Program({ program }: { program: ProgramEngine }) {
  const { health } = useSyncExternalStore(program.engine.subscribe, program.standing, program.standing);
  const outfit = useMemo(() => programOutfit(program), [program]);
  if (health === 'starting') return null;
  if (health !== 'well') return <PlainPage about={health} again={health === 'lost' ? program.start : undefined} />;
  return (
    <Fence>
      <Start>
        <App engine={program.engine} outfit={outfit} />
      </Start>
    </Fence>
  );
}
