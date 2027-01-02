// What the page of the program gives to the app beside its engine: the way to the questions, the links that ritueel opens, and
// a note at the foot of the window when something went wrong. A drawn card is only a drawing here.
import { useEffect, useSyncExternalStore, type ReactNode } from 'react';
import Alert from '@mui/material/Alert';
import Link from '@mui/material/Link';
import { Mark } from '../draw/marks';
import { useEngine, useView, type Outfit, type QuestionProps } from '../engine/context';
import type { LinkName } from '../engine/types';
import { useBarHeight } from '../lib/bar';
import { useHash } from '../lib/route';
import { Actions, Button, Quiet } from '../ui/bits';
import { T } from '../ui/T';
import { actOf, buttonOf, saysOf } from './ask';
import type { ProgramEngine, Trouble } from './engine';

function Question({ ask, go, children }: QuestionProps) {
  const engine = useEngine();
  const fresh = useView().goal?.now.fresh;
  const says = saysOf(ask);
  return (
    <>
      {/* The plan that is agreed to stands in a box right above. */}
      {says && (
        <div className={ask.kind === 'yes' ? 'mt-4.5' : undefined}>
          <Quiet>{says}</Quiet>
        </div>
      )}
      <Actions close>
        <Button tone="main" onClick={() => void engine.act(actOf(ask, fresh))}>
          {buttonOf(ask, go)}
        </Button>
        {children}
      </Actions>
    </>
  );
}

/** ritueel holds the addresses and opens the page in the normal browser, so there is no address to follow here. */
function OutLink({ to, children }: { to: LinkName; children: ReactNode }) {
  const engine = useEngine();
  return (
    <Link component="button" type="button" className="text-left wrap-anywhere" onClick={() => void engine.act({ do: 'link', to })}>
      {children}
    </Link>
  );
}

export const TROUBLES: Record<Trouble, string> = {
  slow: 'ritueel has not answered yet. It goes on as soon as it can.',
  'not-now': 'ritueel cannot do that now. Look at what the page says, and try again.',
  'not-known': 'ritueel did not understand this page, and did nothing. That is a mistake in ritueel. Please report it.',
  fault: 'Something went wrong in ritueel. Look at what the page says before you try again: it shows what is done.',
};

const makeBar = ({ engine, standing, calm }: ProgramEngine) =>
  function Bar() {
    const { trouble } = useSyncExternalStore(engine.subscribe, standing, standing);
    const hash = useHash();
    const strip = useBarHeight<HTMLDivElement>();
    useEffect(calm, [hash]);
    // The place is there before its words are, so that a screen reader says them.
    return (
      <div ref={strip} role="status" className="sticky bottom-0 z-5">
        {trouble && (
          <div className="border-t border-line bg-bg">
            <div className="mx-auto w-full max-w-[1180px] px-[clamp(16px,4vw,40px)] py-3">
              <Alert severity="warning" icon={<Mark name="warn" />} role="none">
                <T>{TROUBLES[trouble]}</T>
              </Alert>
            </div>
          </div>
        )}
      </div>
    );
  };

export const programOutfit = (program: ProgramEngine): Outfit => ({ Question, Link: OutLink, Bar: makeBar(program) });
