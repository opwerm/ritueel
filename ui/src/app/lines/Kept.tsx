// After a stop: what is kept, and what is still to do in the step that stopped. It stands beside "Continue with …", on the page
// of the step and on the first page of the app after "Stop for now" or a new start.
import type { Goal } from '../engine/types';
import { list } from '../lib/words';
import { Quiet } from '../ui/bits';
import { Head, KeptList, Lines } from './Lines';
import { keptLines, whyAgain, type TouchStep } from './words';

interface KeptProps {
  goal: Goal;
  /** What a step with touches says when it is done (areas/index.ts). */
  doneOf: (step: TouchStep) => string;
  /** The parts of the plan that come after, on the first page. */
  rest?: string[];
}

export function Kept({ goal, doneOf, rest = [] }: KeptProps) {
  const { now, steps, at } = goal;
  const kept = keptLines(steps.slice(0, at), doneOf);
  const step = steps[at];
  const touches = step?.kind === 'touch' && !!now.lines?.length;
  if (!kept.length && !touches && !rest.length) return null;
  return (
    <div className="max-lg:mt-6.5 lg:mt-2.5">
      {kept.length > 0 && (
        <>
          <Head big>Kept</Head>
          <KeptList lines={kept} />
        </>
      )}
      {touches && (
        <>
          <Lines step={step} now={now} head={now.stop ? 'Still to do' : 'Next'} big />
          {now.stop && <Quiet>{whyAgain(step)}</Quiet>}
        </>
      )}
      {rest.length > 0 && <Quiet>{`Then: ${list(rest)}.`}</Quiet>}
    </div>
  );
}
