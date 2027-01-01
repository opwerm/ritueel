// A step of a goal: the line that says where the person is, and the page of the step.
import { doneOf, runWords, stepPage } from '../areas';
import type { Goal, StepKind } from '../engine/types';
import { Mark } from '../draw/marks';
import { Actions, Button, Dashed, H1 } from '../ui/bits';
import { Pips } from '../ui/layout';
import { useEngine } from '../engine/context';
import { T } from '../ui/T';

/** The steps with the drawn computer beside the words. */
const TWO_COLUMNS: ReadonlySet<StepKind> = new Set<StepKind>([
  'new-card',
  'touch',
  'make-key',
  'root-make',
  'root-certificate',
  'keyring',
  'by-itself',
  'sign-get',
  'sign-open',
  'sign-limits',
  'sign-unlock',
  'sign-answer',
  'sign-install',
]);

/** The heading of a step is a little smaller than the one of a page. */
const STEP = '[--h1:clamp(2rem,1.3rem+2.1vw,2.9rem)]';
const COLUMNS = '[--desk-top:24px] lg:grid lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)] lg:items-start lg:gap-x-13 lg:[--desk-top:4px]';

/** A part of the goal, and the short line between it and the part before it. */
const PART = "flex items-center gap-2 text-small whitespace-nowrap not-first:before:mx-[9px] not-first:before:h-px not-first:before:w-[clamp(10px,1.8vw,24px)] not-first:before:bg-line not-first:before:content-['']";
const PART_NUMBER = 'inline-grid size-6.5 place-items-center rounded-full border-[1.5px] text-label font-semibold';

export function Path({ goal }: { goal: Goal }) {
  const part = goal.steps[goal.at]?.part ?? 0;
  const inPart = goal.steps.flatMap((s, i) => (s.part === part ? [i] : []));
  const nth = inPart.indexOf(goal.at);
  const pips = inPart.length > 1 && <Pips count={inPart.length} at={nth} />;
  return (
    <nav className="mb-[clamp(22px,4vw,42px)]" aria-label="Where you are">
      <ol className="flex flex-wrap gap-y-2 max-md:sr-only">
        {goal.parts.map((name, i) => (
          <li key={i} className={`${PART} ${i === part ? 'font-semibold text-ink' : 'text-dim'}`} aria-current={i === part ? 'step' : undefined}>
            <span className={`${PART_NUMBER} ${i < part ? 'border-ok text-ok' : i === part ? 'border-ink bg-ink text-bg' : 'border-line'}`} aria-hidden="true">
              {i < part ? <Mark name="tick" /> : i + 1}
            </span>
            <span>
              <T>{name}</T>
              {i < part && <span className="sr-only"> (done)</span>}
            </span>
            {i === part && pips}
            {i === part && inPart.length > 1 && (
              <span className="sr-only">
                , step {nth + 1} of {inPart.length}
              </span>
            )}
          </li>
        ))}
      </ol>
      <p className="hidden flex-wrap items-center gap-2 text-small font-semibold max-md:flex" aria-hidden="true">
        <span>
          Part {part + 1} of {goal.parts.length}: <T>{goal.parts[part]}</T>
        </span>
        {pips}
      </p>
    </nav>
  );
}

/** A step that the plan names and that has no page yet. */
function NotBuilt({ title }: { title: string }) {
  const engine = useEngine();
  return (
    <>
      <H1>{`${title}.`}</H1>
      <Dashed>This page is not part of the app yet. The steps before it are finished and kept.</Dashed>
      <Actions>
        <Button tone="main" onClick={() => void engine.act({ do: 'stop' })}>
          Stop here
        </Button>
      </Actions>
    </>
  );
}

/** data-step: where the focus rules look for the first field (lib/focus.ts). */
export function StepFrame({ goal }: { goal: Goal }) {
  const step = goal.steps[goal.at];
  if (!step) return null;
  const Page = stepPage(step.kind);
  return (
    <>
      <Path goal={goal} />
      <section data-step="" className={`${STEP} ${TWO_COLUMNS.has(step.kind) ? COLUMNS : ''}`}>
        {Page ? <Page key={goal.at} step={step} goal={goal} now={goal.now} words={step.kind === 'touch' ? runWords(step.run) : undefined} doneOf={doneOf} /> : <NotBuilt title={step.title} />}
      </section>
    </>
  );
}
