// A step of a goal: the line that says where the person is, and the page of the step.
import { runWords, stepPage } from '../areas';
import type { Goal, StepKind } from '../engine/types';
import { Mark } from '../draw/marks';
import { Actions, Button, Dashed, H1 } from '../ui/bits';
import { useEngine } from '../engine/context';
import { T } from '../ui/T';

/** The steps with the drawn computer beside the words. */
const TWO_COLUMNS: ReadonlySet<StepKind> = new Set<StepKind>(['new-card', 'touch', 'make-key', 'root-make', 'root-certificate', 'by-itself']);

export function Path({ goal }: { goal: Goal }) {
  const part = goal.steps[goal.at]?.part ?? 0;
  const inPart = goal.steps.flatMap((s, i) => (s.part === part ? [i] : []));
  const nth = inPart.indexOf(goal.at);
  const pips = inPart.length > 1 && (
    <span className="pips" aria-hidden="true">
      {inPart.map((i) => (
        <i key={i} className={i < goal.at ? 'd' : i === goal.at ? 'n' : ''} />
      ))}
    </span>
  );
  return (
    <nav className="path" aria-label="Where you are">
      <ol>
        {goal.parts.map((name, i) => (
          <li key={i} className={i < part ? 'done' : i === part ? 'now' : 'todo'} aria-current={i === part ? 'step' : undefined}>
            <span className="pn" aria-hidden="true">
              {i < part ? <Mark name="tick" /> : i + 1}
            </span>
            <span>
              <T>{name}</T>
              {i < part && <span className="vh"> (done)</span>}
            </span>
            {i === part && pips}
            {i === part && inPart.length > 1 && (
              <span className="vh">
                , step {nth + 1} of {inPart.length}
              </span>
            )}
          </li>
        ))}
      </ol>
      <p className="path-m" aria-hidden="true">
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

export function StepFrame({ goal }: { goal: Goal }) {
  const step = goal.steps[goal.at];
  if (!step) return null;
  const Page = stepPage(step.kind);
  return (
    <>
      <Path goal={goal} />
      <section className={TWO_COLUMNS.has(step.kind) ? 'step cols' : 'step'}>
        {Page ? <Page key={goal.at} step={step} goal={goal} now={goal.now} words={step.kind === 'touch' ? runWords(step.run) : undefined} /> : <NotBuilt title={step.title} />}
      </section>
    </>
  );
}
