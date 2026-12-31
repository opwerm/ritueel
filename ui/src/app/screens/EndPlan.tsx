// Before a stopped plan is ended: what stays, and then what is lost.
import { useEngine, useView } from '../engine/context';
import { swapTo, to } from '../lib/route';
import { Actions, Button, GoTo, H1, Quiet } from '../ui/bits';
import { H2, Kicker } from '../ui/layout';
import { T } from '../ui/T';
import { NOTHING_ERASED, Stays } from './Ended';

export function EndPlan() {
  const { goal } = useView();
  const engine = useEngine();
  if (!goal || goal.open) {
    return (
      <section>
        <H1>There is no stopped plan.</H1>
        <Actions>
          <GoTo to={to.keys}>Back to your keys</GoTo>
        </Actions>
      </section>
    );
  }
  return (
    <section className="max-w-[720px]">
      <Kicker>{goal.title}</Kicker>
      <H1>End this plan?</H1>
      <H2 className="mb-[.3em]">What stays</H2>
      <Stays steps={goal.steps.slice(0, goal.at)} notes={goal.end?.stays} />
      <p className="mb-6">{NOTHING_ERASED}</p>
      <H2 className="mb-[.3em]">What is lost</H2>
      <p>The plan. These steps are not done:</p>
      <ul className="mb-3 list-disc pl-5">
        {goal.steps.slice(goal.at).map((step, i) => (
          <li key={i}>
            <T>{step.title}</T>
          </li>
        ))}
      </ul>
      <Quiet>{goal.end?.later || 'To do them later you start a new plan, from its first step, with new cards. A card that was set up in this plan is not used again.'}</Quiet>
      <Actions>
        <GoTo tone="main" to={to.keys}>
          Back to the plan
        </GoTo>
        <Button
          onClick={() => {
            void engine.act({ do: 'end-plan' });
            swapTo(to.keys);
          }}
        >
          End this plan
        </Button>
      </Actions>
    </section>
  );
}
