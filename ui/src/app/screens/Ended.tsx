// What the pages say about a plan that is stopped or ended.
import { doneOf } from '../areas';
import type { Step } from '../engine/types';
import { to } from '../lib/route';
import { staysOf } from '../lines/words';
import { Note, Quiet, TextLink } from '../ui/bits';
import { H2 } from '../ui/layout';
import { T } from '../ui/T';

/** Instead of what can be done with a key or a card, while a stopped plan is about it. `some`: it is about some of the keys only. */
export const PlanWaits = ({ some }: { some?: boolean }) => (
  <Note under>
    {some ? 'A plan is stopped. You can only look at the keys that it is about. ' : 'A plan about these keys is stopped, so here you can only look. '}
    <TextLink to={to.keys}>Go back to the plan</TextLink>
  </Note>
);

/** Under what stays after a plan is ended. It is true for every plan. */
export const NOTHING_ERASED = 'ritueel erases no card and deletes no file that holds a key. A card keeps its keys and its PIN.';

/**
 * What stays when a plan is ended, on the page before it is ended and on the page after: what its finished steps leave behind,
 * and the sentences of its goal, which the steps cannot say. It is the one place of that list, for every goal.
 */
export const Stays = ({ steps, notes = [] }: { steps: Step[]; notes?: string[] }) => {
  const lines = staysOf(steps, doneOf);
  return (
    <>
      {lines.length > 0 && (
        <ul className="mb-2 list-disc pl-5">
          {lines.map((line, i) => (
            <li key={i}>
              <T>{line}</T>
            </li>
          ))}
        </ul>
      )}
      {!lines.length && !notes.length && <p className="mb-2">Nothing is made yet.</p>}
      {notes.map((note, i) => (
        <p className="mb-2" key={i}>
          <T>{note}</T>
        </p>
      ))}
    </>
  );
};

/** On the first page, right after a plan is ended. */
export const Ended = ({ title, steps, notes }: { title: string; steps: Step[]; notes: string[] }) => (
  <div className="mb-7 max-w-[620px] border-2 border-rule bg-paper px-5 py-4.5" data-say="">
    <H2 className="mb-[.3em] text-[1.375rem] font-medium">{`The plan “${title}” is ended.`}</H2>
    <p>What stays:</p>
    <Stays steps={steps} notes={notes} />
    <Quiet>{NOTHING_ERASED}</Quiet>
  </div>
);
