// What the pages say about a plan that is stopped or ended.
import { to } from '../lib/route';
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
export const NOTHING_ERASED = 'ritueel erases no card and deletes no file of yours. A card keeps its keys and its PIN.';

/** On the first page, right after a plan is ended. */
export const Ended = ({ title, kept, notes }: { title: string; kept: string[]; notes: string[] }) => (
  <div className="mb-7 max-w-[620px] border-2 border-rule bg-paper px-5 py-4.5" data-say="">
    <H2 className="mb-[.3em] text-[1.375rem] font-medium">{`The plan “${title}” is ended.`}</H2>
    {kept.length > 0 && (
      <>
        <p>What it did stays:</p>
        <ul className="mb-2 list-disc pl-5">
          {kept.map((line, i) => (
            <li key={i}>
              <T>{line}</T>
            </li>
          ))}
        </ul>
      </>
    )}
    {notes.map((note, i) => (
      <p className="mb-2" key={i}>
        <T>{note}</T>
      </p>
    ))}
    <Quiet>{NOTHING_ERASED}</Quiet>
  </div>
);
