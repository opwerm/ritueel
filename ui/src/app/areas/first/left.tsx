// The lines of "Left to do" after the first keys.
import type { ReactNode } from 'react';
import { useEngine } from '../../engine/context';
import type { Act, Left } from '../../engine/types';
import { Button } from '../../ui/bits';
import { Mono, said, T } from '../../ui/T';

/** One thing that is left, and its button. */
export const TaskBox = ({ button, children }: { button: ReactNode; children: ReactNode }) => (
  <div className="mb-3 flex max-w-[620px] flex-wrap items-center gap-x-5 gap-y-2.5 border-2 border-rule bg-paper px-4.5 py-3.5">
    <p className="flex-[1_1_240px]">{said(children)}</p>
    {button}
  </div>
);

function Task({ act, button, children }: { act: Act; button: string; children: ReactNode }) {
  const engine = useEngine();
  return (
    <TaskBox
      button={
        <Button tone="main" small onClick={() => void engine.act(act)}>
          {button}
        </Button>
      }
    >
      {children}
    </TaskBox>
  );
}

export const PlaceLine = ({ left }: { left: Extract<Left, { kind: 'card-place' }> }) => (
  <Task act={{ do: 'card-placed', card: left.card ?? '' }} button="It is there now">
    Put{' '}
    {left.card ? (
      <b>
        <Mono>{left.card}</Mono>
      </b>
    ) : (
      'the root card'
    )}{' '}
    in its place.
    {left.apartFrom ? ` It must be another place than ${left.apartFrom}.` : ''}
  </Task>
);

export const CalendarLine = ({ left }: { left: Extract<Left, { kind: 'calendar' }> }) => (
  <Task act={{ do: 'save-calendar' }} button="Save a calendar file">
    Put the day of the yearly renewal in your calendar:{' '}
    <b>
      <T>{left.day}</T>
    </b>
    . ritueel can remind you only when it is open.
    {left.failed &&
      ' The file was not saved. Look whether your folder Documents is there, and whether it holds a file ritueel-dates.ics that ritueel did not write. Then try again.'}
  </Task>
);
