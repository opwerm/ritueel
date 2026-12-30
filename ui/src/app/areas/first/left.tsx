// The lines of "Left to do" after the first keys.
import type { ReactNode } from 'react';
import { useEngine } from '../../engine/context';
import type { Act, Left } from '../../engine/types';
import { Button } from '../../ui/bits';
import { Mono, said, T } from '../../ui/T';

export function Task({ act, button, children }: { act: Act; button: string; children: ReactNode }) {
  const engine = useEngine();
  return (
    <div className="task">
      <p>{said(children)}</p>
      <Button tone="main" small onClick={() => void engine.act(act)}>
        {button}
      </Button>
    </div>
  );
}

export const PlaceLine = ({ left }: { left: Extract<Left, { kind: 'card-place' }> }) => (
  <Task act={{ do: 'card-placed', card: left.card }} button="It is there now">
    Put{' '}
    <b>
      <Mono>{left.card}</Mono>
    </b>{' '}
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
  </Task>
);
