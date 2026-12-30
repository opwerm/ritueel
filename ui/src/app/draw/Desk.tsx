// The side of the computer with the cards. The desk shows what the step asks for and what is plugged in, and nothing else.
import { useEffect, useState, type ReactNode } from 'react';
import { useOutfit, useView } from '../engine/context';
import type { Card, Now, Step, Thing } from '../engine/types';
import { T } from '../ui/T';
import { Art } from './Art';
import { Mark } from './marks';

/** The seconds that a card still waits. */
function Countdown({ until }: { until: number }) {
  const left = () => Math.max(0, Math.ceil((until - Date.now()) / 1000));
  const [seconds, setSeconds] = useState(left);
  useEffect(() => {
    setSeconds(left());
    const timer = setInterval(() => setSeconds(left()), 250);
    return () => clearInterval(timer);
  }, [until]);
  return <>{seconds}</>;
}

interface LaneProps {
  card: Card;
  size: 'big' | 'small';
  /** Draw the new card as the one that it becomes. */
  as?: Thing;
  waitsUntil?: number;
  done?: boolean;
  /** What the person must do with this card first. */
  must?: string;
  extra?: string;
}

export function Lane({ card, size, as, waitsUntil, done, must, extra }: LaneProps) {
  const { Grip } = useOutfit();
  const shown = as ?? card;
  const name = shown.name || 'new card';
  const art = <Art thing={shown} port={{ plugged: card.plugged }} waits={waitsUntil !== undefined} done={done} />;
  return (
    <div className={`lane ${size}`}>
      <div className="lane-art">{Grip ? <Grip card={card} name={name}>{art}</Grip> : art}</div>
      <p className="cap">
        <b>
          <T cap={60}>{name}</T>
        </b>
        {waitsUntil !== undefined ? (
          <span className="st go">
            <Mark name="aim" />
            <span>
              touch now, <Countdown until={waitsUntil} /> seconds
            </span>
          </span>
        ) : must ? (
          <span className="st must">
            <Mark name="warn" />
            <span>
              <T>{must}</T>
            </span>
          </span>
        ) : (
          <span className={card.plugged ? 'st on' : 'st'}>
            <Mark name={card.plugged ? 'dot' : 'ring'} />
            <span>
              {card.plugged ? 'plugged in' : 'not plugged in'}
              {extra ? ', ' : ''}
              <T>{extra}</T>
            </span>
          </span>
        )}
      </p>
    </div>
  );
}

/** A key that is no card, on the desk of a step that uses it. */
export function KeyLane({ thing, size, say, done, works }: { thing: Thing; size: 'big' | 'small'; say: string; done?: boolean; works?: boolean }) {
  return (
    <div className={`lane ${size}`}>
      <div className="lane-art">
        <Art thing={thing} done={done} works={works} />
      </div>
      <p className="cap">
        <b>
          <T cap={60}>{thing.name}</T>
        </b>
        <span className="st on">
          <Mark name="dot" />
          <span>
            <T>{say}</T>
          </span>
        </span>
      </p>
    </div>
  );
}

/** The desk itself. `where` is "Your computer", or "Your cloud account". */
export function Desk({ where = 'Your computer', children }: { where?: string; children: ReactNode }) {
  return (
    <div className="desk">
      <p className="desk-l">{where}</p>
      {children}
    </div>
  );
}

/** The cards of a step that makes a new card ready. */
export function NewCardDesk({ step, now }: { step: Extract<Step, { kind: 'new-card' }>; now: Now }) {
  const { cards } = useView();
  const known = cards.filter((c) => c.name);
  const blank = cards.filter((c) => !c.name);
  const plugged = blank.filter((c) => c.plugged);
  const fresh = cards.find((c) => c.id === now.fresh);
  const lead = fresh ?? (plugged.length ? undefined : blank[0]);
  const becomes: Thing = { name: step.card, kind: 'card', role: step.role, colour: step.colour };
  return (
    <Desk>
      {known.map((c) =>
        c.id === now.fresh ? (
          <Lane key={c.id} card={c} size="big" done />
        ) : c.plugged ? (
          <Lane key={c.id} card={c} size="small" extra="not needed now" />
        ) : null,
      )}
      {blank.map((c) => {
        const tooMany = plugged.length > 1 && c.plugged;
        if (c !== lead && !c.plugged) return null;
        return (
          <Lane
            key={c.id}
            card={c}
            size="big"
            as={fresh ? becomes : undefined}
            waitsUntil={now.phase === 'touch' && c.id === now.waits?.id ? now.waits.until : undefined}
            must={tooMany ? 'leave only one new card plugged in' : undefined}
          />
        );
      })}
    </Desk>
  );
}

/** The cards of a step with touches: the ones that it needs, large, and every other card that is plugged in. */
export function TouchDesk({ needs, only, now, children }: { needs: string[]; only: boolean; now: Now; children?: ReactNode }) {
  const { cards } = useView();
  return (
    <Desk>
      {children}
      {cards.map((c) => {
        if (c.name && needs.includes(c.name)) {
          return <Lane key={c.id} card={c} size="big" waitsUntil={now.phase === 'run' && c.id === now.waits?.id ? now.waits.until : undefined} done={now.phase === 'done'} />;
        }
        if (!c.plugged) return null;
        return <Lane key={c.id} card={c} size="small" must={only ? 'unplug this card' : undefined} extra="not needed now" />;
      })}
    </Desk>
  );
}
