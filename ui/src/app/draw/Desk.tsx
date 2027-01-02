// The side of the computer with the cards. The desk shows what the step asks for and what is plugged in, and nothing else.
import { useEffect, useState, type ReactNode } from 'react';
import { useOutfit, useView } from '../engine/context';
import type { Card, Now, Step, Thing } from '../engine/types';
import { T } from '../ui/T';
import { Art } from './Art';
import { Mark, type MarkName } from './marks';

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

type Size = 'big' | 'small';

const TONE = { off: 'text-dim', on: 'text-ink', go: 'font-bold text-ink', must: 'font-bold text-alert' };

/** The words of a lane: the name, and a state with its mark. A large lane has them in one line under the drawing. */
const Cap = ({ size, name, tone, mark, children }: { size: Size; name: string; tone: keyof typeof TONE; mark: MarkName; children: ReactNode }) => (
  <p className={`leading-[1.3] ${size === 'big' ? 'ml-4 flex flex-wrap items-baseline gap-x-2.5 gap-y-1' : 'text-small'}`}>
    <b className={`font-mono font-bold ${size === 'big' ? 'text-big' : 'block'}`}>
      <T cap={60}>{name}</T>
    </b>
    <span className={`inline-flex items-baseline gap-1.5 ${TONE[tone]}`}>
      <Mark name={mark} />
      <span>{children}</span>
    </span>
  </p>
);

interface LaneProps {
  card: Card;
  size: Size;
  /** Draw the new card as the one that it becomes. */
  as?: Thing & Pick<Card, 'look' | 'shape' | 'form'>;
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
    <div className={`lane ${size} ${size === 'small' && !must ? 'idle' : ''}`}>
      <div className="lane-art">{Grip ? <Grip card={card} name={name}>{art}</Grip> : art}</div>
      {waitsUntil !== undefined ? (
        <Cap size={size} name={name} tone="go" mark="aim">
          touch now, <Countdown until={waitsUntil} /> seconds
        </Cap>
      ) : must ? (
        <Cap size={size} name={name} tone="must" mark="warn">
          <T>{must}</T>
        </Cap>
      ) : (
        <Cap size={size} name={name} tone={card.plugged ? 'on' : 'off'} mark={card.plugged ? 'dot' : 'ring'}>
          {card.plugged ? 'plugged in' : 'not plugged in'}
          {extra ? ', ' : ''}
          <T>{extra}</T>
        </Cap>
      )}
    </div>
  );
}

/** A key that is no card, on the desk of a step that uses it. */
export function KeyLane({ thing, size, say, done, works }: { thing: Thing; size: Size; say: string; done?: boolean; works?: boolean }) {
  return (
    <div className={`lane ${size}`}>
      <div className="lane-art">
        <Art thing={thing} done={done} works={works} />
      </div>
      <Cap size={size} name={thing.name} tone="on" mark="dot">
        <T>{say}</T>
      </Cap>
    </div>
  );
}

/**
 * The desk itself. `where` is "Your computer", or "Your cloud account". `close`: a card is touched now, so in a small window the
 * drawings are smaller and only the needed cards are drawn: the list and the card that blinks are seen together.
 */
export function Desk({ where = 'Your computer', close, children }: { where?: string; close?: boolean; children: ReactNode }) {
  return (
    <div className={`desk ${close ? 'close' : ''}`}>
      <p className="where mb-1 ml-3.5 text-label text-dim">{where}</p>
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
  const becomes = { name: step.card, kind: 'card' as const, role: step.role, colour: step.colour, look: fresh?.look, shape: fresh?.shape, form: fresh?.form };
  return (
    <Desk close={now.phase === 'touch'}>
      {known.map((c) =>
        c.id === now.fresh ? (
          <Lane key={c.id} card={c} size="big" done />
        ) : c.plugged ? (
          <Lane key={c.id} card={c} size="small" extra="not needed now" />
        ) : null,
      )}
      {blank.map((c) => {
        if (c !== lead && !c.plugged) return null;
        // Once the card of the step is known, the other new ones stand small beside it.
        const other = !!fresh && c !== fresh;
        return (
          <Lane
            key={c.id}
            card={c}
            size={other ? 'small' : 'big'}
            as={fresh && !other ? becomes : undefined}
            waitsUntil={now.phase === 'touch' && c.id === now.waits?.id ? now.waits.until : undefined}
            extra={other ? 'not needed now' : c.number && `number ends ${c.number}, firmware ${c.firmware ?? 'unknown'}`}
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
    <Desk close={now.phase === 'run'}>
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
