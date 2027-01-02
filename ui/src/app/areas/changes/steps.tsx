// The steps of this area that have no touches.
import { useEffect, useRef, useState } from 'react';
import { Desk, KeyLane } from '../../draw/Desk';
import { useEngine, useView } from '../../engine/context';
import { useLabel } from '../../lib/useLabel';
import { list, useNotSaved } from '../../lib/words';
import { Actions, Button, DoneLine, H1, Lead, Quiet } from '../../ui/bits';
import { T } from '../../ui/T';
import type { StepProps } from '../area';
import type { DayProblem, TypedDay } from './day';
import { readDay } from './day';
import { DayFields } from './DayFields';

const usePlugged = (name: string) => useView().cards.some((c) => c.name === name && c.plugged);

/** After the keys of a lost day-to-day card ended. */
export function NewCardNow({ step }: StepProps<'new-card-now'>) {
  const engine = useEngine();
  const here = usePlugged(step.here ?? '');
  const answer = (now: boolean) => void engine.act({ do: 'card-now', now });
  return (
    <>
      <H1>{`${step.card} is out of use.`}</H1>
      <Lead>{`Do you want to make a new day-to-day card now?${step.here && here ? ` ${step.here} is here already.` : ''}`}</Lead>
      <Actions>
        <Button tone="main" onClick={() => answer(true)}>
          Make a new card now
        </Button>
        <Button onClick={() => answer(false)}>Not now</Button>
      </Actions>
    </>
  );
}

export function CardBack({ step }: StepProps<'card-back'>) {
  const engine = useEngine();
  const plugged = usePlugged(step.card);
  const back = (placed: boolean) => void engine.act({ do: 'card-is-back', placed });
  const say = [plugged ? 'Unplug it first.' : '', step.apartFrom ? `It must not stay near ${step.apartFrom}.` : ''].filter(Boolean).join(' ');
  return (
    <>
      <H1>{`Put ${step.card || 'the root card'} back in its place.`}</H1>
      {say && <Lead>{say}</Lead>}
      {step.useNotSaved && (
        <Quiet say>
          <T>{useNotSaved(step.useNotSaved)}</T>
        </Quiet>
      )}
      <Actions>
        <Button tone="main" onClick={() => back(true)}>
          It is back in its place
        </Button>
        <Button onClick={() => back(false)}>I do it later</Button>
      </Actions>
    </>
  );
}

/** A key on a lost root card is ended. What ends for ever stands before the button. */
export function EndKey({ step, now }: StepProps<'end-key'>) {
  const engine = useEngine();
  return (
    <>
      <H1>{`${step.title}.`}</H1>
      <ul className="my-3 list-disc pl-5">
        {step.sure.map((line) => (
          <li key={line} className="mb-1">
            {line}
          </li>
        ))}
      </ul>
      {now.phase === 'form' && (
        <Actions>
          <Button tone="main" onClick={() => void engine.act({ do: 'end-choose' })}>
            Choose the files that end it
          </Button>
        </Actions>
      )}
    </>
  );
}

/** The last day on which the old root key signs beside the new one. */
export function OverlapDay({ step }: StepProps<'overlap-day'>) {
  const engine = useEngine();
  const label = useLabel();
  const today = useView().changes?.today;
  const form = useRef<HTMLFormElement>(null);
  const [typed, setTyped] = useState<TypedDay>({ day: '', month: '', year: '' });
  const [problem, setProblem] = useState<DayProblem>();

  useEffect(() => {
    if (problem) form.current?.querySelector<HTMLElement>(`#end-${problem.field}`)?.focus();
  }, [problem]);

  if (!today) return null;
  return (
    <>
      <H1>{step.gpg ? `Until which day should your old key on ${label(step.card)} stay valid?` : `Until which day should ${label(step.card)} sign too?`}</H1>
      <Lead>
        {step.gpg
          ? 'Until that day your old and your new key are both valid, so others have time to move to the new one. Only you know how long that takes, so ritueel proposes no day.'
          : 'Until that day both root keys sign. Every machine that trusts your root needs the new root certificate before it ends. Only you know how long that takes, so ritueel proposes no day.'}
      </Lead>
      <form
        ref={form}
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          const read = readDay(typed, today);
          if ('field' in read) return setProblem(read);
          setProblem(undefined);
          void engine.act({ do: 'overlap-day', day: read });
        }}
      >
        <fieldset className="mb-4.5 min-w-0">
          <legend className="mb-1 font-semibold">
            <T>{`Last day of ${label(step.card)}`}</T>
          </legend>
          <DayFields typed={typed} onType={setTyped} today={today} problem={problem} />
        </fieldset>
        <Actions>
          <Button tone="main" type="submit">
            Continue
          </Button>
        </Actions>
      </form>
    </>
  );
}

export function OldCards({ step }: StepProps<'old-cards'>) {
  const engine = useEngine();
  const { cards } = useView();
  const plugged = cards.filter((c) => c.plugged && step.cards.includes(c.name)).map((c) => c.name);
  const two = step.cards.length > 1;
  const it = two ? 'them' : 'it';
  return (
    <>
      <H1>{`Mark ${list(step.cards)} as old.`}</H1>
      <Lead>
        {`${plugged.length ? `Unplug ${list(plugged)} first. ` : ''}${two ? 'These cards hold' : 'This card holds'} no valid key any more, and ritueel does not erase a card. Write “old” on ${it}, so that nobody takes ${it} for a new card.`}
      </Lead>
      <Actions>
        <Button tone="main" onClick={() => void engine.act({ do: 'cards-marked' })}>
          Finish
        </Button>
      </Actions>
    </>
  );
}

/** ritueel works by itself, with a key that is no card. */
export function ByItself({ step, now }: StepProps<'by-itself'>) {
  const done = now.phase === 'done';
  return (
    <>
      <div>
        <H1>{done ? step.done : `${step.title}.`}</H1>
        {done ? <DoneLine>{step.after}</DoneLine> : <Lead>{step.lead}</Lead>}
      </div>
      <Desk>
        <KeyLane thing={step.thing} size="big" say={done ? step.ready : step.working} done={done} works={!done} />
      </Desk>
    </>
  );
}
