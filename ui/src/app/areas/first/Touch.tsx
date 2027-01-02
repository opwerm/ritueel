// A step with touches on known cards: the cards must be there, then the person begins, then one card after the other blinks.
// The words of each such step come from the areas (RunWords).
import type { ReactNode } from 'react';
import { KeyLane, TouchDesk } from '../../draw/Desk';
import { useEngine, useOutfit } from '../../engine/context';
import { useLabel } from '../../lib/useLabel';
import { list } from '../../lib/words';
import { Kept } from '../../lines/Kept';
import { Lines } from '../../lines/Lines';
import { placeOf } from '../../lines/words';
import { LockedCard } from '../../screens/LockedCard';
import { Actions, Button, Dashed, DoneLine, H1, HelpLine, Lead, Note } from '../../ui/bits';
import type { StepProps, TouchStep } from '../area';

/** A key that lives in no card: it signs in this step, or it is the one that the main key signs for. */
function besideSays({ thing, signs }: NonNullable<TouchStep['beside']>, done: boolean): string {
  const cloud = thing.kind === 'cloud';
  if (signs) return cloud ? 'signs in the cloud, no touch needed' : 'signs here, no touch needed';
  if (done) return 'your main key has signed for it';
  return cloud ? 'made in the cloud, waits for your main key' : 'made, waits for your main key';
}

export function Touch({ step, goal, now, words, doneOf }: StepProps<'touch'>) {
  const engine = useEngine();
  const { Question } = useOutfit();
  const label = useLabel();
  if (!words) {
    return (
      <div>
        <H1>{`${step.title}.`}</H1>
        <Dashed>This step is not part of the app yet.</Dashed>
      </div>
    );
  }

  if (now.phase === 'ready' && words.Ready) return <words.Ready step={step} now={now} words={words} />;

  const after = typeof words.after === 'function' ? words.after(step) : words.after;
  const only = `For this step only ${list(step.cards)} may be plugged in.`;
  const missing = now.missing ?? [];
  const extra = now.extra ?? [];
  const wrong = now.wrong ?? [];
  let top: ReactNode;

  if (now.phase === 'cards' && !missing.length && extra.length) {
    top = (
      <>
        <H1>{`Unplug ${list(extra.map((n) => n || 'the new card'))}.`}</H1>
        <Lead>{only}</Lead>
      </>
    );
  } else if (now.phase === 'cards') {
    top = (
      <>
        <H1>{`Plug in ${list(missing)}.`}</H1>
        <Lead>{words.next(step)}</Lead>
        {wrong.length > 0 && <Note>{`ritueel sees ${list(wrong)}. This step needs ${list(missing)}.`}</Note>}
        {extra.length > 0 && !wrong.length && <Note>{`Unplug the new card too. ${only}`}</Note>}
      </>
    );
  } else if (now.phase === 'ready') {
    top = (
      <>
        <H1>{words.title(step)}</H1>
        {words.lead && <Lead>{words.lead(step)}</Lead>}
        {now.ask && <Question ask={now.ask} go={words.go(step)} />}
        <div className="mt-6.5">
          <Lines step={step} now={now} />
        </div>
      </>
    );
  } else if (now.phase === 'run' && !step.touches) {
    top = <H1>ritueel writes the change.</H1>;
  } else if (now.phase === 'run') {
    top = (
      <>
        <H1>{`Touch ${label(now.waits?.name ?? '')}.`}</H1>
        <p className="-mt-2 mb-2 text-small text-dim" data-say="">
          Touch {(now.touched ?? 0) + 1} of {step.touches}
        </p>
        <Lines step={step} now={now} />
      </>
    );
  } else if (now.phase === 'missed' && now.stop?.why === 'locked') {
    return (
      <>
        <div>
          <LockedCard name={now.stop.card} />
        </div>
        <Kept goal={goal} doneOf={doneOf} />
      </>
    );
  } else if (now.phase === 'missed') {
    // At the left what happened and where the goal goes on, at the right what is kept and what is still to do.
    const gone = now.stop?.why === 'unplugged' ? now.stop.card : '';
    return (
      <>
        <div>
          <H1>{gone ? `${gone} was unplugged.` : 'The touch came too late.'}</H1>
          <Lead>Nothing is lost, and nothing that is published has changed.</Lead>
          <Actions close>
            <Button tone="main" onClick={() => void engine.act({ do: 'again' })}>
              {`Continue with ${placeOf(step)}`}
            </Button>
          </Actions>
          <HelpLine code={gone ? 'card-unplugged' : 'touch-late'} />
        </div>
        <Kept goal={goal} doneOf={doneOf} />
      </>
    );
  } else {
    top = (
      <>
        <H1>{words.done(step)}</H1>
        {after && <DoneLine>{after}</DoneLine>}
        <Lines step={step} now={now} />
      </>
    );
  }
  return (
    <>
      <div>{top}</div>
      <TouchDesk needs={step.cards} only={step.only} now={now}>
        {step.beside && (
          <KeyLane
            thing={step.beside.thing}
            size="small"
            say={besideSays(step.beside, now.phase === 'done')}
            done={now.phase === 'done' && !step.beside.signs}
            works={now.phase === 'run' && step.beside.signs}
          />
        )}
      </TouchDesk>
    </>
  );
}
