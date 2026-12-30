// A step with touches on known cards: the cards must be there, then the person begins, then one card after the other blinks.
// The words of each such step come from the areas (RunWords).
import type { ReactNode } from 'react';
import { KeyLane, TouchDesk } from '../../draw/Desk';
import { useEngine, useOutfit } from '../../engine/context';
import { list } from '../../lib/words';
import { Actions, Button, Dashed, DoneLine, H1, HelpLine, Lead, Note } from '../../ui/bits';
import type { StepProps, TouchStep } from '../area';

/** A key that lives in no card: it signs in this step, or it is the one that the main key signs for. */
function besideSays({ thing, signs }: NonNullable<TouchStep['beside']>, done: boolean): string {
  const cloud = thing.kind === 'cloud';
  if (signs) return cloud ? 'signs in the cloud, no touch needed' : 'signs here, no touch needed';
  if (done) return 'your main key has signed for it';
  return cloud ? 'made in the cloud, waits for your main key' : 'made, waits for your main key';
}

export function Touch({ step, now, words }: StepProps<'touch'>) {
  const engine = useEngine();
  const { Question } = useOutfit();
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
      </>
    );
  } else if (now.phase === 'run') {
    const at = now.touched ?? 0;
    top = (
      <>
        <H1>{`Touch ${now.waits?.name ?? ''}.`}</H1>
        <p className="touchline" data-say="">
          <span>
            Touch {at + 1} of {step.touches}
          </span>
          <span className="tpips" aria-hidden="true">
            {Array.from({ length: step.touches }, (_, i) => (
              <i key={i} className={i < at ? 'd' : i === at ? 'n' : ''} />
            ))}
          </span>
        </p>
        {now.touchedOther !== undefined && <Note>{`That was ${now.touchedOther || 'a new card'}. ${now.waits?.name} is the card that blinks.`}</Note>}
      </>
    );
  } else if (now.phase === 'missed') {
    const gone = now.stop?.why === 'unplugged' ? now.stop.card : '';
    top = (
      <>
        <H1>{gone ? `${gone} was unplugged.` : 'The touch came too late.'}</H1>
        <Lead>Nothing is lost, and nothing that is published has changed. This step starts again from its first touch.</Lead>
        <Actions close>
          <Button tone="main" onClick={() => void engine.act({ do: 'again' })}>
            Start this step again
          </Button>
        </Actions>
        <HelpLine code={gone ? 'card-unplugged' : 'touch-late'} />
      </>
    );
  } else {
    top = (
      <>
        <H1>{words.done(step)}</H1>
        {after && <DoneLine>{after}</DoneLine>}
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
