// The page that ends a key. At the left what happens after the yes, at the right the PIN, the name and the button. The
// drawing of the card stands below them, so that the button is seen without scrolling.
import { KeyLane, TouchDesk } from '../../draw/Desk';
import { useOutfit } from '../../engine/context';
import type { Now } from '../../engine/types';
import { Lines } from '../../lines/Lines';
import { H1 } from '../../ui/bits';
import { Kicker, Sure } from '../../ui/layout';
import type { RunWords, TouchStep } from '../area';

export function End({ step, now, words }: { step: TouchStep; now: Now; words: RunWords }) {
  const { Question } = useOutfit();
  return (
    <>
      <div>
        <Kicker>ritueel asks</Kicker>
        <H1>{words.title(step)}</H1>
        <Sure end lines={step.sure ?? []} />
        <div className="mt-4">
          <Lines step={step} now={now} />
        </div>
      </div>
      <div className="mt-4.5 [--desk-top:28px] lg:mt-2">
        {now.ask && <Question ask={now.ask} go={words.go(step)} />}
        <TouchDesk needs={step.cards} only={step.only} now={now}>
          {step.beside && <KeyLane thing={step.beside.thing} size="small" say="signs by itself" />}
        </TouchDesk>
      </div>
    </>
  );
}
