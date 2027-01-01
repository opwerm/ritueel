// The page before the touch that makes a signing key in AWS KMS: what is made, who may do what with it and what it costs, and
// beside it the PIN, the name and the button.
import { TouchDesk } from '../../draw/Desk';
import { useOutfit } from '../../engine/context';
import type { Now } from '../../engine/types';
import { Lines } from '../../lines/Lines';
import { H1 } from '../../ui/bits';
import { Kicker, Sure } from '../../ui/layout';
import type { RunWords, TouchStep } from '../area';

export function Ready({ step, now, words }: { step: TouchStep; now: Now; words: RunWords }) {
  const { Question } = useOutfit();
  return (
    <>
      <div>
        <Kicker>ritueel asks</Kicker>
        <H1>{words.title(step)}</H1>
        <Sure lines={step.sure ?? []} />
        <div className="mt-4">
          <Lines step={step} now={now} />
        </div>
      </div>
      <div className="mt-4.5 [--desk-top:28px] lg:mt-2">
        {now.ask && <Question ask={now.ask} go={words.go(step)} />}
        <TouchDesk needs={step.cards} only={step.only} now={now} />
      </div>
    </>
  );
}
