// The page that ends a key. At the left what happens after the yes, at the right the PIN, the name and the button. The
// drawing of the card stands below them, so that the button is seen without scrolling.
import { KeyLane, TouchDesk } from '../../draw/Desk';
import { useOutfit } from '../../engine/context';
import type { Now } from '../../engine/types';
import { H1 } from '../../ui/bits';
import { T } from '../../ui/T';
import type { RunWords, TouchStep } from '../area';

export function End({ step, now, words }: { step: TouchStep; now: Now; words: RunWords }) {
  const { Question } = useOutfit();
  return (
    <>
      <div>
        <p className="kicker">ritueel asks</p>
        <H1>{words.title(step)}</H1>
        <div className="sure">
          <h2>What happens when you say yes</h2>
          <ol>
            {step.sure?.map((line, i) => (
              <li key={i}>
                <T>{line}</T>
              </li>
            ))}
          </ol>
          <p className="after">This cannot be taken back.</p>
        </div>
      </div>
      <div className="askside">
        {now.ask && <Question ask={now.ask} go={words.go(step)} />}
        <TouchDesk needs={step.cards} only={step.only} now={now}>
          {step.beside && <KeyLane thing={step.beside.thing} size="small" say="signs by itself" />}
        </TouchDesk>
      </div>
    </>
  );
}
