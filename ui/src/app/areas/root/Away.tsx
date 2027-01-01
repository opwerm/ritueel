// The last step: the root cards, or the two places with the files, go away from each other. A tick is not needed to finish.
import { useState } from 'react';
import { Art } from '../../draw/Art';
import { useEngine, useView } from '../../engine/context';
import { PASSPHRASE_APART, useNotSaved } from '../../lib/words';
import { Actions, Button, Check, H1, Lead, Quiet } from '../../ui/bits';
import { LINES } from '../../ui/layout';
import { Mono, T } from '../../ui/T';
import type { StepProps } from '../area';

const WHY = 'In two different places, so that one fire or one thief cannot take both. ritueel does not ask where: only you know.';

export function Away({ step, now }: StepProps<'root-away'>) {
  const engine = useEngine();
  const { cards } = useView();
  const [ticked, setTicked] = useState<ReadonlySet<number>>(new Set());
  const tick = (i: number) => (on: boolean) => {
    const next = new Set(ticked);
    if (on) next.add(i);
    else next.delete(i);
    setTicked(next);
  };
  const onCards = step.cards.length > 0;
  return (
    <>
      <H1>{onCards ? 'Put the root cards away.' : 'Put the USB sticks away.'}</H1>
      <Lead>{WHY}</Lead>
      {step.useNotSaved && (
        <Quiet say>
          <T>{useNotSaved(step.useNotSaved)}</T>
        </Quiet>
      )}
      {onCards ? (
        <ul className="mt-2 mb-3.5 max-w-[700px]">
          {step.cards.map((name, i) => {
            const card = cards.find((c) => c.name === name);
            return (
              <li key={i} className={`${LINES} grid items-start gap-2 py-4 sm:grid-cols-[170px_1fr] sm:gap-5.5`}>
                {card && (
                  <div className="max-sm:max-w-[170px]">
                    <Art thing={card} />
                  </div>
                )}
                <div>
                  <p className="mb-[1em] text-small">
                    <b>
                      <Mono>{name}</Mono>
                    </b>
                  </p>
                  <Check big checked={ticked.has(i)} onChange={tick(i)}>{`${name} is in its place now`}</Check>
                </div>
              </li>
            );
          })}
        </ul>
      ) : (
        <div className="mt-4.5 mb-3.5 grid gap-4.5 font-semibold">
          {(now.places ?? []).map((place, i) => (
            <Check big key={i} checked={ticked.has(i)} onChange={tick(i)}>{`${place} is in its place now`}</Check>
          ))}
        </div>
      )}
      <Quiet>
        {onCards
          ? 'Keep the paper with the PINs and the two USB sticks away from the cards. What you could not put away today, ritueel asks about next time.'
          : 'Keep the paper with your passphrase away from the USB sticks.'}
      </Quiet>
      {onCards && <Quiet>{PASSPHRASE_APART}</Quiet>}
      <Actions>
        <Button tone="main" onClick={() => void engine.act({ do: 'root-away', there: step.cards.filter((_, i) => ticked.has(i)) })}>
          Finish
        </Button>
      </Actions>
    </>
  );
}
