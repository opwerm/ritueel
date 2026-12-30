// The two pages before a goal starts: "This is what you will have" and "This is what we will do". Both come from the
// Preview that the engine gives for the answers of the person. Nothing is changed before "Start".
import { useEffect, useState } from 'react';
import { choicesOf } from '../areas';
import { Art } from '../draw/Art';
import { useEngine, useOutfit, useView } from '../engine/context';
import type { Preview, Want } from '../engine/types';
import { to } from '../lib/route';
import { BackTo } from './BackTo';
import { Actions, Button, ErrorLine, GoTo, H1, Lead, Note, PlanGuide, Quiet, Stuck } from '../ui/bits';
import { BESIDE_HAVE, H2, HAVE, Have, NumberRow, PLAN, READY } from '../ui/layout';
import { T } from '../ui/T';
import { Before } from './Before';

/** The Preview of the answers. While a new one is on its way, the last one stays, so that the page does not jump. */
export function usePreview(want: Want): Preview | undefined {
  const engine = useEngine();
  const [preview, setPreview] = useState<Preview>();
  useEffect(() => {
    let late = false;
    engine.preview(want).then(
      (next) => {
        if (!late) setPreview(next);
      },
      // The program could not answer, and says so at the foot of the window. The page keeps what it had.
      () => undefined,
    );
    return () => {
      late = true;
    };
  }, [engine, want]);
  return preview;
}

export function Result({ want, change, preview }: { want: Want; change: (want: Want) => void; preview: Preview | undefined }) {
  const Choices = choicesOf(want.way);
  /** A person with a GPG key and one without get other plans, so the page does not guess: they say which. */
  const unsaid = want.way === 'gpg' && !want.oldSaid;
  const [asked, setAsked] = useState(false);
  const ask = () => {
    setAsked(true);
    document.querySelector<HTMLInputElement>('input[name="old"]')?.focus();
  };
  return (
    <section>
      <H1>This is what you will have.</H1>
      <div className={HAVE}>
        <div>
          {preview && <Before want={want} preview={preview} />}
          <ul className="mt-2">
            {preview?.have.map(({ thing, text }) => (
              <Have key={thing.name} art={<Art thing={thing} />} name={thing.name}>
                {text}
              </Have>
            ))}
          </ul>
          {preview && (
            <p className="mt-4 max-w-[62ch]">
              <T>{preview.also}</T>
            </p>
          )}
          {preview?.risk && <Note under>{preview.risk}</Note>}
          {preview?.notBuilt && <Note under>{preview.notBuilt.join(' ')}</Note>}
        </div>
        <div className={`${BESIDE_HAVE} [--check-gap:0px]`}>
          <Quiet>Change this if it does not fit.</Quiet>
          {Choices && <Choices want={want} change={change} pair={preview?.pair} />}
          {unsaid && asked && <ErrorLine id="old-error">Say first whether you have a GPG key already.</ErrorLine>}
        </div>
      </div>
      <Actions stick>
        {unsaid ? (
          <Button tone="main" onClick={ask}>
            This is what I want
          </Button>
        ) : (
          <GoTo tone="main" to={to.plan(want.way)}>
            This is what I want
          </GoTo>
        )}
        <BackTo to={to.keys} />
      </Actions>
    </section>
  );
}

/** What a row of the plan needs: under its words, or beside them while the plan has the whole width of a tablet. */
const NEEDS = 'col-start-2 text-small text-dim sm:max-lg:col-start-3 sm:max-lg:row-span-2 sm:max-lg:row-start-1 sm:max-lg:self-center';

export function Plan({ want, preview }: { want: Want; preview: Preview | undefined }) {
  const engine = useEngine();
  const { Question } = useOutfit();
  const { owners } = useView();
  const plan = preview?.plan;
  const tight = !!plan && plan.rows.length > 4;
  const back = <BackTo to={to.result(want.way)} />;
  return (
    <section>
      <H1>This is what we will do.</H1>
      {plan && (
        <>
          <Lead>{`About ${plan.minutes} minutes. You can stop after any step.`}</Lead>
          <div className={PLAN}>
            <ol className={`max-w-[900px] lg:mt-0 ${tight ? 'my-3.5' : 'my-5'}`}>
              {plan.rows.map((row, i) => (
                <NumberRow key={i} num={i + 1} tight={tight} className="sm:max-lg:grid-cols-[42px_minmax(0,1fr)_minmax(0,270px)]">
                  <H2 className="">{row.title}</H2>
                  <p>
                    <T>{row.does}</T>
                  </p>
                  <p className={NEEDS}>
                    <T>{row.needs}</T>
                  </p>
                </NumberRow>
              ))}
            </ol>
            <div>
              <p className={READY}>
                <b>Have ready:</b> <T>{plan.ready}</T>
              </p>
              {plan.who && (
                <p className={READY}>
                  <b>Who must do something:</b> <T>{plan.who}</T>
                </p>
              )}
              {!plan.canStart && <Note apart>{plan.why ?? 'ritueel cannot do this yet.'}</Note>}
              {plan.guide && <PlanGuide to={plan.guide} />}
            </div>
          </div>
          {plan.canStart && preview.ask ? (
            <Stuck>
              <Question ask={preview.ask} go="Start">
                {back}
              </Question>
            </Stuck>
          ) : (
            <Actions stick>
              {plan.canStart && (
                <Button tone="main" onClick={() => void engine.act({ do: 'start', want })}>
                  Start
                </Button>
              )}
              {back}
              {!owners.length && <GoTo to={to.area('practise')}>Practise first with test cards</GoTo>}
            </Actions>
          )}
        </>
      )}
    </section>
  );
}
