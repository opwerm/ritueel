// The two pages before something changes: for a new key "This is what you will have", and for every goal "This is what we will
// do". Both come from the ChangesPreview of the engine. Nothing is changed before "Start".
import { useEffect, useState } from 'react';
import { Art } from '../../draw/Art';
import { useEngine, useOutfit } from '../../engine/context';
import type { ChangesPreview, ChangesWant } from '../../engine/changes';
import { Actions, Button, GoTo, GuideLine, H1, Lead, Note, Quiet, Stuck } from '../../ui/bits';
import { BESIDE_HAVE, H2, HAVE, Have, NumberRow, PLAN, READY } from '../../ui/layout';
import { T } from '../../ui/T';
import { BackTo } from '../../screens/BackTo';

/** The plan of a change. `want` can be a new object each time: what is in it decides. */
function useChange(want: ChangesWant): ChangesPreview | undefined {
  const engine = useEngine();
  const [preview, setPreview] = useState<ChangesPreview>();
  const asked = JSON.stringify(want);
  useEffect(() => {
    let late = false;
    engine.change(JSON.parse(asked) as ChangesWant).then(
      (next) => {
        if (!late) setPreview(next);
      },
      // The key or the card is gone since the page was opened. The page then shows its heading and the way back.
      () => undefined,
    );
    return () => {
      late = true;
    };
  }, [engine, asked]);
  return preview;
}

export interface GoalProps {
  want: ChangesWant;
  /** Where "Back" goes. */
  back: string;
  /** Another button beside "Start": the day on which an old key ends. */
  day?: { to: string; chosen: boolean };
}

export function GoalPage(props: GoalProps) {
  return <GoalPlan {...props} preview={useChange(props.want)} />;
}

export function GoalPlan({ want, back, day, preview: plan }: GoalProps & { preview: ChangesPreview | undefined }) {
  const engine = useEngine();
  const { Question } = useOutfit();
  const others = (
    <>
      {day && <GoTo to={day.to}>{day.chosen ? 'Change the day' : 'Choose the day'}</GoTo>}
      <BackTo to={back} />
    </>
  );
  return (
    <section>
      <H1>This is what we will do.</H1>
      {!plan && <Actions>{others}</Actions>}
      {plan && (
        <>
          <Lead>{plan.lead}</Lead>
          <div className={PLAN}>
            <div>
              {plan.warn && <Note apart>{plan.warn}</Note>}
              <ol className="my-5 max-w-[640px] lg:mt-0">
                {plan.rows.map((row, i) => (
                  <NumberRow key={i} num={i + 1}>
                    <H2 className="">{row.title}</H2>
                    <p>
                      <T>{row.does}</T>
                    </p>
                  </NumberRow>
                ))}
              </ol>
            </div>
            <div>
              <p className={READY}>
                <b>Have ready:</b> <T>{plan.ready}</T>
              </p>
              <Who who={plan.who} />
              {plan.notBuilt && <Note apart>{plan.notBuilt}</Note>}
              {!plan.canStart && (plan.why || !plan.notBuilt) && <Note apart>{plan.why ?? 'ritueel cannot do this yet.'}</Note>}
              {plan.guide && <GuideLine to={plan.guide} />}
            </div>
          </div>
          {plan.canStart && plan.ask ? (
            <Stuck>
              <Question ask={plan.ask} go="Start">
                {others}
              </Question>
            </Stuck>
          ) : (
            <Actions stick>
              {plan.canStart && (
                <Button tone="main" onClick={() => void engine.act({ do: 'change', want })}>
                  Start
                </Button>
              )}
              {others}
            </Actions>
          )}
        </>
      )}
    </section>
  );
}

/** One line, or one line for each owner. */
function Who({ who }: { who: ChangesPreview['who'] }) {
  const [one] = who;
  if (!one) return null;
  if (who.length === 1 && !one.owner) {
    return (
      <p className={READY}>
        <b>Who must do something:</b> <T>{one.text}</T>
      </p>
    );
  }
  return (
    <div className={READY}>
      <b>Who must do something:</b>
      <ul>
        {who.map(({ owner, text }, i) => (
          <li key={i} className="mt-1">
            <b>
              <T>{owner}</T>:
            </b>{' '}
            <T>{text}</T>
          </li>
        ))}
      </ul>
    </div>
  );
}

/* ---- a new key: what the person will have ---- */

export function ResultPage({ want, next, back }: { want: ChangesWant; next: string; back: string }) {
  return <KeyResult next={next} back={back} preview={useChange(want)} />;
}

export function KeyResult({ next, back, preview }: { next: string; back: string; preview: ChangesPreview | undefined }) {
  const result = preview?.result;
  return (
    <section>
      <H1>This is what you will have.</H1>
      {result && (
        <div className={HAVE}>
          <div>
            <ul className="mt-2">
              {result.have.map(({ thing, text }, i) => (
                <Have key={i} art={<Art thing={thing} />} name={thing.name}>
                  {text}
                </Have>
              ))}
            </ul>
            {result.cards && (
              <p className="mt-4 max-w-[62ch] font-bold">
                <T>{result.cards}</T>
              </p>
            )}
            {result.also.map((line, i) => (
              <p className="mt-4 max-w-[62ch]" key={i}>
                <T>{line}</T>
              </p>
            ))}
            {result.risk && <Note under>{result.risk}</Note>}
            {preview.notBuilt && <Note under>{preview.notBuilt}</Note>}
          </div>
          <div className={BESIDE_HAVE}>
            <Quiet>What stays for now</Quiet>
            {result.stays.map(({ thing, text }, i) => (
              <div className="mb-4" key={i}>
                <div className="mb-1.5 max-w-[210px]">
                  <Art thing={thing} />
                </div>
                <H2 className="mb-[.2em] font-mono text-body">{thing.name}</H2>
                <p className="text-small">
                  <T>{text}</T>
                </p>
              </div>
            ))}
          </div>
        </div>
      )}
      <Actions stick>
        {result && (
          <GoTo tone="main" to={next}>
            This is what I want
          </GoTo>
        )}
        <BackTo to={back} />
      </Actions>
    </section>
  );
}
