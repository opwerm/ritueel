// The two pages before something changes: for a new key "This is what you will have", and for every goal "This is what we will
// do". Both come from the ChangesPreview of the engine. Nothing is changed before "Start".
import { useEffect, useState } from 'react';
import { Art } from '../../draw/Art';
import { useEngine, useOutfit } from '../../engine/context';
import type { ChangesPreview, ChangesWant } from '../../engine/changes';
import type { Thing } from '../../engine/types';
import { Actions, Button, GoTo, GuideLine, H1, Lead, Note } from '../../ui/bits';
import { T } from '../../ui/T';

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
      <GoTo to={back}>Back</GoTo>
    </>
  );
  return (
    <section>
      <H1>This is what we will do.</H1>
      {!plan && <Actions>{others}</Actions>}
      {plan && (
        <>
          <Lead>{plan.lead}</Lead>
          <div className="go2">
            <div>
              {plan.warn && <Note>{plan.warn}</Note>}
              <ol className="plan narrow">
                {plan.rows.map((row, i) => (
                  <li key={i}>
                    <span className="num" aria-hidden="true">
                      {i + 1}
                    </span>
                    <h2>
                      <T>{row.title}</T>
                    </h2>
                    <p>
                      <T>{row.does}</T>
                    </p>
                  </li>
                ))}
              </ol>
            </div>
            <div>
              <p className="ready">
                <b>Have ready:</b> <T>{plan.ready}</T>
              </p>
              <Who who={plan.who} />
              {plan.notBuilt && <Note>{plan.notBuilt}</Note>}
              {!plan.canStart && (plan.why || !plan.notBuilt) && <Note>{plan.why ?? 'ritueel cannot do this yet.'}</Note>}
              {plan.canStart && plan.ask ? (
                <Question ask={plan.ask} go="Start">
                  {others}
                </Question>
              ) : (
                <Actions>
                  {plan.canStart && (
                    <Button tone="main" onClick={() => void engine.act({ do: 'change', want })}>
                      Start
                    </Button>
                  )}
                  {others}
                </Actions>
              )}
              {plan.guide && <GuideLine to={plan.guide} />}
            </div>
          </div>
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
      <p className="ready who">
        <b>Who must do something:</b> <T>{one.text}</T>
      </p>
    );
  }
  return (
    <div className="ready who">
      <b>Who must do something:</b>
      <ul className="wholist">
        {who.map(({ owner, text }, i) => (
          <li key={i}>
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

const Text = ({ thing, text }: { thing: Thing; text: string }) => (
  <>
    <h2>
      <T>{thing.name}</T>
    </h2>
    <p>
      <T>{text}</T>
    </p>
  </>
);

export function KeyResult({ next, back, preview }: { next: string; back: string; preview: ChangesPreview | undefined }) {
  const result = preview?.result;
  return (
    <section>
      <H1>This is what you will have.</H1>
      {result && (
        <div className="result">
          <div>
            <ul className="have">
              {result.have.map((one, i) => (
                <li key={i}>
                  <Art thing={one.thing} />
                  <div>
                    <Text {...one} />
                  </div>
                </li>
              ))}
            </ul>
            {result.cards && (
              <p className="also">
                <b>
                  <T>{result.cards}</T>
                </b>
              </p>
            )}
            {result.also.map((line, i) => (
              <p className="also" key={i}>
                <T>{line}</T>
              </p>
            ))}
            {result.risk && <Note>{result.risk}</Note>}
            {preview.notBuilt && <Note>{preview.notBuilt}</Note>}
          </div>
          <div className="choices">
            <p>What stays for now</p>
            {result.stays.map((one, i) => (
              <div className="oldkey" key={i}>
                <Art thing={one.thing} />
                <Text {...one} />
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
        <GoTo to={back}>Back</GoTo>
      </Actions>
    </section>
  );
}
