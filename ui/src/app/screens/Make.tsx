// The two pages before a goal starts: "This is what you will have" and "This is what we will do". Both come from the
// Preview that the engine gives for the answers of the person. Nothing is changed before "Start".
import { useEffect, useState } from 'react';
import { choicesOf } from '../areas';
import { Art } from '../draw/Art';
import { useEngine, useOutfit, useView } from '../engine/context';
import type { Preview, Want } from '../engine/types';
import { to } from '../lib/route';
import { Actions, Button, GoTo, GuideLine, H1, Lead, Note } from '../ui/bits';
import { T } from '../ui/T';

/** The Preview of the answers. While a new one is on its way, the last one stays, so that the page does not jump. */
export function usePreview(want: Want): Preview | undefined {
  const engine = useEngine();
  const [preview, setPreview] = useState<Preview>();
  useEffect(() => {
    let late = false;
    void engine.preview(want).then((next) => {
      if (!late) setPreview(next);
    });
    return () => {
      late = true;
    };
  }, [engine, want]);
  return preview;
}

export function Result({ want, change, preview }: { want: Want; change: (want: Want) => void; preview: Preview | undefined }) {
  const Choices = choicesOf(want.way);
  return (
    <section>
      <H1>This is what you will have.</H1>
      <div className="result">
        <div>
          <ul className="have">
            {preview?.have.map(({ thing, text }) => (
              <li key={thing.name}>
                <Art thing={thing} />
                <div>
                  <h2>
                    <T>{thing.name}</T>
                  </h2>
                  <p>
                    <T>{text}</T>
                  </p>
                </div>
              </li>
            ))}
          </ul>
          {preview && (
            <p className="also">
              <T>{preview.also}</T>
            </p>
          )}
          {preview?.risk && <Note>{preview.risk}</Note>}
          {preview?.notBuilt && <Note>{preview.notBuilt.join(' ')}</Note>}
        </div>
        <div className="choices">
          <p>Change this if it does not fit.</p>
          {Choices && <Choices want={want} change={change} />}
        </div>
      </div>
      <Actions stick>
        <GoTo tone="main" to={to.plan(want.way)}>
          This is what I want
        </GoTo>
        <GoTo to={to.keys}>Back</GoTo>
      </Actions>
    </section>
  );
}

export function Plan({ want, preview }: { want: Want; preview: Preview | undefined }) {
  const engine = useEngine();
  const { Question } = useOutfit();
  const { owners } = useView();
  const plan = preview?.plan;
  const back = <GoTo to={to.result(want.way)}>Back</GoTo>;
  return (
    <section>
      <H1>This is what we will do.</H1>
      {plan && (
        <>
          <Lead>{`About ${plan.minutes} minutes. You can stop after any step.`}</Lead>
          <div className="go2">
            <ol className={plan.rows.length > 4 ? 'plan tight' : 'plan'}>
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
                  <p className="needs">
                    <T>{row.needs}</T>
                  </p>
                </li>
              ))}
            </ol>
            <div>
              <p className="ready">
                <b>Have ready:</b> <T>{plan.ready}</T>
              </p>
              {plan.who && (
                <p className="ready who">
                  <b>Who must do something:</b> <T>{plan.who}</T>
                </p>
              )}
              {!plan.canStart && <Note>{plan.why ?? 'ritueel cannot do this yet.'}</Note>}
              {plan.canStart && preview.ask ? (
                <Question ask={preview.ask} go="Start">
                  {back}
                </Question>
              ) : (
                <Actions>
                  {plan.canStart && (
                    <Button tone="main" onClick={() => void engine.act({ do: 'start', want })}>
                      Start
                    </Button>
                  )}
                  {back}
                  {!owners.length && <GoTo to={to.area('practise')}>Practise first with test cards</GoTo>}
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
