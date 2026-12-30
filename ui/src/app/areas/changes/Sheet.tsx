// The sheet of one key or one card: the picture and the facts at the left, what can happen to it at the right.
import type { ReactNode } from 'react';
import { Art } from '../../draw/Art';
import type { Thing } from '../../engine/types';
import { Actions, GoTo, H1 } from '../../ui/bits';
import { said, T } from '../../ui/T';

export interface Doing {
  to: string;
  title: string;
  text: string;
}

interface Props {
  kicker: string;
  title: string;
  things: Thing[];
  facts: [name: string, value: ReactNode][];
  doings?: Doing[];
  /** Under the rows, at the right. */
  more?: ReactNode;
  /** Below both columns. */
  below?: ReactNode;
  back: string;
}

export function Sheet({ kicker, title, things, facts, doings = [], more, below, back }: Props) {
  return (
    <section>
      <p className="kicker">
        <T>{kicker}</T>
      </p>
      <H1>{title}</H1>
      <div className="sheetpage">
        <div>
          <div className="arts">
            {things.map((thing, i) => (
              <Art key={i} thing={thing} />
            ))}
          </div>
          <Facts rows={facts} />
        </div>
        <div>
          {doings.length > 0 && (
            <>
              <h2>What do you want to do?</h2>
              <ul className="doings">
                {doings.map((doing) => (
                  <li key={doing.to}>
                    <a className="row" href={doing.to}>
                      <span className="row-t">
                        <T>{doing.title}</T>
                      </span>
                      <span className="row-d">
                        <T>{doing.text}</T>
                      </span>
                    </a>
                  </li>
                ))}
              </ul>
            </>
          )}
          {more}
        </div>
      </div>
      {below}
      <Actions>
        <GoTo to={back}>Back</GoTo>
      </Actions>
    </section>
  );
}

export const Facts = ({ rows }: { rows: [name: string, value: ReactNode][] }) => (
  <dl className="facts">
    {rows.map(([name, value]) => (
      <Fact key={name} name={name} value={value} />
    ))}
  </dl>
);
const Fact = ({ name, value }: { name: string; value: ReactNode }) => (
  <>
    <dt>{name}</dt>
    <dd>{said(value)}</dd>
  </>
);

/** A choice with a drawing. `kick` stands small above the title. */
export const Pick = ({ to, thing, kick, title, text }: { to: string; thing: Thing; kick?: string; title: string; text: string }) => (
  <li>
    <a className="pickbtn" href={to}>
      <Art thing={thing} />
      <span>
        {kick && <span className="kick">{kick}</span>}
        <b className="t">
          <T>{title}</T>
        </b>
        <span>
          <T>{text}</T>
        </span>
      </span>
    </a>
  </li>
);
