// The sheet of one key or one card: the picture and the facts at the left, what can happen to it at the right.
import type { ReactNode } from 'react';
import { Art } from '../../draw/Art';
import type { Thing } from '../../engine/types';
import { Actions, H1 } from '../../ui/bits';
import { BackTo } from '../../screens/BackTo';
import { Arts, Doing as DoingRow, Doings, Fact, Facts as FactList, H2, Kicker } from '../../ui/layout';
import { T } from '../../ui/T';
import { PlanWaits } from '../../screens/Ended';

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
  /** A stopped plan is about this: it can be looked at, and nothing is offered. */
  waiting?: boolean;
}

export function Sheet({ kicker, title, things, facts, doings: all = [], more: under, below: foot, back, waiting }: Props) {
  const [doings, more, below] = waiting ? [[], <PlanWaits key="waits" />, undefined] : [all, under, foot];
  return (
    <section>
      <Kicker>{kicker}</Kicker>
      <H1>{title}</H1>
      <div className="grid max-w-[1100px] items-start gap-x-14 gap-y-2 md:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]">
        <div>
          <Arts className="mt-1 mb-4.5 [--art-max:230px]">
            {things.map((thing, i) => (
              <Art key={i} thing={thing} />
            ))}
          </Arts>
          <Facts rows={facts} />
        </div>
        <div>
          {doings.length > 0 && (
            <>
              <H2 className="mb-[.3em]">What do you want to do?</H2>
              <Doings className="mb-3.5">
                {doings.map((doing) => (
                  <DoingRow key={doing.to} href={doing.to} title={doing.title} text={doing.text} />
                ))}
              </Doings>
            </>
          )}
          {more}
        </div>
      </div>
      {below}
      <Actions>
        <BackTo to={back} />
      </Actions>
    </section>
  );
}

export const Facts = ({ rows }: { rows: [name: string, value: ReactNode][] }) => (
  <FactList>
    {rows.map(([name, value]) => (
      <Fact key={name} name={name}>
        {value}
      </Fact>
    ))}
  </FactList>
);

/* ---- a choice with a drawing ---- */

/** Rows with a line between them. `boxes`: two beside each other, each in a frame of its own. */
export const Picks = ({ boxes, children }: { boxes?: boolean; children: ReactNode }) => (
  <ul className={boxes ? 'mt-3.5 grid gap-x-5 gap-y-3.5 md:grid-cols-[repeat(2,minmax(0,1fr))]' : 'mt-5.5 max-w-[640px]'}>{children}</ul>
);

const ROW = 'grid-cols-[120px_1fr] gap-3.5 border-t border-line px-2 py-3.5 sm:grid-cols-[180px_1fr] sm:gap-5';
const BOX = 'h-full grid-cols-[110px_1fr] gap-3.5 rounded-md border-[1.5px] border-rule p-3 sm:grid-cols-[150px_1fr] sm:gap-4.5 sm:px-4 sm:py-3.5';

interface PickProps {
  to: string;
  thing: Thing;
  /** It stands in a frame of its own, and this small line stands above its title. */
  kick?: string;
  title: string;
  text: string;
}
export const Pick = ({ to, thing, kick, title, text }: PickProps) => (
  <li className={kick ? undefined : 'border-line last:border-b'}>
    <a className={`grid w-full items-center hover:bg-sunk ${kick ? BOX : ROW}`} href={to}>
      <Art thing={thing} />
      <span>
        {kick && <span className="mb-[3px] block text-label tracking-[.03em] text-dim uppercase">{kick}</span>}
        <b className="block text-big">
          <T>{title}</T>
        </b>
        <span className="text-small text-dim">
          <T>{text}</T>
        </span>
      </span>
    </a>
  </li>
);
