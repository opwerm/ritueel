// The larger parts that several pages share: lists with lines between their rows, facts, drawings beside each other. Only
// layout, in Tailwind classes. Each part draws its strings with T.
import type { ReactNode } from 'react';
import Typography from '@mui/material/Typography';
import { said, T } from './T';

/** The heading of a part of a page. `className` changes its size or its space. */
export const H2 = ({ className = 'mb-[.2em]', children }: { className?: string; children: ReactNode }) => (
  <Typography variant="h2" className={className}>
    {said(children)}
  </Typography>
);

/** The quiet line above the heading of a page. */
export const Kicker = ({ children }: { children: ReactNode }) => <p className="mb-[.5em] text-dim">{said(children)}</p>;

/* ---- facts and lists ---- */

export const Facts = ({ children }: { children: ReactNode }) => <dl className="mb-[1.1em] grid max-w-[560px] grid-cols-[auto_1fr] gap-x-5 gap-y-1">{children}</dl>;

export const Fact = ({ name, children }: { name: string; children: ReactNode }) => (
  <>
    <dt className="text-dim">
      <T>{name}</T>
    </dt>
    <dd className="font-semibold wrap-anywhere">{said(children)}</dd>
  </>
);

/** A line above each row, and one under the last. */
export const LINES = 'border-t border-line last:border-b';

/** Rows of a name, what it is, and a button: the places of a file. `wide`: long values, below their name on a phone. */
export const PlaceList = ({ wide, children }: { wide?: boolean; children: ReactNode }) => (
  <ul className={`group/places mb-1.5 ${wide ? 'max-w-[680px]' : 'max-w-[560px]'}`} data-wide={wide || undefined}>
    {children}
  </ul>
);

export const PlaceRow = ({ name, button, children }: { name: string; button?: ReactNode; children: ReactNode }) => (
  <li className={`${LINES} flex items-center gap-3 py-2.5 max-sm:group-data-wide/places:flex-wrap max-sm:group-data-wide/places:gap-y-1`}>
    <b className="group-data-wide/places:flex-[0_0_150px] max-sm:group-data-wide/places:basis-full">
      <T>{name}</T>
    </b>
    <span className="min-w-0 flex-1 text-small wrap-anywhere">{said(children)}</span>
    {button}
  </li>
);

/** What a person can do next: rows that are links. */
export const Doings = ({ className = 'mt-5.5 max-w-[620px]', children }: { className?: string; children: ReactNode }) => (
  <ul className={`${className} border-t border-line`}>{children}</ul>
);

export const Doing = ({ href, title, text }: { href: string; title: string; text: string }) => (
  <li className="border-b border-line">
    <a className="block px-2.5 py-[13px] hover:bg-sunk" href={href}>
      <span className="block text-big font-semibold underline decoration-1 underline-offset-4">
        <T>{title}</T>
      </span>
      <span className="block text-small text-dim">
        <T>{text}</T>
      </span>
    </a>
  </li>
);

interface NumberRowProps {
  num: ReactNode;
  numClass?: string;
  /** Less space, for a long list. */
  tight?: boolean;
  className?: string;
  children: ReactNode;
}
/** A row of a plan or of the parts of a goal: a large number or mark, and two lines beside it. */
export const NumberRow = ({ num, numClass = 'text-dim', tight, className = '', children }: NumberRowProps) => (
  <li className={`${LINES} grid grid-cols-[42px_minmax(0,1fr)] gap-x-5.5 ${tight ? 'py-2' : 'py-[11px]'} ${className}`}>
    <span className={`col-start-1 row-span-2 row-start-1 text-[1.75rem] leading-[1.15] font-medium ${numClass}`} aria-hidden="true">
      {num}
    </span>
    {children}
  </li>
);

/** How far the person is: one small box for each step, or a round one for each touch. Text beside it says the same. */
export const Pips = ({ count, at, round }: { count: number; at: number; round?: boolean }) => (
  <span className={`inline-flex gap-[3px] ${round ? 'flex-wrap' : 'ml-1'}`} aria-hidden="true">
    {Array.from({ length: count }, (_, i) => (
      <i
        key={i}
        className={`${round ? 'size-[11px] rounded-full' : 'size-2'} ${i < at ? 'border-[1.5px] border-ink bg-ink' : i > at ? 'border-[1.5px] border-dim' : round ? 'border-3 border-ink' : 'border-[2.5px] border-ink'}`}
      />
    ))}
  </span>
);

/** What a typed yes covers. `end`: it ends a key, so the box says that nothing brings it back. */
export const Sure = ({ lines, end }: { lines: string[]; end?: boolean }) => (
  <div className="mb-1 max-w-[62ch] border-2 border-rule bg-paper px-5 py-4">
    <H2 className="mb-[.5em]">What happens when you say yes</H2>
    <ol className="list-decimal pl-[1.3em]">
      {lines.map((line, i) => (
        <li key={i} className="mb-[.35em]">
          <T>{line}</T>
        </li>
      ))}
    </ol>
    {end && <p className="mt-[.8em] font-semibold">This cannot be taken back.</p>}
  </div>
);

/* ---- the two pages before a goal: "This is what you will have" and "This is what we will do" ---- */

/** What the person will have, and beside it what can be changed or what stays. */
export const HAVE = 'grid max-w-[980px] items-start gap-x-12 gap-y-3.5 md:grid-cols-[minmax(0,1fr)_290px]';
export const BESIDE_HAVE = 'mt-2 border-line max-md:border-t max-md:pt-4 md:border-l md:pl-6.5';
/** One key or one card that the person will have. */
export const Have = ({ art, name, children }: { art: ReactNode; name: string; children: string }) => (
  <li className={`${LINES} grid items-center gap-1.5 py-[13px] sm:grid-cols-[210px_1fr] sm:gap-5.5`}>
    <div className="max-sm:max-w-[200px]">{art}</div>
    <div>
      <H2 className="mb-[.2em] font-mono text-big">{name}</H2>
      <p>
        <T>{children}</T>
      </p>
    </div>
  </li>
);

/** The rows of the plan, and beside them what to have ready and the button that starts. */
export const PLAN = 'max-w-[1100px] items-start gap-x-12 lg:grid lg:grid-cols-[minmax(0,1fr)_minmax(0,440px)] lg:[--sit:190px]';
export const READY = 'mb-1.5 max-w-[900px] border-l-5 border-line py-0.5 pl-4';

/* ---- drawings ---- */

/** The drawings of one key, side by side. A drawing is at most 250 px wide, or --art-max. */
export const Arts = ({ className = '', children }: { className?: string; children: ReactNode }) => (
  <span className={`flex items-start gap-4 *:max-w-[var(--art-max,250px)] *:min-w-0 *:flex-[1_1_0] max-sm:flex-wrap max-sm:*:flex-[1_1_200px] ${className}`}>{children}</span>
);

/** Keys or cards as pictures. `half`: the shelf has half of the page. */
export const Shelf = ({ half, className = 'mt-7 mb-8.5', children }: { half?: boolean; className?: string; children: ReactNode }) => (
  <ul
    className={`grid max-w-[860px] grid-cols-[repeat(auto-fill,minmax(210px,1fr))] gap-x-7.5 gap-y-6.5 ${half ? 'lg:grid-cols-[repeat(2,minmax(0,1fr))] lg:gap-x-6 lg:gap-y-5' : ''} ${className}`}
  >
    {children}
  </ul>
);

/** A quiet line under the name of a key or a card. */
export const TileLine = ({ children }: { children: string }) => (
  <span className="block text-small text-dim">
    <T>{children}</T>
  </span>
);

/** One key or one card on the shelf. `two`: it has more than one drawing. */
export const Tile = ({ href, two, arts, name, children }: { href: string; two?: boolean; arts: ReactNode; name: ReactNode; children: ReactNode }) => (
  <li className={two ? 'sm:col-span-2' : undefined}>
    <a className="-m-2.5 block w-[calc(100%+20px)] rounded-lg px-2.5 pt-2.5 pb-3 hover:bg-sunk" href={href}>
      <Arts>{arts}</Arts>
      <b className="mt-2 block text-body underline decoration-1 underline-offset-4">{said(name)}</b>
      {children}
    </a>
  </li>
);
