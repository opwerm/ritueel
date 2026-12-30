// The list of a step with touches: one line for one thing, before "Begin", during the touches with a green mark for each line
// that is finished, and again after a stop. The lines come from the engine, the words from words.ts.
import { useEffect, useRef, type ReactNode } from 'react';
import { Mark } from '../draw/marks';
import type { Now } from '../engine/types';
import { LINES } from '../ui/layout';
import { said, T } from '../ui/T';
import { rowsOf, type LinesStep, type Row } from './words';

const HEAD = 'mb-[3px] text-small font-semibold text-dim';
const LIST = 'mb-5 max-w-[540px] text-[1rem] leading-[1.35] max-sm:mb-3.5 max-sm:text-small';
const ROW = `${LINES} grid grid-cols-[18px_minmax(0,1fr)] gap-x-[9px] py-[5px] max-sm:py-[3px]`;
/** The mark stands at the height of the words, and makes the line no higher. */
const MARK = 'relative top-[.1em] h-0';
/** The line that waits stays in view above the strip of "Try it". */
const IN_VIEW = 'scroll-mt-2 scroll-mb-[calc(var(--bar,0px)+8px)]';

/** A line with a green mark. Also what is kept after a stop. */
export const KeptRow = ({ children }: { children: ReactNode }) => (
  <li className={`${ROW} text-dim *:first:text-ok`}>
    <span className={MARK}>
      <Mark name="tick" />
    </span>
    <span>
      {said(children)}
      <span className="sr-only"> (done)</span>
    </span>
  </li>
);

const DOT = {
  done: 'border-[1.5px] border-ok bg-ok',
  waits: 'border-[2.5px] border-ink',
  open: 'border-[1.5px] border-dim',
};
/** One dot for each touch of a line. The text beside it says the same. */
const Dots = ({ row, waits }: { row: Row; waits: boolean }) => (
  <span className="ml-2 inline-flex gap-[3px]" aria-hidden="true">
    {Array.from({ length: row.touches }, (_, i) => (
      <i key={i} className={`size-2 rounded-full ${DOT[row.finished || i < row.done ? 'done' : waits && i === row.done ? 'waits' : 'open']}`} />
    ))}
  </span>
);

/** The words of a line. Its dots stay beside the last word, so they never stand alone. */
function Words({ row, waits }: { row: Row; waits: boolean }) {
  if (row.touches < 2) return <T>{row.text}</T>;
  const cut = row.text.lastIndexOf(' ') + 1;
  return (
    <>
      <T>{row.text.slice(0, cut)}</T>
      <span className="whitespace-nowrap">
        <T>{row.text.slice(cut)}</T>
        <Dots row={row} waits={waits} />
      </span>
    </>
  );
}

function OpenRow({ row, waits }: { row: Row; waits: boolean }) {
  const line = useRef<HTMLLIElement>(null);
  // In a small window the page follows the line that waits.
  useEffect(() => {
    if (waits) line.current?.scrollIntoView({ block: 'nearest' });
  }, [waits]);
  const part = row.parts[row.done];
  return (
    <li ref={line} className={`${ROW} ${waits ? `${IN_VIEW} font-semibold text-ink` : 'text-dim'}`} data-say={waits ? '' : undefined}>
      <span className={MARK}>
        <Mark name={waits ? 'open' : 'ring'} />
      </span>
      <span>
        <Words row={row} waits={waits} />
        {!waits && row.touches > 1 && <span className="sr-only">{`, ${row.touches} touches`}</span>}
        {row.again && <small className="ml-2 text-label font-normal">again</small>}
        {waits && (
          <span className="mt-0.5 block text-small font-normal">
            {' '}
            <b className="mr-1 inline-block rounded-[3px] bg-ink px-[7px] py-px align-[.08em] font-mono text-tiny leading-normal font-semibold tracking-[.03em] whitespace-nowrap text-bg">touch now</b>{' '}
            {row.touches > 1 && <T>{`${row.done + 1} of ${row.touches}${part ? `: ${part}` : ''}`}</T>}
          </span>
        )}
      </span>
    </li>
  );
}

interface LinesProps {
  step: LinesStep;
  now: Now;
  /** The heading. An empty one is not drawn, when the page has one line only. */
  head?: string;
  /** Larger, for the side of a page that says what is kept and what is still to do. */
  big?: boolean;
}

export function Lines({ step, now, head, big }: LinesProps) {
  const rows = rowsOf(now.lines ?? [], step);
  if (!rows.length) return null;
  const runs = now.phase === 'run' || (step.kind === 'new-card' && now.phase === 'touch');
  const waits = runs ? rows.findIndex((row) => row.done < row.touches) : -1;
  const touches = rows.reduce((sum, row) => sum + row.touches, 0);
  const title = head ?? `What your ${touches > 1 ? 'touches confirm' : 'touch confirms'}`;
  return (
    <>
      {title && <Head big={big}>{title}</Head>}
      <ol className={LIST} aria-label={title ? undefined : 'What your touch confirms'}>
        {rows.map((row, i) => (row.finished ? <DoneRow key={i} row={row} /> : <OpenRow key={i} row={row} waits={i === waits} />))}
      </ol>
    </>
  );
}

const DoneRow = ({ row }: { row: Row }) => (
  <KeptRow>
    <Words row={row} waits={false} />
  </KeptRow>
);

export const Head = ({ big, children }: { big?: boolean; children: string }) => (
  <h2 className={big ? 'mb-1.5 text-lead font-semibold' : HEAD}>
    <T>{children}</T>
  </h2>
);

export const KeptList = ({ lines }: { lines: string[] }) => (
  <ul className={LIST}>
    {lines.map((line, i) => (
      <KeptRow key={i}>{line}</KeptRow>
    ))}
  </ul>
);
