import { Children, Fragment, type ReactNode } from 'react';
import Typography from '@mui/material/Typography';
import { learnPathOk, learnUrl } from '../lib/finding';

/**
 * The head of a screen, the same on every screen: the title, one line that says
 * what the screen is for, and, at the right from 640 px, the facts of the read
 * (`line`: the bundle and the time). On a phone the facts follow the sentence.
 * The heading takes focus when the screen changes.
 */
export function Page({ title, purpose, line, children }: { title: string; purpose?: string; line?: ReactNode; children: ReactNode }) {
  return (
    <>
      <header className="mb-2 sm:grid sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end sm:gap-x-8">
        <Typography variant="h1" component="h1" id="page-title" tabIndex={-1} className="outline-none sm:col-start-1 sm:row-start-1" sx={{ fontSize: { xs: '1.75rem', lg: '2rem' } }}>
          {title}
        </Typography>
        {purpose ? <p className="mt-1 max-w-[56ch] sm:col-span-2 sm:col-start-1 sm:row-start-2">{purpose}</p> : null}
        {line ? <div className="mt-1 min-w-0 text-sm text-dim sm:col-start-2 sm:row-start-1 sm:mt-0 sm:text-right">{line}</div> : null}
      </header>
      <div className="space-y-4">{children}</div>
    </>
  );
}

/**
 * The parts of a line, with a dot between two parts. The dot belongs to the part
 * after it and is drawn in the space left of that part. The row is clipped one step from its left
 * edge, so the dot of a part that wraps to the start of a line is cut off. A line then never ends
 * or starts with a dot.
 */
export function Parts({ children }: { children: ReactNode }) {
  const parts = Children.toArray(children);
  return (
    <span className="block overflow-hidden">
      <span className="-ml-4 block">
        {parts.map((p, i) => (
          <Fragment key={i}>
            {i > 0 ? ' ' : null}
            <span className={`relative inline-block max-w-full pl-4 align-top ${i > 0 ? "before:absolute before:top-0 before:left-1 before:content-['·']" : ''}`}>{p}</span>
          </Fragment>
        ))}
      </span>
    </span>
  );
}

/** A link to a guide on the site. It says where it goes and opens a new tab. */
export function LearnLink({ path, children = 'Read why' }: { path: string; children?: ReactNode }) {
  // A path that is not a plain site path is not a link: it is shown as no guide at all.
  if (!learnPathOk(path)) return null;
  return (
    <a className="inline-flex min-h-11 items-center lg:min-h-8 font-semibold text-accent underline underline-offset-4" href={learnUrl(path)} target="_blank" rel="noopener noreferrer">
      {children} <span aria-hidden>{'↗'}</span>
      <span className="sr-only"> (a guide on ritueel.id, opens in a new tab)</span>
    </a>
  );
}
