import { useEffect, useRef, type ReactNode } from 'react';
import { useColorScheme } from '@mui/material/styles';
import ToggleButton from '@mui/material/ToggleButton';
import ToggleButtonGroup from '@mui/material/ToggleButtonGroup';
import { Severity } from '../gen/ritueel/local/v1alpha1/common_pb';
import type { GetSummaryResponse } from '../gen/ritueel/local/v1alpha1/inspect_service_pb';
import { isDemo } from '../api/client';
import { useSummary } from '../api/hooks';
import { CAPS } from '../lib/caps';
import { plural } from '../lib/format';
import { href, routeTitle, siteUrl, type Route } from '../lib/route';
import { DemoBar } from './DemoBar';
import { ReadTime } from './ReadTime';
import { T } from './T';
import { ToastProvider } from './Toast';

// The frame: four entries, in this order. To do is the home entry.
//   To do      #/todo, #/todo/findings   the count of changes not applied yet
//   Inventory  #/inventory/...
//   History    #/history[/<ceremony>]
//   Trust set  #/trust                   the number of the newest set
// From 1024 px the entries stand in a sidebar; below that, in a bar at the
// bottom with four equal tabs. There is no menu.

type NavKey = 'todo' | 'inventory' | 'history' | 'trust';

const NAV: { key: NavKey; label: string; href: string }[] = [
  { key: 'todo', label: 'To do', href: href.todo() },
  { key: 'inventory', label: 'Inventory', href: href.inventory() },
  { key: 'history', label: 'History', href: href.history() },
  { key: 'trust', label: 'Trust set', href: href.trust() },
];

function navKeyOf(r: Route): NavKey | undefined {
  return r.name === 'notfound' ? undefined : r.name;
}

/**
 * A change of screen moves the focus to the heading and scrolls to the top. A
 * change inside one screen does not: the other tab of To do, the other object
 * of an Inventory view, the other ceremony of History. The focus rules of those
 * screens apply (the table and the panel own them).
 */
function screenKey(r: Route): string {
  switch (r.name) {
    case 'todo':
      return 'todo';
    case 'inventory':
      return `inventory:${r.view}`;
    case 'history':
      return 'history';
    default:
      return JSON.stringify(r);
  }
}

// The eel mark of the site (site/src/assets/ritueel-mark-*.svg). The eye is the last part of the path: a circle wound
// the other way, so it is a hole, and the drawing needs no mask and no id.
const EEL =
  'M12.52 20.35L13.28 20.35L14.04 20.35L14.81 20.35L15.57 20.35L16.33 20.31L17.09 20.27L17.86 20.23L18.62 20.19L19.38 20.15L20.14 20.11L20.91 20.07L21.67 20.03L22.49 19.99L24.45 19.88L25.83 19.59L27.06 19.08L28.19 18.31L29.12 17.27L29.74 16.02L30.02 14.71L30.02 13.18L29.61 11.60L29.16 10.41L28.63 9.29L27.99 8.21L27.27 7.20L26.46 6.25L25.57 5.37L24.61 4.58L23.58 3.87L22.49 3.26L21.36 2.74L20.18 2.32L18.97 2.01L17.74 1.81L16.50 1.71L15.25 1.72L14.01 1.84L12.78 2.07L11.58 2.40L10.41 2.84L9.29 3.37L8.21 4.01L7.20 4.73L6.25 5.54L5.37 6.43L4.58 7.39L3.87 8.42L3.26 9.51L2.74 10.64L2.33 11.82L2.05 13.03L1.87 14.27L1.81 15.50L1.87 16.74L2.03 17.96L2.31 19.16L2.69 20.32L3.18 21.44L3.76 22.51L4.43 23.51L5.18 24.45L6.02 25.31L6.92 26.09L7.88 26.77L8.89 27.37L9.95 27.87L11.04 28.27L12.16 28.57L13.29 28.76L14.42 28.86L15.55 28.85L16.67 28.74L17.76 28.53L18.82 28.22L19.84 27.83L20.82 27.35L21.74 26.79L22.59 26.15L23.38 25.45L24.09 24.69L23.74 24.28L22.90 24.84L22.04 25.31L21.16 25.70L20.25 26.01L19.33 26.24L18.40 26.38L17.47 26.45L16.55 26.43L15.64 26.34L14.75 26.17L13.89 25.93L13.06 25.62L12.27 25.24L11.52 24.80L10.81 24.30L10.16 23.75L9.56 23.15L9.02 22.51L8.53 21.83L8.11 21.12L7.76 20.38L7.47 19.62L7.24 18.85L7.08 18.06L6.99 17.27L6.96 16.47L7.00 15.69L7.10 14.91L7.26 14.14L7.48 13.40L7.75 12.67L8.07 11.96L8.45 11.28L8.89 10.64L9.39 10.04L9.93 9.49L10.52 8.99L11.15 8.54L11.82 8.14L12.52 7.81L13.25 7.54L14.00 7.33L14.76 7.19L15.53 7.11L16.31 7.11L17.08 7.17L17.85 7.29L18.60 7.49L19.33 7.75L20.04 8.07L20.72 8.45L21.36 8.89L21.96 9.39L22.51 9.93L23.01 10.52L23.46 11.15L23.86 11.82L24.19 12.52L24.46 13.23L24.68 13.99L24.65 14.14L24.63 14.28L24.64 14.26L24.67 14.22L24.62 14.24L24.38 14.29L23.99 14.33L22.37 14.33L21.67 14.29L20.91 14.25L20.14 14.21L19.38 14.17L18.62 14.13L17.86 14.09L17.09 14.05L16.33 14.01L15.57 13.97L14.81 13.97L14.04 13.97L13.28 13.97L12.52 13.97A3.19 3.19 0 0 0 12.52 20.35Z' +
  'M13.67 16.58A0.92 0.92 0 1 1 11.83 16.58A0.92 0.92 0 1 1 13.67 16.58Z';

function Mark({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden focusable={false} className="shrink-0 text-accent">
      <path fill="currentColor" d={EEL} />
    </svg>
  );
}

const SCHEME_BUTTON = { minWidth: 0, paddingInline: { xs: '0.5rem', sm: '0.75rem' } };

function SchemeSwitch() {
  const { mode, setMode } = useColorScheme();
  return (
    // The buttons carry less padding on a phone (SCHEME_BUTTON), so the header of a 360 px window is not wider than the window.
    <ToggleButtonGroup
      exclusive
      size="small"
      value={mode ?? null}
      onChange={(_e, value: 'system' | 'light' | 'dark' | null) => value && setMode(value)}
      aria-label="Colour scheme"
      sx={{ '& .MuiToggleButton-root': SCHEME_BUTTON }}
    >
      <ToggleButton value="system">Auto</ToggleButton>
      <ToggleButton value="light">Light</ToggleButton>
      <ToggleButton value="dark">Dark</ToggleButton>
    </ToggleButtonGroup>
  );
}

/** The counts of the entries, from the summary. Undefined while it is not read. */
function countsOf(s: GetSummaryResponse | undefined) {
  if (!s) return undefined;
  const changes = (s.changes?.ready ?? 0) + (s.changes?.waits ?? 0);
  const urgent = s.findingCounts.filter((c) => c.severity >= Severity.ALERT).reduce((n, c) => n + c.count, 0);
  return { changes, urgent, trust: s.trustSequence };
}

/** The text a screen reader says for the count of To do. */
function todoName(changes: number, urgent: number): string {
  const c = `${plural(changes, 'change')} not applied yet`;
  return urgent > 0 ? `${c}, ${urgent} ${urgent === 1 ? 'finding needs' : 'findings need'} you` : c;
}

export function Shell({ route, children }: { route: Route; children: ReactNode }) {
  const summary = useSummary();
  const data = summary.state === 'ready' ? summary.data : undefined;
  const counts = countsOf(data);
  const active = navKeyOf(route);

  // On a change of screen: a title for the tab, back to the top, and focus on
  // the heading, so a keyboard or screen-reader user starts at the new page.
  const first = useRef(true);
  const lastScreen = useRef(screenKey(route));
  const title = `${routeTitle(route)} - ritueel local page${isDemo ? ' (demo)' : ''}`;
  const screen = screenKey(route);
  useEffect(() => {
    document.title = title;
    const moved = lastScreen.current !== screen;
    lastScreen.current = screen;
    if (first.current) {
      first.current = false;
      return;
    }
    if (!moved) return;
    window.scrollTo(0, 0);
    document.getElementById('page-title')?.focus({ preventScroll: true });
  }, [title, screen]);

  /** The count beside an entry. It is a number for the eye and a sentence for a screen reader. */
  const badge = (key: NavKey, onBar: boolean) => {
    if (!counts) return null;
    if (key === 'todo' && (counts.changes > 0 || counts.urgent > 0)) {
      const critical = counts.urgent > 0;
      return (
        <span className={`font-mono text-xs leading-none font-bold ${critical ? 'bg-critical px-1.5 py-0.5 text-bg' : onBar ? 'text-inherit' : 'text-dim'}`}>
          <span aria-hidden>{counts.changes}</span>
          <span className="sr-only">{todoName(counts.changes, counts.urgent)}</span>
        </span>
      );
    }
    if (key === 'trust' && counts.trust > 0) {
      return (
        <span className={`font-mono text-xs leading-none font-bold ${onBar ? 'text-inherit' : 'text-dim'}`}>
          <span aria-hidden>{counts.trust}</span>
          <span className="sr-only">trust set {counts.trust}</span>
        </span>
      );
    }
    return null;
  };

  return (
    <ToastProvider>
      <div className="min-h-dvh bg-bg text-ink">
        <button
          type="button"
          data-print="hide"
          className="sr-only z-50 bg-accent px-3 py-2 font-bold text-accent-ink focus:not-sr-only focus:absolute focus:top-2 focus:left-2"
          onClick={() => document.getElementById('page-title')?.focus()}
        >
          Skip to the page
        </button>
        <div className="lg:grid lg:min-h-dvh lg:grid-cols-[14rem_minmax(0,1fr)]">
          <aside data-print="hide" className="hidden border-r-[3px] border-double border-rule lg:block">
            <div className="sticky top-0 flex h-dvh flex-col overflow-y-auto px-4 py-5">
              <a href={href.todo()} className="mb-6 flex items-center gap-2.5 text-ink no-underline" aria-label="ritueel local page, to do">
                <Mark size={28} />
                <span className="leading-none">
                  <span className="block font-mono text-lg font-bold tracking-tight">ritueel</span>
                  <span className="block pt-1 font-mono text-xs tracking-wider text-dim uppercase">local page{isDemo ? ', demo' : ''}</span>
                </span>
              </a>
              <nav aria-label="Screens" className="flex flex-col">
                {NAV.map((n) => (
                  <a
                    key={n.key}
                    href={n.href}
                    aria-current={active === n.key ? 'page' : undefined}
                    className={`flex min-h-11 items-center gap-3 border-l-4 pr-2 pl-3 text-base no-underline ${
                      active === n.key ? 'border-accent bg-sunk font-bold text-ink' : 'border-transparent text-ink hover:bg-sunk'
                    }`}
                  >
                    <span className="flex-1">{n.label}</span>
                    {badge(n.key, false)}
                  </a>
                ))}
              </nav>
              <div className="mt-auto space-y-3 border-t border-line pt-4 text-sm text-dim">
                {data ? (
                  // Each term stands over its value, so a path has the whole width and a time stays with its word.
                  <dl className="space-y-2">
                    <div>
                      <dt>Bundle</dt>
                      <dd className="min-w-0 font-mono text-ink [overflow-wrap:anywhere]">
                        <T cap={CAPS['Bundle.name']}>{data.bundle?.name}</T>
                        <span className="block text-dim">
                          <T cap={CAPS['Bundle.path#shell']}>{data.bundle?.path}</T>
                        </span>
                      </dd>
                    </div>
                    <div>
                      <dt>Read</dt>
                      <dd className="min-w-0 font-mono text-ink">
                        <ReadTime ts={data.readAt} label={false} />
                      </dd>
                    </div>
                    <div>
                      <dt>Build</dt>
                      <dd className="font-mono text-ink">
                        <T cap={CAPS['GetSummaryResponse.program_version']}>{data.programVersion}</T>
                      </dd>
                    </div>
                  </dl>
                ) : null}
                <SchemeSwitch />
              </div>
            </div>
          </aside>

          <div className="flex min-w-0 flex-col">
            {isDemo ? <DemoBar /> : null}
            {/* In the demo the line of the demo bar is the one that stays in view, so this header scrolls away. */}
            <header data-print="hide" className={`${isDemo ? '' : 'sticky top-0 z-40 '}flex min-w-0 items-center justify-between gap-1 border-b-[3px] border-double border-rule bg-bg px-3 py-1 sm:px-4 lg:hidden`}>
              <a href={href.todo()} className="flex min-h-11 items-center gap-2 text-ink no-underline max-[359px]:min-w-11 max-[359px]:justify-center" aria-label="ritueel local page, to do">
                <Mark size={22} />
                <span className="font-mono text-base font-bold max-[359px]:sr-only">ritueel</span>
              </a>
              <SchemeSwitch />
            </header>
            <main className="mx-auto flex w-full max-w-[112rem] flex-1 flex-col px-4 pt-4 pb-28 lg:px-8 lg:pt-5 lg:pb-5">
              <div className="flex-1">{children}</div>
              <footer className="mt-4 gap-x-10 border-t border-line pt-2 text-sm text-dim lg:flex lg:items-start">
                <p className="max-w-[60ch]">
                  This page only shows. It never asks for a PIN, a passphrase or a key, and it cannot confirm a ceremony. You confirm in the terminal.
                </p>
                {/* The links stand under each other beside the sentence and stay low, so a full screen does not grow. */}
                <div className="lg:shrink-0">
                  <p className="flex flex-wrap gap-x-6">
                    <a className="inline-flex min-h-11 items-center underline underline-offset-4 lg:min-h-6" href={`${import.meta.env.BASE_URL}THIRD-PARTY-LICENSES.md`}>
                      Licences of the parts this page is built from
                    </a>
                    {isDemo ? (
                      <a className="inline-flex min-h-11 items-center font-semibold text-accent underline underline-offset-4 lg:min-h-6" href={siteUrl()}>
                        Back to ritueel.id
                      </a>
                    ) : null}
                  </p>
                  {isDemo ? (
                    <p className="flex min-h-11 items-center lg:min-h-6">
                      <span>
                        Maintained by Oleg Tsarev ·{' '}
                        <a className="tap underline underline-offset-4" href={__MAINTAINER_URL__}>
                          tsarev.id
                        </a>{' '}
                        ·{' '}
                        <a className="tap underline underline-offset-4" href={siteUrl('about/')}>
                          About ritueel
                        </a>
                      </span>
                    </p>
                  ) : null}
                </div>
              </footer>
            </main>
          </div>
        </div>

        <nav aria-label="Screens" data-print="hide" className="fixed inset-x-0 bottom-0 z-30 grid grid-cols-4 border-t-[3px] border-double border-rule bg-panel lg:hidden">
          {NAV.map((n) => (
            <a
              key={n.key}
              href={n.href}
              aria-current={active === n.key ? 'page' : undefined}
              className={`flex min-h-14 min-w-0 flex-col items-center justify-center gap-0.5 px-1 text-xs no-underline [@media(max-height:760px)]:min-h-12 ${active === n.key ? 'bg-ink font-bold text-bg' : 'text-ink'}`}
            >
              <span className="max-w-full min-w-0 truncate text-sm leading-none">{n.label}</span>
              {badge(n.key, true)}
            </a>
          ))}
        </nav>
      </div>
    </ToastProvider>
  );
}
