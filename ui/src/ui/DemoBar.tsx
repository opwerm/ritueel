import { useRef, useState } from 'react';
import Button from '@mui/material/Button';
import ToggleButton from '@mui/material/ToggleButton';
import ToggleButtonGroup from '@mui/material/ToggleButtonGroup';
import { DEMO_BUNDLES, VIEW_STATES, setBundle, setViewState, useBundle, useViewState } from '../api/demoState';
import { siteUrl } from '../lib/route';
import { DemoAbout } from './FirstVisit';
import { SceneSwitch } from './SceneSwitch';

const GROUP_SX = { '& .MuiToggleButton-root': { minHeight: { xs: 44, lg: 28 }, fontSize: '0.8125rem', paddingInline: '0.55rem' } } as const;

/** Demo only. Shows the bundle the demo answers for. The contract has no call that names or selects a bundle, so the real page has no such switch. */
function BundleSwitch() {
  const bundle = useBundle();
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
      <span id="bundle-switch-label" className="text-sm font-semibold">
        Example bundle
      </span>
      <ToggleButtonGroup exclusive size="small" value={bundle} onChange={(_e, value) => value && setBundle(value)} aria-labelledby="bundle-switch-label" sx={GROUP_SX}>
        {DEMO_BUNDLES.map((b) => (
          <ToggleButton key={b.value} value={b.value} title={b.hint}>
            {b.label}
          </ToggleButton>
        ))}
      </ToggleButtonGroup>
    </div>
  );
}

/** Demo only. Lets a visitor see the four states of every screen. */
function StateSwitch() {
  const view = useViewState();
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
      <span id="state-switch-label" className="text-sm font-semibold">
        Page state
      </span>
      <ToggleButtonGroup exclusive size="small" value={view} onChange={(_e, value) => value && setViewState(value)} aria-labelledby="state-switch-label" sx={GROUP_SX}>
        {VIEW_STATES.map((s) => (
          <ToggleButton key={s.value} value={s.value} title={s.hint}>
            {s.label}
          </ToggleButton>
        ))}
      </ToggleButtonGroup>
    </div>
  );
}

/**
 * The calm mark that this is a demo: on every screen, in words, one line. It
 * only exists in the demo build.
 *
 * One button opens the three controls (the example bundle, the scene, which is
 * acme only, ui/SceneSwitch.tsx, and the page state) and the words for a first
 * visitor. The line stays in view while the page scrolls; the open panel is
 * tall, so below 1024 px it scrolls away with the page.
 */
export function DemoBar() {
  const [open, setOpen] = useState(false);
  const button = useRef<HTMLButtonElement>(null);
  return (
    <div
      role="region"
      aria-label="This is a demo"
      data-print="hide"
      onKeyDown={(e) => {
        if (e.key !== 'Escape' || !open) return;
        setOpen(false);
        button.current?.focus();
      }}
      className={`top-0 z-50 border-b border-rule bg-sunk ${open ? 'lg:sticky' : 'sticky'}`}
    >
      <div className="flex items-center gap-x-4 px-4 py-1 lg:px-8">
        <p className="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 text-sm">
          <span className="border border-rule bg-panel px-1.5 font-mono text-xs font-bold tracking-wider">DEMO</span>
          <span className="sm:hidden">Made-up data</span>
          <span className="hidden sm:inline">Made-up data, an early program.</span>
          <span className="hidden xl:inline">ritueel helps you keep a root that others trust.</span>
        </p>
        <Button
          ref={button}
          variant="outlined"
          size="small"
          aria-expanded={open}
          aria-controls="demo-panel"
          onClick={() => setOpen(!open)}
          sx={{ flexShrink: 0, minHeight: { xs: 44, lg: 32 }, fontSize: '0.875rem' }}
        >
          {open ? 'Close the demo options' : 'Change the example'}
        </Button>
        <a className="hidden min-h-8 shrink-0 items-center text-sm font-semibold text-accent underline underline-offset-4 lg:inline-flex" href={siteUrl()}>
          Back to ritueel.id
        </a>
      </div>
      <div id="demo-panel" hidden={!open} className="space-y-2 border-t border-line px-4 py-2 lg:px-8">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
          <BundleSwitch />
          <SceneSwitch />
          <StateSwitch />
        </div>
        <DemoAbout />
        <a className="inline-flex min-h-11 items-center text-sm font-semibold text-accent underline underline-offset-4 lg:hidden" href={siteUrl()}>
          Back to ritueel.id
        </a>
      </div>
    </div>
  );
}
