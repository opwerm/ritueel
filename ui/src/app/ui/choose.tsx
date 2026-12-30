// The four drawings of a choice for Radio and Checkbox of MUI: they look like the ones that the browser draws.
import type { ReactNode } from 'react';

const LINE = 'var(--mui-palette-control-line)';
const GROUND = 'var(--mui-palette-control-ground)';

/** The line around the box stays 1 px, also when the box is larger. */
const thin = { strokeWidth: 1, vectorEffect: 'non-scaling-stroke' } as const;

const Box = ({ children }: { children: ReactNode }) => (
  <svg viewBox="0 0 20 20" aria-hidden="true" focusable="false">
    {children}
  </svg>
);

export const RoundOff = () => (
  <Box>
    <circle cx="10" cy="10" r="9.5" fill={GROUND} stroke={LINE} {...thin} />
  </Box>
);
export const RoundOn = () => (
  <Box>
    <circle cx="10" cy="10" r="9.5" fill={GROUND} stroke="currentColor" {...thin} />
    <circle cx="10" cy="10" r="6" fill="currentColor" />
  </Box>
);
export const BoxOff = () => (
  <Box>
    <rect x=".5" y=".5" width="19" height="19" rx="2" fill={GROUND} stroke={LINE} {...thin} />
  </Box>
);
export const BoxOn = () => (
  <Box>
    <rect width="20" height="20" rx="2" fill="currentColor" />
    <path d="M3.9 10.1L8 14.4L16.2 4" fill="none" stroke={GROUND} strokeWidth="2.7" />
  </Box>
);
