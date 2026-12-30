// The small marks beside words. A mark never stands alone: a word always says the same.
import type { ReactNode } from 'react';

export type MarkName = 'tick' | 'warn' | 'stop' | 'dot' | 'ring' | 'aim' | 'open';

const line = { fill: 'none', stroke: 'currentColor' } as const;

const SHAPES: Record<MarkName, ReactNode> = {
  tick: <path d="M2.5 8.6l3.4 3.4L13.5 4.4" {...line} strokeWidth="2" />,
  warn: (
    <>
      <path d="M8 1.8l6.6 12.2H1.4z" {...line} strokeWidth="1.6" />
      <path d="M8 6.3v3.6M8 11.3v1.2" stroke="currentColor" strokeWidth="1.7" />
    </>
  ),
  stop: (
    <>
      <path d="M5.2 1.5h5.6l3.7 3.7v5.6l-3.7 3.7H5.2l-3.7-3.7V5.2z" {...line} strokeWidth="1.6" />
      <path d="M8 4.6v4.2M8 10.4v1.2" stroke="currentColor" strokeWidth="1.7" />
    </>
  ),
  dot: <circle cx="8" cy="8" r="5.2" fill="currentColor" />,
  ring: <circle cx="8" cy="8" r="5.2" {...line} strokeWidth="1.6" />,
  aim: (
    <>
      <circle cx="8" cy="8" r="6.2" {...line} strokeWidth="1.6" />
      <circle cx="8" cy="8" r="2.6" fill="currentColor" />
    </>
  ),
  open: <path d="M5 3l5 5-5 5" {...line} strokeWidth="2" />,
};

/** As high as the text beside it. `big`: 22 px, for a list whose marks tell how far the person is. */
export function Mark({ name, big }: { name: MarkName; big?: boolean }) {
  return (
    <svg className={`inline flex-none align-[-.12em] ${big ? 'size-5.5' : 'size-[1em]'}`} viewBox="0 0 16 16" aria-hidden="true">
      {SHAPES[name]}
    </svg>
  );
}

/** The eel of ritueel. The eye is a hole: a circle that is wound the other way. */
export function Eel() {
  return (
    <svg className="size-6.5 text-mark" viewBox="0 0 32 32" aria-hidden="true" focusable="false">
      <path
        fill="currentColor"
        d="M12.52 20.35L16.33 20.31L22.49 19.99L24.45 19.88L25.83 19.59L27.06 19.08L28.19 18.31L29.12 17.27L29.74 16.02L30.02 14.71L30.02 13.18L29.61 11.60L29.16 10.41L28.63 9.29L27.99 8.21L27.27 7.20L26.46 6.25L25.57 5.37L24.61 4.58L23.58 3.87L22.49 3.26L21.36 2.74L20.18 2.32L18.97 2.01L17.74 1.81L16.50 1.71L15.25 1.72L14.01 1.84L12.78 2.07L11.58 2.40L10.41 2.84L9.29 3.37L8.21 4.01L7.20 4.73L6.25 5.54L5.37 6.43L4.58 7.39L3.87 8.42L3.26 9.51L2.74 10.64L2.33 11.82L2.05 13.03L1.87 14.27L1.81 15.50L1.87 16.74L2.03 17.96L2.31 19.16L2.69 20.32L3.18 21.44L3.76 22.51L4.43 23.51L5.18 24.45L6.02 25.31L6.92 26.09L7.88 26.77L8.89 27.37L9.95 27.87L11.04 28.27L12.16 28.57L13.29 28.76L14.42 28.86L15.55 28.85L16.67 28.74L17.76 28.53L18.82 28.22L19.84 27.83L20.82 27.35L21.74 26.79L22.59 26.15L23.38 25.45L24.09 24.69L23.74 24.28L22.90 24.84L22.04 25.31L21.16 25.70L20.25 26.01L19.33 26.24L18.40 26.38L17.47 26.45L16.55 26.43L15.64 26.34L14.75 26.17L13.89 25.93L13.06 25.62L12.27 25.24L11.52 24.80L10.81 24.30L10.16 23.75L9.56 23.15L9.02 22.51L8.53 21.83L8.11 21.12L7.76 20.38L7.47 19.62L7.24 18.85L7.08 18.06L6.99 17.27L6.96 16.47L7.00 15.69L7.10 14.91L7.26 14.14L7.48 13.40L7.75 12.67L8.07 11.96L8.45 11.28L8.89 10.64L9.39 10.04L9.93 9.49L10.52 8.99L11.15 8.54L11.82 8.14L12.52 7.81L13.25 7.54L14.00 7.33L14.76 7.19L15.53 7.11L16.31 7.11L17.08 7.17L17.85 7.29L18.60 7.49L19.33 7.75L20.04 8.07L20.72 8.45L21.36 8.89L21.96 9.39L22.51 9.93L23.01 10.52L23.46 11.15L23.86 11.82L24.19 12.52L24.46 13.23L24.68 13.99L24.63 14.28L24.38 14.29L23.99 14.33L22.37 14.33L16.33 14.01L15.57 13.97L12.52 13.97A3.19 3.19 0 0 0 12.52 20.35ZM12.75 15.66A.92 .92 0 0 1 12.75 17.5A.92 .92 0 0 1 12.75 15.66Z"
        fillRule="evenodd"
      />
    </svg>
  );
}
