// The look of the app: its colours, type, spacing, corners and focus ring, by day and at night. MUI writes them as variables
// (--mui-...), and look.css hands the same variables to Tailwind, so there is one place for each value.
//
// public/scheme.js sets data-light or data-dark before the first paint. No font is fetched: each stack names faces that many
// systems have. The smallest text is 0.75rem (12 px).
import type { CSSProperties } from 'react';
import { createTheme, type CSSObject } from '@mui/material/styles';

/** The drawn computer, the drawn cards and their labels. */
interface ArtColours {
  machine: string;
  metal: string;
  metalEdge: string;
  brass: string;
  brassEdge: string;
  sticker: string;
  stickerInk: string;
  blue: string;
  gold: string;
  rose: string;
  teal: string;
  slate: string;
  olive: string;
  plum: string;
}
/** A round or a square box to choose with: its line and its ground, while it is not chosen. */
interface ControlColours {
  line: string;
  ground: string;
}
interface OwnColours {
  sunk: string;
  rule: string;
  mark: string;
  art: ArtColours;
  control: ControlColours;
}
interface OwnTokens {
  face: { serif: string; mono: string };
  textSize: { tiny: string; label: string; small: string; body: string; big: string; lead: string };
  ring: { width: string; offset: string; radius: string };
}

declare module '@mui/material/styles' {
  interface Palette extends OwnColours {}
  interface PaletteOptions extends Partial<OwnColours> {}
  interface Theme extends OwnTokens {}
  interface ThemeOptions extends Partial<OwnTokens> {}
  interface TypographyVariants {
    lead: CSSObject;
    quiet: CSSObject;
  }
  interface TypographyVariantsOptions {
    lead?: CSSObject;
    quiet?: CSSObject;
  }
}
declare module '@mui/material/Typography' {
  interface TypographyPropsVariantOverrides {
    lead: true;
    quiet: true;
  }
}

const SERIF = 'var(--mui-face-serif)';
const INK = 'var(--mui-palette-text-primary)';
const GROUND = 'var(--mui-palette-background-default)';
const PAPER = 'var(--mui-palette-background-paper)';
const SUNK = 'var(--mui-palette-sunk)';
const RULE = 'var(--mui-palette-rule)';
const CRIT = 'var(--mui-palette-error-main)';

/** The steps of the width. look.css names the same numbers for Tailwind, and rules.test.ts compares them. */
export const WIDTHS = { sm: 641, md: 901, lg: 981 };

const textSize = { tiny: '0.75rem', label: '0.8125rem', small: '0.9375rem', body: '1.0625rem', big: '1.125rem', lead: '1.1875rem' };
/** Text of a page: 16 px on a phone, 17 px elsewhere. */
const body: CSSProperties = { fontSize: '1rem', lineHeight: 1.55, [`@media (min-width:${WIDTHS.sm}px)`]: { fontSize: textSize.body } };

/** A round or a square box to choose with. The field itself is invisible, so the ring is drawn around its box. */
const control: CSSObject = {
  flex: 'none',
  width: 20,
  height: 20,
  padding: 0,
  borderRadius: 'var(--mui-ring-radius)',
  color: INK,
  '& svg': { width: '100%', height: '100%' },
  '&:has(input:focus-visible)': { outline: 'var(--mui-ring-width) solid var(--mui-palette-primary-main)', outlineOffset: 'var(--mui-ring-offset)' },
};

export const theme = createTheme({
  cssVariables: { colorSchemeSelector: 'data' },
  colorSchemes: {
    light: {
      palette: {
        primary: { main: '#23476a', contrastText: '#fbf8ef' },
        error: { main: '#9a2b22' },
        warning: { main: '#8a4f08' },
        success: { main: '#2c6b3e' },
        background: { default: '#f3eee2', paper: '#faf7ef' },
        text: { primary: '#1f1c17', secondary: '#5a523f' },
        divider: '#cfc4a8',
        sunk: '#ebe4d3',
        rule: '#3a352b',
        mark: '#0a7050',
        control: { line: '#767676', ground: '#ffffff' },
        art: {
          machine: '#2b2822',
          metal: '#bdb6a4',
          metalEdge: '#7d7767',
          brass: '#ecd591',
          brassEdge: '#8f7430',
          sticker: '#fbf8ef',
          stickerInk: '#1f1c17',
          blue: '#2a5a8c',
          gold: '#cfa033',
          rose: '#a8486f',
          teal: '#1f7a78',
          slate: '#55525c',
          olive: '#5f6b2f',
          plum: '#6d4a85',
        },
      },
    },
    dark: {
      palette: {
        primary: { main: '#8db3d8', contrastText: '#10151a' },
        error: { main: '#ec8a7a' },
        warning: { main: '#dba654' },
        success: { main: '#7fcf96' },
        background: { default: '#151410', paper: '#1d1b16' },
        text: { primary: '#eae4d4', secondary: '#b0a78f' },
        divider: '#4a4537',
        sunk: '#0f0e0b',
        rule: '#c9c0a8',
        mark: '#4fcb97',
        control: { line: '#858585', ground: '#3b3b3b' },
        art: {
          machine: '#5d584c',
          metal: '#948d7b',
          metalEdge: '#5b5648',
          brass: '#ecd591',
          brassEdge: '#8f7430',
          sticker: '#fbf8ef',
          stickerInk: '#1f1c17',
          blue: '#3f76ad',
          gold: '#d6aa3f',
          rose: '#b9587f',
          teal: '#2a8f8c',
          slate: '#6d6a75',
          olive: '#7e8b45',
          plum: '#9270ae',
        },
      },
    },
  },
  face: {
    serif: "'IBM Plex Serif', 'Source Serif 4', Charter, 'Iowan Old Style', 'Palatino Linotype', Georgia, serif",
    mono: "'IBM Plex Mono', ui-monospace, 'SF Mono', Menlo, Consolas, 'DejaVu Sans Mono', monospace",
  },
  textSize,
  ring: { width: '3px', offset: '3px', radius: '4px' },
  spacing: 4,
  shape: { borderRadius: 4 },
  breakpoints: { values: { xs: 0, ...WIDTHS, xl: 1536 } },
  // Nothing of MUI moves. What moves in the app is a drawing (draw/draw.css), and it stands still for who asks for that.
  motion: { reducedMotion: 'always' },
  typography: {
    fontFamily: SERIF,
    // --h1 is the size inside the steps of a goal (screens/StepFrame.tsx).
    h1: { fontWeight: 500, fontSize: 'var(--h1, clamp(2rem, 1.3rem + 2.5vw, 3.2rem))', lineHeight: 1.08, letterSpacing: '-0.018em' },
    h2: { fontWeight: 600, fontSize: textSize.lead, lineHeight: 1.3, letterSpacing: 0 },
    body1: { ...body, letterSpacing: 0 },
    lead: { fontFamily: SERIF, fontSize: textSize.lead, lineHeight: 1.5 },
    quiet: { fontFamily: SERIF, fontSize: textSize.small, lineHeight: 1.55, color: 'var(--mui-palette-text-secondary)' },
    caption: { fontSize: textSize.small, lineHeight: 1.55, letterSpacing: 0 },
    button: { fontWeight: 600, fontSize: 'inherit', lineHeight: 'inherit', letterSpacing: 0, textTransform: 'none' },
  },
  components: {
    MuiCssBaseline: { styleOverrides: { body: { fontVariantNumeric: 'lining-nums' } } },
    MuiButtonBase: { defaultProps: { disableRipple: true } },
    MuiButton: {
      defaultProps: { disableElevation: true },
      styleOverrides: {
        root: {
          minWidth: 0,
          minHeight: 48,
          padding: '0 22px',
          border: `1.5px solid ${RULE}`,
          verticalAlign: 'baseline',
          color: INK,
          '&:hover': { backgroundColor: SUNK },
          variants: [
            {
              props: { variant: 'contained' },
              style: {
                backgroundColor: INK,
                borderColor: INK,
                color: GROUND,
                '&:hover': { backgroundColor: 'var(--mui-palette-primary-main)', borderColor: 'var(--mui-palette-primary-main)', color: 'var(--mui-palette-primary-contrastText)' },
              },
            },
            {
              props: { variant: 'contained', color: 'error' },
              style: { backgroundColor: CRIT, borderColor: CRIT, '&:hover': { backgroundColor: CRIT, borderColor: CRIT, color: GROUND, filter: 'brightness(.9)' } },
            },
            { props: { size: 'small' }, style: { minHeight: 44, padding: '0 14px', fontSize: textSize.small } },
          ],
        },
      },
    },
    MuiLink: {
      defaultProps: { color: 'inherit' },
      styleOverrides: { root: { textDecorationColor: 'currentcolor', textDecorationThickness: 1, textUnderlineOffset: 3 } },
    },
    MuiAlert: {
      styleOverrides: {
        root: {
          alignItems: 'baseline',
          gap: 10,
          maxWidth: '58ch',
          padding: '11px 14px',
          borderRadius: 0,
          borderLeft: '5px solid',
          backgroundColor: PAPER,
          ...body,
          variants: (['warning', 'error', 'success'] as const).map((severity) => ({
            props: { severity },
            style: { color: INK, borderLeftColor: `var(--mui-palette-${severity}-main)`, '& .MuiAlert-icon': { color: `var(--mui-palette-${severity}-main)` } },
          })),
        },
        icon: { margin: 0, padding: 0, fontSize: 'inherit', opacity: 1 },
        message: { padding: 0, overflow: 'visible' },
      },
    },
    MuiFormControl: { styleOverrides: { root: { display: 'flex' } } },
    MuiFormLabel: { styleOverrides: { root: { color: INK, fontWeight: 600, lineHeight: 1.55, '&.Mui-focused, &.Mui-error': { color: INK } } } },
    MuiInputBase: {
      defaultProps: { fullWidth: true, disableInjectingGlobalStyles: true },
      styleOverrides: {
        root: { lineHeight: 1.55 },
        // The line stands on the field itself, so the ring of look.css goes around it.
        input: {
          boxSizing: 'border-box',
          height: 'auto',
          minHeight: 48,
          padding: '8px 12px',
          border: `1.5px solid ${RULE}`,
          borderRadius: 'var(--mui-shape-borderRadius)',
          backgroundColor: PAPER,
          '&[aria-invalid="true"]': { borderColor: CRIT, borderWidth: 2.5 },
        },
      },
    },
    MuiFormHelperText: {
      styleOverrides: { root: { margin: '6px 0 0', '&.Mui-error': { display: 'flex', gap: 7, alignItems: 'baseline', fontWeight: 600 } } },
    },
    MuiFormControlLabel: { styleOverrides: { root: { marginLeft: 0, marginRight: 0 } } },
    MuiRadio: { defaultProps: { disableRipple: true }, styleOverrides: { root: { ...control, '&.Mui-checked': { color: INK } } } },
    MuiCheckbox: { defaultProps: { disableRipple: true }, styleOverrides: { root: { ...control, '&.Mui-checked': { color: INK } } } },
    // Rows that open, one under the other.
    MuiAccordion: {
      defaultProps: { disableGutters: true, elevation: 0, square: true },
      styleOverrides: { root: { borderBottom: '1px solid var(--mui-palette-divider)', backgroundColor: 'transparent', color: 'inherit', '&::before': { display: 'none' } } },
    },
    MuiAccordionSummary: {
      styleOverrides: {
        root: { minHeight: 0, padding: '13px 10px', '&:hover': { backgroundColor: SUNK }, '&.Mui-focusVisible': { backgroundColor: 'transparent' } },
        content: { flexWrap: 'wrap', alignItems: 'baseline', gap: '4px 16px', margin: 0 },
      },
    },
    MuiAccordionDetails: { styleOverrides: { root: { padding: '2px 10px 18px' } } },
  },
});
