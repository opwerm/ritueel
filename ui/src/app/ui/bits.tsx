// The small parts that every page is built from, drawn with MUI in the theme of theme.ts. Each one draws its strings with T,
// so a page cannot forget it. The larger parts, such as a list of keys or of facts, are in layout.tsx.
import { useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type Ref, type SelectHTMLAttributes } from 'react';
import Accordion from '@mui/material/Accordion';
import AccordionDetails from '@mui/material/AccordionDetails';
import AccordionSummary from '@mui/material/AccordionSummary';
import Alert, { type AlertColor } from '@mui/material/Alert';
import MuiButton from '@mui/material/Button';
import Checkbox from '@mui/material/Checkbox';
import FormControl from '@mui/material/FormControl';
import FormControlLabel from '@mui/material/FormControlLabel';
import FormHelperText from '@mui/material/FormHelperText';
import FormLabel from '@mui/material/FormLabel';
import InputBase from '@mui/material/InputBase';
import Link from '@mui/material/Link';
import Radio from '@mui/material/Radio';
import RadioGroup from '@mui/material/RadioGroup';
import Typography from '@mui/material/Typography';
import { useOutfit } from '../engine/context';
import type { LinkName } from '../engine/types';
import { Mark, type MarkName } from '../draw/marks';
import { addressOf, GUIDE_FILES, isOnline, type HelpCode } from '../lib/links';
import { BoxOff, BoxOn, RoundOff, RoundOn } from './choose';
import { Mono, plainText, said, T } from './T';

/** The heading of a page. There is one on each page, and the focus goes to it when the page changes. */
export const H1 = ({ children }: { children: ReactNode }) => (
  <Typography variant="h1" tabIndex={-1} className="mb-[.45em] max-w-[21ch] text-balance wrap-break-word outline-none">
    {said(children)}
  </Typography>
);
export const Lead = ({ children }: { children: ReactNode }) => (
  <Typography variant="lead" component="p" className="mb-[1em] max-w-[56ch]">
    {said(children)}
  </Typography>
);
/** `say`: it is also read out when it appears, like a note. */
export const Quiet = ({ say, children }: { say?: boolean; children: ReactNode }) => (
  <Typography variant="quiet" component="p" className="mb-[1em] max-w-[60ch]" data-say={say ? '' : undefined}>
    {said(children)}
  </Typography>
);

type Tone = 'plain' | 'main' | 'danger';
interface ButtonProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'children' | 'className' | 'color'> {
  tone?: Tone;
  small?: boolean;
  ref?: Ref<HTMLButtonElement>;
  children: ReactNode;
}

const looks = (tone: Tone, small: boolean) =>
  ({ variant: tone === 'plain' ? 'outlined' : 'contained', color: tone === 'danger' ? 'error' : 'primary', size: small ? 'small' : 'medium' }) as const;

// The words stand in one element: a button of MUI is a flex box, and would lay out each piece of a sentence by itself.
export function Button({ tone = 'plain', small = false, type = 'button', children, ...rest }: ButtonProps) {
  return (
    <MuiButton type={type} {...looks(tone, small)} {...rest}>
      <span>{said(children)}</span>
    </MuiButton>
  );
}

/** A link inside the app that looks like a button. */
export const GoTo = ({ to, tone = 'plain', small = false, children }: { to: string; tone?: Tone; small?: boolean; children: ReactNode }) => (
  <MuiButton href={to} {...looks(tone, small)}>
    <span>{said(children)}</span>
  </MuiButton>
);

/** A link inside the app that stands in a sentence. */
export const TextLink = ({ to, children }: { to: string; children: ReactNode }) => <Link href={to}>{said(children)}</Link>;

const STICKS = 'stick:sticky stick:bottom-[var(--bar,0px)] stick:z-2 stick:mt-3.5 stick:max-w-[1100px] stick:border-t stick:border-line stick:bg-bg stick:py-3';

/** A question at the foot of a long page: it stays in sight, as [Actions] with `stick` do. */
export const Stuck = ({ children }: { children: ReactNode }) => <div className={STICKS}>{children}</div>;

/**
 * The buttons of a page stand in one place on every page: at its foot, in one row that starts at the left edge of the text, the
 * main one first. `stick`: on a desktop they stay in sight at the foot of a long page. `close`: right under a field, where they
 * belong to the field. The walks hold every other row to the left edge of the heading (scripts/cdp.mjs, by `data-row`).
 */
export const Actions = ({ stick, close, children }: { stick?: boolean; close?: boolean; children: ReactNode }) => (
  <div data-row={close ? undefined : ''} className={`flex flex-wrap gap-3 ${close ? '' : 'mt-6.5'} ${stick ? STICKS : ''}`}>
    {children}
  </div>
);

const NOTE: Record<'warn' | 'stop' | 'ok', [AlertColor, MarkName]> = { warn: ['warning', 'warn'], stop: ['error', 'stop'], ok: ['success', 'tick'] };

/**
 * A note is also read out when the page changes (data-say, see lib/focus.ts), so it is no "alert" of its own: that would say
 * it twice. `under`: below something else, with the space above it. `apart`: with space above and below.
 */
export function Note({ kind = 'warn', under, apart, children }: { kind?: 'warn' | 'stop' | 'ok'; under?: boolean; apart?: boolean; children: ReactNode }) {
  const [severity, mark] = NOTE[kind];
  return (
    <Alert severity={severity} icon={<Mark name={mark} />} role="note" data-say="" className={under ? 'mt-4' : apart ? 'mt-4 mb-[1em]' : 'mb-[1em]'}>
      {said(children)}
    </Alert>
  );
}

export const DoneLine = ({ children }: { children: ReactNode }) => (
  <p className="mb-[1em] flex items-baseline gap-2 font-semibold text-ok" data-say="">
    <Mark name="tick" />
    <span>{said(children)}</span>
  </p>
);

/** What is not part of the app yet. It has a dashed line, everywhere. */
export const Dashed = ({ children }: { children: ReactNode }) => (
  <p className="mt-4.5 max-w-[60ch] border-2 border-dashed border-gold px-3 py-[9px] font-mono text-label leading-[1.45] font-medium" data-say="">
    {said(children)}
  </p>
);
const SIGN = 'ml-2 inline-block rounded-[3px] border-[1.5px] px-[7px] py-1 align-[.12em] font-mono text-tiny leading-none font-semibold tracking-[.04em]';
export const Later = () => <span className={`${SIGN} border-dashed border-gold whitespace-nowrap text-dim`}>Later</span>;
/** A short word beside a name, such as "Plugged in". */
export const Badge = ({ children }: { children: string }) => (
  <span className={`${SIGN} border-ok text-ok`}>
    <T>{children}</T>
  </span>
);

/* ---- fields ---- */

export interface FieldProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'id' | 'name' | 'className'> {
  /** The id of the field, and its name in the form. */
  id: string;
  label: ReactNode;
  hint?: ReactNode;
  error?: string;
  mono?: boolean;
}

export function ErrorLine({ id, under, children }: { id: string; under?: boolean; children: string }) {
  return (
    <FormHelperText id={id} error className={under ? 'ml-7.5' : undefined}>
      <Mark name="warn" />
      <span>
        <T>{children}</T>
      </span>
    </FormHelperText>
  );
}

/** A quiet line under a field or a list. */
export const Hint = ({ id, children }: { id?: string; children: ReactNode }) => <FormHelperText id={id}>{said(children)}</FormHelperText>;

/** The label of a field. `light`: it is a sentence, and not a name. */
export const FieldLabel = ({ htmlFor, light, children }: { htmlFor: string; light?: boolean; children: ReactNode }) => (
  <FormLabel htmlFor={htmlFor} className={`mb-1.5 block ${light ? 'font-normal' : ''}`}>
    {said(children)}
  </FormLabel>
);

/** The input alone, with its FieldLabel above it, for a form that puts a button beside it. It takes the whole width. */
export function Input({ id, type = 'text', error, mono, hinted, ...rest }: Omit<FieldProps, 'label' | 'hint'> & { hinted?: boolean }) {
  const told = error ? `e-${id}` : hinted ? `h-${id}` : undefined;
  return (
    <InputBase
      id={id}
      name={id}
      type={type}
      autoComplete="off"
      error={!!error}
      aria-describedby={told}
      slotProps={{ input: { spellCheck: false, className: mono ? 'font-mono tracking-[.14em]' : undefined, ...rest } }}
    />
  );
}

/** A list to choose one from, as the browser draws it, in the frame of an input. */
export const Select = (props: Omit<SelectHTMLAttributes<HTMLSelectElement>, 'className'>) => (
  <select
    className="min-h-12 w-full rounded-[4px] border-[1.5px] border-rule bg-paper px-3 py-2 aria-[invalid=true]:border-[2.5px] aria-[invalid=true]:border-crit"
    {...props}
  />
);

/** The space under a field is 20 px. A place with less room sets --field-gap. */
export function Field({ id, label, hint, error, ...rest }: FieldProps) {
  return (
    <FormControl error={!!error} className="mb-[var(--field-gap,20px)] max-w-[440px]">
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Input id={id} error={error} hinted={!!hint} {...rest} />
      {hint && !error && <Hint id={`h-${id}`}>{hint}</Hint>}
      {error && <ErrorLine id={`e-${id}`}>{error}</ErrorLine>}
    </FormControl>
  );
}

/** The second, quiet line of a choice. */
const More = ({ children }: { children: ReactNode }) => <span className="block text-small text-dim">{said(children)}</span>;

export interface RadioProps<V extends string> {
  name: string;
  legend: string;
  value: V;
  options: { value: V; label: ReactNode; more?: ReactNode }[];
  onPick: (value: V) => void;
  /** All in one line. */
  inline?: boolean;
  children?: ReactNode;
}

export function Radios<V extends string>({ name, legend, value, options, onPick, inline, children }: RadioProps<V>) {
  return (
    <FormControl className="mb-4.5">
      <FormLabel component="div" id={`l-${name}`} className="mb-1">
        <T>{legend}</T>
      </FormLabel>
      <RadioGroup row={inline} name={name} aria-labelledby={`l-${name}`} value={value} onChange={(_, picked) => onPick(picked as V)}>
        {options.map((o) => (
          <FormControlLabel
            key={o.value}
            value={o.value}
            disableTypography
            className={`gap-2.5 ${o.more ? 'items-start py-1.5' : 'min-h-10'} ${inline ? 'mr-4.5' : ''}`}
            control={<Radio icon={<RoundOff />} checkedIcon={<RoundOn />} className={o.more ? 'mt-[3px]' : undefined} />}
            label={
              <span>
                {said(o.label)}
                {o.more && <More>{o.more}</More>}
              </span>
            }
          />
        ))}
        {children}
      </RadioGroup>
    </FormControl>
  );
}

/**
 * The space under a tick is 16 px. A place with less room sets --check-gap. `big`: the tick is the answer of the page. It has
 * a larger box, and no space of its own around it. `name`: the tick is a field of a form, and can have an error.
 */
interface CheckProps {
  checked: boolean;
  onChange: (on: boolean) => void;
  more?: ReactNode;
  big?: boolean;
  name?: string;
  error?: string;
  children: ReactNode;
}
export function Check({ checked, onChange, more, big, name, error, children }: CheckProps) {
  const told = error && name ? { 'aria-invalid': true, 'aria-describedby': `e-${name}` } : undefined;
  return (
    <>
      <FormControlLabel
        disableTypography
        className={`flex max-w-[56ch] items-start gap-3 ${big ? '' : 'mb-[var(--check-gap,16px)]'}`}
        control={
          <Checkbox
            name={name}
            icon={<BoxOff />}
            checkedIcon={<BoxOn />}
            checked={checked}
            onChange={(_, on) => onChange(on)}
            className={big ? 'mt-0.5 size-6' : 'mt-[3px]'}
            slotProps={{ input: told }}
          />
        }
        label={
          <span>
            {said(children)}
            {more && <More>{more}</More>}
          </span>
        }
      />
      {error && name && (
        <ErrorLine id={`e-${name}`} under>
          {error}
        </ErrorLine>
      )}
    </>
  );
}

/** A tick without words beside it, for the first column of a row. `label` says what it is for. */
export const Tick = ({ checked, onChange, label }: { checked: boolean; onChange: (on: boolean) => void; label: string }) => (
  <Checkbox icon={<BoxOff />} checkedIcon={<BoxOn />} checked={checked} onChange={(_, on) => onChange(on)} className="size-6" slotProps={{ input: { 'aria-label': plainText(label) } }} />
);

/* ---- rows that open: one is open at a time ---- */

export interface OpenRow {
  id: string;
  title: ReactNode;
  /** A small line below the title: what the row is for. */
  purpose?: string;
  /** The short state at the right, such as "sent". */
  state?: ReactNode;
  tone?: 'ok' | 'due';
  /** What stands before the row, outside of what opens it: a Tick, or a mark. */
  tick?: ReactNode;
  body: ReactNode;
}
const STATE = { ok: 'font-semibold text-ok', due: 'font-semibold', plain: 'text-dim' };

interface OpenRowsProps {
  rows: OpenRow[];
  /** The page knows which row is open, and changes it. Without `onOpen` the rows know it themselves. */
  open?: string;
  onOpen?: (id: string | undefined) => void;
  /** A row is open to its full height, and the one that was open before is closed. */
  onOpened?: (id: string) => void;
  /** With a column for the ticks. */
  ticks?: boolean;
}

export function OpenRows({ rows, open: given, onOpen, onOpened, ticks }: OpenRowsProps) {
  const [mine, setMine] = useState(given);
  const [open, change] = onOpen ? [given, onOpen] : [mine, setMine];
  return (
    <div className="mt-4.5 max-w-[720px] border-t border-line">
      {rows.map(({ id, title, purpose, state, tone, tick, body }) => {
        const name = <b className="text-big underline decoration-1 underline-offset-4 wrap-anywhere">{said(title)}</b>;
        const row = (
          <Accordion
            key={id}
            expanded={open === id}
            onChange={(_, opens) => change(opens ? id : undefined)}
            className={ticks ? 'border-b-0' : undefined}
            slotProps={{ transition: { onEntered: () => onOpened?.(id), onExited: () => open !== undefined && open !== id && onOpened?.(open) } }}
          >
            <AccordionSummary id={`row-${id}`} aria-controls={`body-${id}`}>
              <span className="flex-[1_1_220px]">
                {name}
                {purpose && <span className="block text-small text-dim">{said(purpose)}</span>}
              </span>
              {state && <span className={`text-small ${STATE[tone ?? 'plain']}`}>{said(state)}</span>}
            </AccordionSummary>
            <AccordionDetails className={ticks ? 'pt-1' : undefined}>{body}</AccordionDetails>
          </Accordion>
        );
        if (!ticks) return row;
        return (
          <div key={id} className="grid grid-cols-[40px_minmax(0,1fr)] items-start border-b border-line">
            <span className="grid min-h-13 place-items-center text-ok">{tick}</span>
            {row}
          </div>
        );
      })}
    </div>
  );
}

/* ---- links to the site ---- */

/** The address stands as text in the link, for a computer without a network. */
export function OutLink({ to }: { to: LinkName }) {
  const { Link: Out } = useOutfit();
  return (
    <Out to={to}>
      <T>{addressOf(to)}</T>
    </Out>
  );
}

const FootLine = ({ children }: { children: ReactNode }) => (
  <Typography variant="quiet" component="p" className="mt-3.5 max-w-[60ch] wrap-anywhere">
    {children}
  </Typography>
);

/** Nothing at all when the site has no page for this guide. */
export const GuideLine = ({ to }: { to: LinkName }) =>
  isOnline(to) && (
    <FootLine>
      The guide for this: <OutLink to={to} />
    </FootLine>
  );

/** A plan names its guide also when the site has no page for it: then by the file, without a link. */
export const PlanGuide = ({ to }: { to: LinkName }) => {
  const title = to.page === 'guide' && !isOnline(to) ? GUIDE_FILES[to.slug] : undefined;
  if (!title || to.page !== 'guide') return <GuideLine to={to} />;
  return (
    <FootLine>
      <T>{`The guide for this: “${title}” in the files of ritueel, docs/guides/${to.slug}.md.`}</T>
    </FootLine>
  );
};

export const HelpLine =({ code }: { code: HelpCode }) => (
  <FootLine>
    Help code{' '}
    <b>
      <Mono>{code}</Mono>
    </b>
    : <OutLink to={{ page: 'help', code }} />
  </FootLine>
);
