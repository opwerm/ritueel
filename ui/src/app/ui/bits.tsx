// The small parts that every page is built from. Each one draws its strings with T, so a page cannot forget it.
import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode } from 'react';
import { useOutfit } from '../engine/context';
import type { LinkName } from '../engine/types';
import { Mark, type MarkName } from '../draw/marks';
import { addressOf } from '../lib/links';
import { said, T } from './T';

/** The heading of a page. There is one on each page, and the focus goes to it when the page changes. */
export const H1 = ({ children }: { children: ReactNode }) => <h1 tabIndex={-1}>{said(children)}</h1>;
export const Lead = ({ children }: { children: ReactNode }) => <p className="lead">{said(children)}</p>;
export const Quiet = ({ children }: { children: ReactNode }) => <p className="quiet">{said(children)}</p>;

type Tone = 'plain' | 'main' | 'danger';
interface ButtonProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'children' | 'className'> {
  tone?: Tone;
  small?: boolean;
  children: ReactNode;
}

const btnClass = (tone: Tone, small: boolean) => ['btn', tone === 'main' && 'pri', tone === 'danger' && 'danger', small && 'sm'].filter(Boolean).join(' ');

export function Button({ tone = 'plain', small = false, type = 'button', children, ...rest }: ButtonProps) {
  return (
    <button type={type} className={btnClass(tone, small)} {...rest}>
      {said(children)}
    </button>
  );
}

/** A link inside the app that looks like a button. */
export const GoTo = ({ to, tone = 'plain', small = false, children }: { to: string; tone?: Tone; small?: boolean; children: ReactNode }) => (
  <a className={btnClass(tone, small)} href={to}>
    {said(children)}
  </a>
);

/** `stick`: on a desktop the buttons stay in sight at the foot of a long page. `close`: right under a field. */
export const Actions = ({ stick, close, children }: { stick?: boolean; close?: boolean; children: ReactNode }) => (
  <div className={`actions${stick ? ' stick' : ''}${close ? ' close' : ''}`}>{children}</div>
);

const NOTE: Record<'warn' | 'stop' | 'ok', [string, MarkName]> = { warn: ['note', 'warn'], stop: ['note stopnote', 'stop'], ok: ['note oknote', 'tick'] };

/** A note is also read out when the page changes (data-say, see lib/focus.ts). */
export function Note({ kind = 'warn', children }: { kind?: 'warn' | 'stop' | 'ok'; children: ReactNode }) {
  const [look, mark] = NOTE[kind];
  return (
    <p className={look} data-say="">
      <Mark name={mark} />
      <span>{said(children)}</span>
    </p>
  );
}

export const DoneLine = ({ children }: { children: ReactNode }) => (
  <p className="doneline" data-say="">
    <Mark name="tick" />
    <span>{said(children)}</span>
  </p>
);

/** What is not part of the app yet. */
export const Dashed = ({ children }: { children: ReactNode }) => (
  <p className="dashed" data-say="">
    {said(children)}
  </p>
);
export const Later = () => <span className="later">Later</span>;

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
    <p className={under ? 'err under' : 'err'} id={id}>
      <Mark name="warn" />
      <span>
        <T>{children}</T>
      </span>
    </p>
  );
}

/** The input alone, for a form that puts a button beside it. */
export function Input({ id, error, mono, hinted, ...rest }: Omit<FieldProps, 'label' | 'hint'> & { hinted?: boolean }) {
  const told = error ? `e-${id}` : hinted ? `h-${id}` : undefined;
  return (
    <input
      className={mono ? 'input mono' : 'input'}
      id={id}
      name={id}
      type="text"
      autoComplete="off"
      spellCheck={false}
      aria-invalid={error ? true : undefined}
      aria-describedby={told}
      {...rest}
    />
  );
}

export function Field({ id, label, hint, error, ...rest }: FieldProps) {
  return (
    <div className="field">
      <label htmlFor={id}>{said(label)}</label>
      <Input id={id} error={error} hinted={!!hint} {...rest} />
      {hint && !error && (
        <p className="hint" id={`h-${id}`}>
          {said(hint)}
        </p>
      )}
      {error && <ErrorLine id={`e-${id}`}>{error}</ErrorLine>}
    </div>
  );
}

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
    <fieldset className={inline ? 'inl' : undefined}>
      <legend>
        <T>{legend}</T>
      </legend>
      {options.map((o) => (
        <label key={o.value} className={o.more ? 'radio tall' : 'radio'}>
          <input type="radio" name={name} value={o.value} checked={o.value === value} onChange={() => onPick(o.value)} />
          <span>
            {said(o.label)}
            {o.more && <span className="sub2">{said(o.more)}</span>}
          </span>
        </label>
      ))}
      {children}
    </fieldset>
  );
}

export function Check({ checked, onChange, more, children }: { checked: boolean; onChange: (on: boolean) => void; more?: ReactNode; children: ReactNode }) {
  return (
    <label className="check light">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        {said(children)}
        {more && <span className="sub2">{said(more)}</span>}
      </span>
    </label>
  );
}

/* ---- links to the site ---- */

/** The address stands as text in the link, for a computer without a network. */
export function OutLink({ to }: { to: LinkName }) {
  const { Link } = useOutfit();
  return (
    <Link to={to}>
      <T>{addressOf(to)}</T>
    </Link>
  );
}

export const GuideLine = ({ to }: { to: LinkName }) => (
  <p className="guide">
    The guide for this: <OutLink to={to} />
  </p>
);

export const HelpLine = ({ code }: { code: string }) => (
  <p className="helpcode">
    Help code <b className="mono">{code}</b>: <OutLink to={{ page: 'help', code }} />
  </p>
);
