// Small parts of the rows on the Publish page.
import type { ReactNode } from 'react';
import type { PublishFacts, Took } from '../../engine/publish';
import { useEngine, useOutfit } from '../../engine/context';
import type { LinkName } from '../../engine/types';
import { addressOf } from '../../lib/links';
import { Button, ErrorLine, FieldLabel, Input } from '../../ui/bits';
import { Mono, said, T } from '../../ui/T';

export const P = ({ children }: { children: ReactNode }) => <p className="mb-3 max-w-[60ch] wrap-anywhere">{said(children)}</p>;

/** What differs, or what a place has of a standby key, one line for each thing. */
export const Lines = ({ lines }: { lines?: string[] }) =>
  lines?.length ? (
    <ul className="mb-3 list-disc pl-[1.2em]">
      {lines.map((line, i) => (
        <li key={i} className="mb-[3px]">
          <T>{line}</T>
        </li>
      ))}
    </ul>
  ) : null;

/** A link to a page outside the app, with its address beside it as text. */
export function Out({ to, children }: { to: LinkName; children: string }) {
  const { Link } = useOutfit();
  return (
    <span className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
      <b>
        <Link to={to}>
          <T>{children}</T>
        </Link>
      </b>
      <span className="text-label text-dim wrap-anywhere">
        <Mono>{addressOf(to)}</Mono>
      </span>
    </span>
  );
}

/** Saves or copies something public. The line that says so stands with the buttons (Taken). */
export function Take({ facts: { id }, kind, children }: { facts: PublishFacts; kind: Took; children: string }) {
  const engine = useEngine();
  return (
    <Button small onClick={() => void engine.act({ do: 'publish-take', id, kind })}>
      {children}
    </Button>
  );
}

interface OneFieldProps {
  id: string;
  label: string;
  button: string;
  error?: string;
  placeholder?: string;
  onSend: (typed: string) => void;
}
/** A field with its button beside it. */
export const OneField = ({ id, label, button, error, placeholder, onSend }: OneFieldProps) => (
  <form
    noValidate
    className="mb-3 max-w-[520px]"
    onSubmit={(e) => {
      e.preventDefault();
      const field = e.currentTarget.elements.namedItem(id);
      if (!(field instanceof HTMLInputElement)) return;
      onSend(field.value.trim());
      field.focus();
    }}
  >
    <FieldLabel htmlFor={id}>{label}</FieldLabel>
    <div className="flex flex-wrap items-center gap-2.5">
      <div className="flex-[1_1_220px]">
        <Input id={id} error={error} placeholder={placeholder} autoCapitalize="off" />
      </div>
      <Button type="submit">{button}</Button>
    </div>
    {error && <ErrorLine id={`e-${id}`}>{error}</ErrorLine>}
  </form>
);
