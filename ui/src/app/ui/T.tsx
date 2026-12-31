// Every string that a page draws goes through T. React writes it as text, never as HTML. A character that is not a letter, a
// digit or a common sign becomes a visible code such as U+202E, and the length has a cap.
//
// The rule is wider than the one of lib/safe.ts: a person's name can have letters outside ASCII, and the person must be able
// to type it as it is shown. What can turn, hide or join text (bidirectional marks, joiners, controls) is always shown as a
// code.
import { Children, type ReactNode } from 'react';
import { safeParts } from '../../lib/safe';

const LETTER = /^[\p{L}\p{N}]$/u;
const SIGNS = '“”‘’…·';
export const SENTENCE_CAP = 1200;

function allowed(codePoint: number): boolean {
  if (codePoint >= 0x20 && codePoint <= 0x7e) return true;
  const sign = String.fromCodePoint(codePoint);
  return SIGNS.includes(sign) || LETTER.test(sign);
}

/** The names of cards and keys, which must not break at their hyphen. */
const NAMES = /\b((?:root|day|cloud|file|sign)-[a-h])\b/;

export function T({ children, cap = SENTENCE_CAP }: { children: string | undefined; cap?: number }) {
  return (
    <>
      {safeParts(children, cap, allowed).map((part, i) =>
        part.escaped ? (
          <span key={i} className="mx-px rounded-[2px] border border-crit px-[3px] font-mono text-crit">
            {part.text}
          </span>
        ) : (
          part.text.split(NAMES).map((piece, j) =>
            j % 2 ? (
              <span key={`${i}.${j}`} className="whitespace-nowrap">
                {piece}
              </span>
            ) : (
              piece
            ),
          )
        ),
      )}
    </>
  );
}

/** The same rule as a plain string, for an attribute such as aria-label. */
export function plainText(text: string | undefined, cap = 240): string {
  return safeParts(text, cap, allowed)
    .map((part) => part.text)
    .join('');
}

/** Draws the strings among some children with T, and leaves the elements as they are. */
export function said(children: ReactNode): ReactNode {
  return Children.map(children, (child) => (typeof child === 'string' ? <T>{child}</T> : child));
}

/** The name of a card, a key or a file, in the face of data. */
export function Mono({ children }: { children: string | undefined }) {
  return (
    <span className="font-mono">
      <T cap={240}>{children}</T>
    </span>
  );
}
