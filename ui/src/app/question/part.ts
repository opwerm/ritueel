// What an area brings to the questions: the form of a question that only this area asks. Each area has one file in parts/.
import type { ReactNode } from 'react';
import type { Ask, Problem } from '../engine/types';
import type { FieldProps } from '../ui/bits';

/** The parts of a form that every question has. */
export interface Tools {
  /** A field for a PIN or a passphrase, with its error. */
  secret: (id: string, label: ReactNode, more?: Partial<FieldProps>) => ReactNode;
  errorOf: (field: string) => string | undefined;
  /** "Show what I type". */
  showBox: ReactNode;
  /** The button that answers. Red for a question that ends a key. */
  button: (tone?: 'main' | 'danger') => ReactNode;
  /** The other buttons of the page. */
  others: ReactNode;
}

export interface QuestionPart<A extends Ask = Ask> {
  form: (ask: A, tools: Tools) => ReactNode;
  /** What is wrong with an answer, in words. */
  problem: (ask: A, problem: Problem) => string;
}

export type QuestionParts = { [K in Ask['kind']]?: QuestionPart<Extract<Ask, { kind: K }>> };
