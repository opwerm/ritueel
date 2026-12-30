// What one area of the app brings: the pages of its steps, the words of its steps with touches, its own pages, its lines of
// "Left to do", and its questions on "This is what you will have". Each area is a folder here, and areas/index.ts joins them.
import type { ComponentType } from 'react';
import type { Goal, Left, LeftKind, Now, Run, Step, StepKind, Want, Way } from '../engine/types';

export interface StepProps<K extends StepKind = StepKind> {
  step: Extract<Step, { kind: K }>;
  goal: Goal;
  now: Now;
  /** For a step with touches: its words, from the area that brings the run. */
  words?: RunWords;
  /** What a step with touches says when it is done, also for a step of another area. */
  doneOf: (step: TouchStep) => string;
}

export type TouchStep = Extract<Step, { kind: 'touch' }>;

/** The words of a step with touches. */
export interface RunWords {
  title: (step: TouchStep) => string;
  lead?: (step: TouchStep) => string;
  /** While a card is still missing: what comes when it is there. */
  next: (step: TouchStep) => string;
  /** The button that begins. */
  go: (step: TouchStep) => string;
  done: (step: TouchStep) => string;
  /** One more line when it is done. */
  after?: string | ((step: TouchStep) => string);
  /** A page of its own for the moment when every card is there, for a step that asks more than a PIN. */
  Ready?: ComponentType<{ step: TouchStep; now: Now; words: RunWords }>;
}

export interface Area {
  steps: { [K in StepKind]?: ComponentType<StepProps<K>> };
  runs: { [R in Run]?: RunWords };
  /** The pages of the area, by the first word of their address. `rest` is what stands behind it. */
  pages: Record<string, ComponentType<{ rest: string[] }>>;
  left: { [K in LeftKind]?: ComponentType<{ left: Extract<Left, { kind: K }> }> };
  /** `pair` are the two root cards that the program knows, which a certificate root can be put on. */
  choices: { [W in Way]?: ComponentType<{ want: Want; change: (want: Want) => void; pair?: string[] }> };
}

export const area = (parts: Partial<Area>): Area => ({ steps: {}, runs: {}, pages: {}, left: {}, choices: {}, ...parts });
