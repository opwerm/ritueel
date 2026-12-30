// What one area brings to the made-up engine. Each area has one file in parts/, and parts/index.ts joins them.
import type { Act, Ask, KeyGroup, Left, Now, PinWanted, Preview, Problem, StepKind, Want, Way } from '../engine/types';
import type { MadeGoal, MadeStep, World } from './world';

/** What a part can do with the engine. */
export interface Machine {
  readonly world: World;
  /** The step of now, while the steps are open. */
  current(): MadeStep | undefined;
  /** Puts the step of now in another state, and tells the screens. */
  show(now: Now): void;
  /** Tells the screens that the world changed. */
  changed(): void;
  /**
   * Whether what ritueel keeps is open. An act that starts a goal, or shows what is kept, does nothing while it is false. Its
   * page asks for the passphrase first: a Question with { kind: 'open', then: the act }.
   */
  isOpen(): boolean;
  /** The PIN question of a known card. */
  pinOf(card: string): PinWanted[];
  /** Tries typed PINs on their cards. A wrong form spends no try, and an empty list means that all are right. */
  tryPins(pins: PinWanted[], fields: Record<string, string>): Problem[];
  start(goal: MadeGoal): void;
  /** The next step, or the end of the goal. */
  next(): void;
  /** The step is finished: shows that for a moment, and goes on by itself. */
  finishStep(milliseconds: number, now?: Partial<Now>): void;
  /** ritueel works by itself for a moment. */
  later(milliseconds: number, then: () => void): void;
}

type ActOf<D extends Act['do']> = Extract<Act, { do: D }>;
type AskOf<K extends Ask['kind']> = Extract<Ask, { kind: K }>;

export interface TryPart {
  /** The first state of a step. Without one, the step shows a form that asks nothing. */
  enter?: { [K in StepKind]?: (machine: Machine, made: MadeStep) => Now };
  acts?: { [D in Act['do']]?: (machine: Machine, act: ActOf<D>) => void };
  /** The answers to the questions that only this area asks. */
  answers?: { [K in Ask['kind']]?: (machine: Machine, ask: AskOf<K>, fields: Record<string, string>) => Problem[] };
  /** The first goal of a way: its result, its plan, and its steps. */
  makes?: { [W in Way]?: { preview: (world: World, want: Want) => Preview; goal: (world: World, want: Want) => MadeGoal } };
  /** The keys of this area on "Your keys". */
  groups?: (world: World) => KeyGroup[];
  /** What a card holds of this area, one line for each key, on "Your cards". */
  holds?: (world: World, card: string) => string[];
  left?: (world: World) => Left[];
  /** Places to jump to, in the controls of the strip. */
  jumps?: { id: string; title: string; set: (machine: Machine) => void }[];
}
