// The lists of the program (internal/guide), as tools/guidegen writes them to src/guide/lists.json. An engine reads them, a
// screen does not: what a screen needs of them is in the View and in the Preview.
import { fromJson, type JsonValue } from '@bufbuild/protobuf';
import { CatalogueSchema, type Catalogue, type Goal, type ResultLine, type Step, type StepText } from '../../gen/ritueel/local/v1alpha1/guide_service_pb';
import json from '../../guide/lists.json';

export type { Goal as ListGoal, ResultLine, Step as ListStep, StepText };

let read: Catalogue | undefined;
export const catalogue = (): Catalogue => (read ??= fromJson(CatalogueSchema, json as unknown as JsonValue));

/** The answers of a person, in the words of internal/guide. */
export interface Answers {
  goal: string;
  key: 'gpg' | 'root' | 'software';
  place?: 'cards' | 'cloud' | 'file';
  newPlace?: 'cards' | 'cloud' | 'file';
  below?: 'cards' | 'cloud' | 'file';
  request?: string;
  oldKey?: boolean;
  dailyCards?: number;
  test?: boolean;
  /** The slot of the lost card, for example "{root-1}". */
  lost?: string;
}

/** The names that the cards get, by the slot that the lists have in their place: "{root-1}" is "root-a". */
export type Names = Readonly<Record<string, string>>;

export interface ListPlan {
  steps: Step[];
  result: ResultLine[];
  ready: string[];
  who: string;
  /** Whether the program can do the whole list, and in one or two sentences why not. */
  built: boolean;
  why: string;
}

const yes = (on?: boolean) => (on ? 'y' : 'n');
const keyOf = (a: Answers) =>
  [a.goal, a.key, a.place, a.newPlace, a.below, a.request, yes(a.oldKey), a.dailyCards ?? 0, yes(a.test), a.lost].map((part) => part ?? '').join('|');

const SLOT = /\{[a-z]+(?:-[a-z]+)*(?:-\d+)?\}/g;
const fill = (text: string, names: Names) => text.replace(SLOT, (slot) => names[slot] ?? slot);

export const goalOf = (id: string): Goal | undefined => catalogue().goals.find((g) => g.id === id);
export const textOf = (kind: string): StepText | undefined => catalogue().texts.find((t) => t.kind === kind);

/** The plan of some answers, with the names of the cards in it, or nothing when there is no plan for them. */
export function planOf(answers: Answers, names: Names): ListPlan | undefined {
  const all = catalogue();
  const at = all.sets[keyOf(answers)];
  const plan = at === undefined ? undefined : all.plans[at];
  if (!plan) return undefined;
  const named = (text: string) => fill(text, names);
  return {
    steps: plan.steps.flatMap((i) => all.steps[i] ?? []).map((s) => ({ ...s, card: named(s.card), touch: s.touch.map(named), cards: s.cards.map((c) => ({ ...c, name: named(c.name) })) })),
    result: plan.result.flatMap((i) => all.lines[i] ?? []).map((r) => ({ ...r, card: named(r.card), text: named(r.text) })),
    ready: plan.ready.map(named),
    who: named(plan.who),
    built: plan.built,
    why: named(plan.why),
  };
}
