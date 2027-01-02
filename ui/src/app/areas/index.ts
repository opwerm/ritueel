// The areas, joined. A new page or step is registered in the index of its own area, so this file does not change.
import type { ComponentType } from 'react';
import type { Left, LeftKind, Run, StepKind } from '../engine/types';
import type { Area, RunWords, StepProps, TouchStep } from './area';
import { aws } from './aws';
import { cards } from './cards';
import { changes } from './changes';
import { first } from './first';
import { places } from './places';
import { publish } from './publish';
import { root } from './root';
import { use } from './use';

export const AREAS: Record<string, Area> = { first, publish, changes, root, places, use, aws, cards };
const all = Object.values(AREAS);

/** The page of a step, or nothing when it is not built yet. */
export function stepPage(kind: StepKind): ComponentType<StepProps> | undefined {
  return all.map((a) => a.steps[kind]).find(Boolean) as ComponentType<StepProps> | undefined;
}

export const runWords = (run: Run): RunWords | undefined => all.map((a) => a.runs[run]).find(Boolean);
export const doneOf = (step: TouchStep): string => runWords(step.run)?.done(step) ?? '';

export function areaPage(name: string): Area['pages'][string] | undefined {
  return all.find((a) => Object.hasOwn(a.pages, name))?.pages[name];
}

export function leftLine(kind: LeftKind): ComponentType<{ left: Left }> | undefined {
  return all.map((a) => a.left[kind]).find(Boolean) as ComponentType<{ left: Left }> | undefined;
}

export const choicesOf = (way: keyof Area['choices']) => all.map((a) => a.choices[way]).find(Boolean);
