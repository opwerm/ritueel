// How a screen reaches the engine, and the few parts that the entry of the page gives to the app.
import { createContext, useContext, useSyncExternalStore, type ComponentType, type ReactNode } from 'react';
import type { Ask, Card, Engine, LinkName, View } from './types';

export interface QuestionProps {
  ask: Ask;
  /** The words of the button that answers. */
  go: string;
  /** Other buttons of the screen, drawn beside it. */
  children?: ReactNode;
}

/** What differs between "Try it" and the program. A screen uses these parts and does not know which ones it got. */
export interface Outfit {
  /** Draws what ritueel asks. The only place where a secret is typed. */
  Question: ComponentType<QuestionProps>;
  /** A link to a page outside the app, by its name. */
  Link: ComponentType<{ to: LinkName; children: ReactNode }>;
  /** One sentence for a page that says "sent", "saved" or "copied", when none of it is real. */
  given?: string;
  /** Wraps a drawn card on the desk. Without it the drawing is only a drawing. */
  Grip?: ComponentType<{ card: Card; name: string; children: ReactNode }>;
  /** A strip at the foot of the window. */
  Bar?: ComponentType;
}

interface Given {
  engine: Engine;
  outfit: Outfit;
}

const Ctx = createContext<Given | undefined>(undefined);

export function AppProvider({ engine, outfit, children }: Given & { children: ReactNode }) {
  return <Ctx.Provider value={{ engine, outfit }}>{children}</Ctx.Provider>;
}

function useGiven(): Given {
  const given = useContext(Ctx);
  if (!given) throw new Error('no engine: the screen stands outside AppProvider');
  return given;
}

export const useEngine = (): Engine => useGiven().engine;
export const useOutfit = (): Outfit => useGiven().outfit;

export function useView(): View {
  const { engine } = useGiven();
  return useSyncExternalStore(engine.subscribe, engine.view, engine.view);
}
