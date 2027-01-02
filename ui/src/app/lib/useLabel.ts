// The one way that a page says the name of a card: with how it looks, when the person said that.
import { useView } from '../engine/context';
import { labelIn } from './cardwords';

export function useLabel(): (name: string) => string {
  const { cards } = useView();
  return (name) => labelIn(cards, name);
}
