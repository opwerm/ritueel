// Area "cards": what is on one card ("on-card"). Its acts: engine/cards.ts. Its part of the made-up engine:
// try/parts/cards.ts.
import { area } from '../area';
import { OnCardPage } from './OnCardPage';

export const cards = area({ pages: { 'on-card': OnCardPage } });
