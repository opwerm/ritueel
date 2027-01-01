// The parts of the made-up engine, joined. A part is written in the file of its area, so this file does not change.
import type { TryPart } from '../part';
import { aws } from './aws';
import { changes, freshChanges } from './changes';
import { choose } from './choose';
import { first } from './first';
import { freshPlaces, places } from './places';
import { freshPublish, publish } from './publish';
import { freshRoot, root } from './root';

export const PARTS: Record<string, TryPart> = { first, publish, changes, root, places, choose, aws };

/** What each area keeps in the world for itself. */
export const freshAreas = () => ({ publish: freshPublish(), changes: freshChanges(), root: freshRoot(), places: freshPlaces() });
export type AreaWorlds = ReturnType<typeof freshAreas>;
