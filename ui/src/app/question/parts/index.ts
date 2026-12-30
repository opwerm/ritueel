// The questions of the areas, joined. An area writes its own file, so this file does not change.
import type { Ask } from '../../engine/types';
import type { QuestionPart } from '../part';
import { changes } from './changes';
import { places } from './places';
import { publish } from './publish';
import { root } from './root';

export const partOf = (kind: Ask['kind']): QuestionPart | undefined => [publish, changes, root, places].map((part) => part[kind]).find(Boolean) as QuestionPart | undefined;
