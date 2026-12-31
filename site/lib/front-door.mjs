// The three large goals of the start page, made from the one list of goals of the program
// (ui/src/guide/lists.json, made from internal/guide). Whether a goal is built is never written on the page by
// hand. Each goal opens "Try it" at its own first page, and has a second link to its guide: the page of the
// site, or else the file that the newest release holds. Plain data, no dependency.
import { TRY_IT } from './menu.mjs';
import { GUIDES_AT_TAG, addressOf, isPublished, unpublishedUrl } from './published.mjs';

// What the list does not hold: the goal's ID there, the name of the thing in the app's address, the drawing.
const DOORS = [
  { id: 'make-gpg', way: 'gpg', figure: 'goal-gpg' },
  { id: 'make-root', way: 'root', figure: 'goal-root' },
  { id: 'make-software', way: 'software', figure: 'goal-software' },
];

/** The doors of the start page from the parsed lists.json. A goal that the list does not hold is an error. */
export function frontDoors(lists) {
  return DOORS.map(({ id, way, figure }) => {
    const goal = lists.goals.find((g) => g.id === id);
    if (!goal) throw new Error(`lists.json has no goal ${id}`);
    const built = goal.keys.filter((k) => k.built?.length);
    const file = `${goal.guide}.md`;
    return {
      figure,
      title: goal.title,
      mark: built.length ? 'Built in part' : 'Not built',
      // Where the goal works, the list says where it stops; else it says what the goal is for.
      text: built.length ? built.map((k) => k.limit).join(' ') : goal.summary,
      href: `${TRY_IT}#/make/${way}`,
      guide: isPublished(file) ? addressOf(file) : GUIDES_AT_TAG.includes(file) ? unpublishedUrl(file) : undefined,
    };
  });
}
