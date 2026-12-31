// A plan that is stopped: whose keys can only be looked at until it goes on or is ended.
import type { View } from '../engine/types';

/** True when a stopped plan is about the keys of this owner. A plan that names no owner is about everybody. */
export const waits = ({ goal }: View, owner: string): boolean => !!goal && !goal.open && (!goal.owners || goal.owners.includes(owner));

/** The owners whose keys can be acted on: with no plan all of them, beside a stopped plan those that it is not about. */
export const freeOwners = (view: View) => view.owners.filter((owner) => !waits(view, owner.id));
