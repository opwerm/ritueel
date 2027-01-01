// "What do you want to do?" on the first page, and the page that asks which one. The goals are the one list of goals
// (internal/guide), as the View gives it. A screen never adds a goal of its own to it.
import type { MenuGoal, View, Way } from '../engine/types';
import { useView } from '../engine/context';
import { to } from '../lib/route';
import { waits } from '../lib/waits';
import { WAY_WORDS } from '../lib/words';
import { link } from '../areas/changes/links';
import { Actions, H1 } from '../ui/bits';
import { Doing, Doings, H2 } from '../ui/layout';
import { BackTo } from './BackTo';

interface Target {
  to: string;
  name: string;
}

interface Row {
  id: string;
  title: string;
  text: string;
  /** Where the row goes: one place, or one of several that the person chooses. None when it is not built. */
  targets?: Target[];
}

export const NOT_BUILT = 'Not built in this window yet.';

/** The goals that make a new key, by the way that they make. */
const MAKES: Record<string, Way> = { 'make-gpg': 'gpg', 'make-root': 'root', 'make-software': 'software' };

/** What a goal can be about, among the keys and cards that are there and free. */
function targetsOf(view: View, goal: MenuGoal): Target[] {
  const { changes, owners, cards } = view;
  const many = owners.length > 1;
  const keys = (changes?.keys ?? []).filter((key) => !waits(view, key.id.slice(0, key.id.indexOf('/'))));
  const named = (key: (typeof keys)[number]) => {
    const what = key.title || WAY_WORDS[key.way].title.replace(/^Your /, 'your ');
    return many && key.owner ? `${what}, ${key.owner}` : what;
  };
  const eachKey = (is: (key: (typeof keys)[number]) => boolean, address: (id: string) => string) => keys.filter(is).map((key) => ({ to: address(key.id), name: named(key) }));
  const top = (key: (typeof keys)[number]) => key.kind === 'top';
  switch (goal.id) {
    case 'renew':
      return eachKey(top, (id) => link.key(id, 'renew'));
    case 'replace':
      return eachKey(top, (id) => link.key(id));
    case 'end':
      return eachKey(
        (key) => key.kind === 'old' || key.kind === 'brought',
        (id) => link.key(id, 'end'),
      );
    case 'publish':
      // Only a key that has a Publish page: there are facts for it.
      return eachKey((key) => top(key) && !!view.publish?.some((one) => one.id === key.id), link.publish);
    case 'sign-intermediate':
      return eachKey((key) => top(key) && key.way === 'root', link.sign);
    case 'add-card':
      return eachKey(
        (key) => top(key) && key.way === 'gpg',
        (id) => link.add(id.slice(0, id.indexOf('/')), 'gpg'),
      );
    case 'lost-card':
      return (changes?.cards ?? [])
        .filter((card) => card.lost && !card.keys.some((key) => waits(view, key.id.slice(0, key.id.indexOf('/')))))
        .map((card) => ({ to: link.card(card.id, 'lost'), name: cards.find((c) => c.id === card.id)?.name ?? '' }));
    case 'practise':
      // Practising is a goal of the first owner, the person at this computer.
      return owners[0] && waits(view, owners[0].id) ? [] : [{ to: to.area('practise'), name: goal.title }];
    default:
      return [];
  }
}

/** The ways of which the person has keys already. */
const owned = ({ owners }: View): Way[] => owners.flatMap((owner) => owner.groups.map((group) => group.way));

/** The goals that are about something that is there. A goal that makes a key is offered for the ways that are not there yet. */
export function rowsOf(view: View): Row[] {
  const goals = view.goals ?? [];
  const have = owned(view);
  const several = view.owners.length > 1;
  const makes = goals.filter((goal) => MAKES[goal.id] && !several && !have.includes(MAKES[goal.id] as Way));
  const rows = goals.flatMap((goal): Row[] => {
    if (MAKES[goal.id]) return [];
    if (goal.id !== 'practise' && !goal.ways.some((way) => have.includes(way))) return [];
    if (!goal.built) return [{ id: goal.id, title: goal.title, text: NOT_BUILT }];
    const targets = targetsOf(view, goal);
    return targets.length ? [{ id: goal.id, title: goal.title, text: goal.summary, targets }] : [];
  });
  const [one] = makes;
  if (one) {
    const built = makes.filter((goal) => goal.built);
    rows.push({
      id: 'make',
      title: makes.length > 1 ? 'Make another key' : one.title,
      text: built.length ? (makes.length > 1 ? `${makes.map((goal) => goal.title).join('. ')}.` : one.summary) : NOT_BUILT,
      targets: built.length ? built.map((goal) => ({ to: to.result(MAKES[goal.id] as Way), name: goal.title })) : undefined,
    });
  }
  // Two pages that are no goals of the list: they make and change no key.
  const pages: [string, string, string, string][] = [
    ['open', 'Use my keys on another computer', 'Keys that you made before, from their folder.', link.open],
    ['files', 'Files and settings', 'Where your files and backups are.', link.files],
  ];
  return [...rows, ...pages.map(([id, title, text, address]) => (view.changes ? { id, title, text, targets: [{ to: address, name: title }] } : { id, title, text: NOT_BUILT }))];
}

const addressOf = ({ id, targets }: Row): string => (targets?.length === 1 ? (targets[0] as Target).to : to.area('goal', id));

export function GoalList() {
  const rows = rowsOf(useView());
  return (
    <section className="mt-9">
      <H2 className="mb-[.3em]">What do you want to do?</H2>
      <Doings className="mt-3 max-w-[900px] lg:grid lg:grid-cols-2 lg:gap-x-14">
        {rows.map((row) =>
          row.targets ? (
            <Doing key={row.id} href={addressOf(row)} title={row.title} text={row.text} />
          ) : (
            <li key={row.id} className="border-b border-line px-2.5 py-[13px]">
              <b className="block text-big text-dim">{row.title}</b>
              <span className="text-small text-dim">{row.text}</span>
            </li>
          ),
        )}
      </Doings>
    </section>
  );
}

/** "goal/<id>": which key, or which card, when there are several. */
export function WhichPage({ rest }: { rest: string[] }) {
  const view = useView();
  const row = rowsOf(view).find((r) => r.id === rest[0]);
  const card = row?.id === 'lost-card';
  return (
    <section className="max-w-[720px]">
      <H1>{row?.targets ? (row.id === 'make' ? 'Which one?' : card ? 'Which card?' : 'Which key?') : 'There is nothing to choose here.'}</H1>
      {row?.targets && (
        <Doings>
          {row.targets.map((target) => (
            <Doing key={target.to} href={target.to} title={target.name} text={row.title} />
          ))}
        </Doings>
      )}
      <Actions>
        <BackTo to={to.keys} />
      </Actions>
    </section>
  );
}
