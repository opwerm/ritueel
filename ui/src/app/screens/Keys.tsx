// The first tab, "Keys": the first day, a goal that was stopped, or the keys that the person has.
import type { ReactNode } from 'react';
import { Art } from '../draw/Art';
import { doneOf, leftLine } from '../areas';
import { useEngine, useOutfit, useView } from '../engine/context';
import type { Goal, KeyGroup, KeyTile, Left, Owner, PracticeView, View } from '../engine/types';
import { to } from '../lib/route';
import { freeOwners, waits } from '../lib/waits';
import { list, WAYS, WAY_WORDS } from '../lib/words';
import { Ended, PlanWaits } from './Ended';
import { GoalList } from './GoalList';
import { Kept } from '../lines/Kept';
import { madeIn, placeOf } from '../lines/words';
import { Actions, Button, GoTo, H1, Lead, Quiet, TextLink } from '../ui/bits';
import { Doing, Doings, H2, Kicker, Shelf, Tile, TileLine } from '../ui/layout';
import { Mono, T } from '../ui/T';

/** `look`: beside a stopped plan, to see the keys that are there. */
export function Keys({ look }: { look?: boolean }) {
  const view = useView();
  if (view.goal && !(look && view.owners.length)) return <Stopped goal={view.goal} />;
  return (
    <>
      {view.practice && <Practice {...view.practice} />}
      {view.owners.some((owner) => owner.groups.length) ? <Made view={view} /> : <FirstDay />}
    </>
  );
}

/** What practising left: it is no key of the person, and they can take it away. */
function Practice({ folders, cards }: PracticeView) {
  return (
    <div className="mb-7 max-w-[620px] border-2 border-dashed border-rule px-5 py-4.5">
      <H2 className="mb-[.15em] text-[1.375rem] font-medium">Practice.</H2>
      <p className="mb-2">These are test keys of a practice run. They are not your keys.</p>
      <p className="mb-2">
        Cards you practised with: <Mono>{cards.join(', ')}</Mono>. ritueel empties the GPG part of a card itself: on the page of the card, or with “ritueel cards reset NAME gpg”. What ritueel does not empty, such as the PIV part, is emptied with the program ykman, by “ykman openpgp reset” and “ykman piv reset”: each erases every key in that
        part for ever. Do it with a spare card only. Before a reset with ykman, unplug every other YubiKey, so that only that card is plugged in, and look twice which card it is.
      </p>
      <p>
        When you do not need the files, first take {folders.length > 1 ? 'each folder' : 'the folder'} off ritueel’s list, with “ritueel files forget FOLDER” in a terminal. Then delete{' '}
        {folders.length > 1 ? 'the folders' : 'the folder'}:{' '}
        {folders.map((folder) => (
          <Mono key={folder}>{folder}</Mono>
        ))}
      </p>
    </div>
  );
}

function FirstDay() {
  const { just, changes } = useView();
  const ended = just?.ended;
  // A folder that is not there shows no key, and the page of the files is the way to take it off the list.
  const listed = changes?.folders.some((folder) => folder.off);
  return (
    <section className="grid items-center gap-10 sm:grid-cols-[minmax(0,1fr)_300px]">
      <div>
        {ended && <Ended {...ended} />}
        <H1>What do you want to make?</H1>
        <Lead>
          ritueel leads you through it one step at a time: on cards such as YubiKeys, in a cloud key service, or in a locked file. Everything happens in this window. You can stop after any step.
        </Lead>
        {WAYS.map((way) => (
          <a key={way} className="mb-3 block w-full max-w-[520px] rounded-md border-[1.5px] border-rule px-5 py-[15px] hover:bg-sunk" href={to.result(way)}>
            <b className="block text-[1.25rem] font-semibold">
              {WAY_WORDS[way].choice}
              {way === 'root' && <small className="ml-2.5 align-[.12em] font-mono text-tiny leading-none font-semibold tracking-[.08em] opacity-70">PKI</small>}
            </b>
            <span className="block text-small opacity-86">{WAY_WORDS[way].what}</span>
          </a>
        ))}
        <Quiet>
          You can make the others later. <TextLink to={to.area('open')}>Use my keys on another computer</TextLink>
        </Quiet>
        <Quiet>
          <TextLink to={to.area('practise')}>Practise with test cards</TextLink>
        </Quiet>
        {listed && (
          <Quiet>
            <TextLink to={to.area('files')}>Folders on your list</TextLink>
          </Quiet>
        )}
      </div>
      <div className="-rotate-7 max-sm:hidden">
        <Art thing={{ name: '', kind: 'card', role: 'new' }} />
      </div>
    </section>
  );
}

/** A box with the one thing to do next, and its button. */
const Next = ({ title, text, children }: { title: string; text: string; children: ReactNode }) => (
  <div className="mt-1.5 mb-7 max-w-[620px] border-2 border-rule bg-paper px-5 py-4.5 [--field-gap:12px]">
    <H2 className="mb-[.15em] text-[1.375rem] font-medium">{title}</H2>
    <p className="mb-3.5">
      <T>{text}</T>
    </p>
    {children}
  </div>
);

/* ---- a goal that was stopped ---- */

const lower = (text: string) => text.charAt(0).toLowerCase() + text.slice(1);

/** Why the plan stopped, when ritueel knows more than that it did. */
function whyOf(stop: Goal['now']['stop']): string {
  if (stop?.why === 'late') return ', because a touch came too late';
  if (stop?.why === 'signed-out') return ', because the session in AWS ended';
  if (stop?.why === 'unplugged') return `, because ${stop.card} was pulled out`;
  if (stop?.why === 'locked') return `, because ${stop.card} is locked`;
  return '';
}

/** At the left where the goal stopped and the one button that goes on, at the right what is kept and what is still to do. */
function Stopped({ goal }: { goal: Goal }) {
  const engine = useEngine();
  const { Question } = useOutfit();
  const view = useView();
  const free = freeOwners(view);
  const { cards } = view;
  const step = goal.steps[goal.at];
  if (!step) return null;
  const at = placeOf(step);
  const go = at ? `Continue with ${at}` : 'Continue';
  const done = madeIn(goal.steps.slice(0, goal.at));
  const { stop } = goal.now;
  // A locked root card is unlocked before the plan can go on.
  const locked = stop?.why === 'locked' && cards.some((c) => c.name === stop.card && c.role === 'root') ? stop.card : '';
  // The cards that the step needs. A locked card is the one to speak of.
  const wrong = stop?.why === 'locked' ? [stop.card] : step.kind === 'new-card' ? [step.card] : step.kind === 'touch' ? step.cards : [];
  return (
    <section className="lg:grid lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)] lg:items-start lg:gap-x-13">
      <div>
        <Kicker>{`${goal.title}${goal.about ? ` · ${goal.about}` : ''}. You stopped on ${goal.stopped ?? 'an earlier day'}${whyOf(stop)}.`}</Kicker>
        <H1>{at ? `Your plan stopped at ${at}.` : `You are in part ${step.part + 1} of ${goal.parts.length}: ${goal.parts[step.part]}.`}</H1>
        {done.length > 0 && <Lead>{`${list(done)} ${done.length > 1 ? 'are' : 'is'} done.`}</Lead>}
        <Next title={`Next: ${lower(step.title)}.`} text={`You need ${step.needs}.`}>
          {locked ? (
            <GoTo tone="main" to={to.area('wrong-card', locked, 'locked')}>
              {`Unlock ${locked}`}
            </GoTo>
          ) : goal.now.ask ? (
            <Question ask={goal.now.ask} go={go} />
          ) : (
            <Button tone="main" onClick={() => void engine.act({ do: 'continue' })}>
              {go}
            </Button>
          )}
        </Next>
        <Doings>
          {!goal.practising && <Doing href={to.area('end-plan')} title="End this plan" text="ritueel closes the plan and shows what stays. You can start it again any day." />}
          {wrong.map((card) => (
            <Doing key={card} href={to.area('wrong-card', card)} title={`Something is wrong with ${card}`} text="It is locked, lost or broken." />
          ))}
        </Doings>
        {goal.practising && (
          <>
            <Actions>
              <Button onClick={() => void engine.act({ do: 'stop-practising' })}>Stop practising</Button>
            </Actions>
            <Quiet>Practising ends here. Your real keys are not touched. The test cards keep what was made on them until you empty them.</Quiet>
          </>
        )}
        {free.length > 0 && (
          <Quiet>
            {`This plan is not about the keys of ${list(free.map((owner) => owner.name))}. `}
            <TextLink to={to.look}>Go on with them</TextLink>
          </Quiet>
        )}
        {goal.behind && <Quiet>{`Another plan is stopped too and waits behind this one: “${goal.behind}”.`}</Quiet>}
      </div>
      <div className="lg:mt-6">
        <Kept goal={goal} doneOf={doneOf} rest={goal.parts.slice(step.part + 1)} />
      </div>
    </section>
  );
}

/* ---- the keys that the person has ---- */

const LEFT = ['', 'One thing is', 'Two things are', 'Three things are', 'Four things are', 'Five things are', 'Six things are'];

function LeftLines({ left }: { left: Left[] }) {
  return left.map((one, i) => {
    const Line = leftLine(one.kind);
    return Line ? <Line key={i} left={one} /> : null;
  });
}

/** After the calendar file is saved, on the first page. */
const CalendarSaid = () => (
  <Quiet say>
    Saved: <Mono>ritueel-dates.ics</Mono>, in Documents. Open it with your calendar program: no card and no address. After a renewal, save it again.
  </Quiet>
);

interface OfGroup {
  owner: Owner;
  group: KeyGroup;
}

const KeyPicture = ({ owner, tile }: { owner: Owner; tile: KeyTile }) => (
  <Tile
    href={to.area('key', owner.id, tile.id)}
    two={tile.things.length > 1}
    arts={tile.things.map((thing, i) => (
      <Art key={i} thing={thing} />
    ))}
    name={tile.named ? <Mono>{tile.title}</Mono> : tile.title}
  >
    <TileLine>{tile.text}</TileLine>
  </Tile>
);

const KeyPictures = ({ owner, group, half, className }: OfGroup & { half?: boolean; className?: string }) => (
  <Shelf half={half} className={className}>
    {group.tiles.map((tile) => (
      <KeyPicture key={tile.id} owner={owner} tile={tile} />
    ))}
  </Shelf>
);

const CHOOSE = 'Choose a key to renew it, to make a new one, or to say that it is lost.';

const groupState = (group: KeyGroup) => (group.name ? `“${group.name}”. ${group.state}` : group.state);

function AddKey({ owner, group }: OfGroup) {
  const root = group.way === 'root';
  if (group.noSign) return null;
  return (
    <p className="mb-1.5">
      <GoTo small to={to.area(root ? 'sign' : 'add', owner.id, group.way)}>
        {root ? 'Sign an intermediate' : 'Add a key'}
      </GoTo>
    </p>
  );
}

/** A root that has signed for no service yet: what comes next. */
const wantsService = ({ way, tiles, noSign }: KeyGroup) => way === 'root' && tiles.length === 1 && !noSign;
const SignNext = ({ owner }: { owner: Owner }) => (
  <Next
    title="Next: sign an intermediate."
    text="So that a service can make its own certificates. Your root signs a request of the service. ritueel never makes the key of a service."
  >
    <GoTo tone="main" to={to.area('sign', owner.id, 'root')}>
      Sign an intermediate
    </GoTo>
  </Next>
);

function headOf({ left, just, goal }: View, onlyRoot: boolean): string {
  // Beside a stopped plan nothing is said to be in order.
  if (goal) return 'Your keys.';
  if (left.length) return `${LEFT[left.length] ?? `${left.length} things are`} left.`;
  if (just?.made) return `Your ${{ root: 'root is', software: 'software key is', gpg: 'keys are' }[just.made]} made.`;
  return `Your ${onlyRoot ? 'root is' : 'keys are'} in order.`;
}

/** On a wide window the kinds of keys stand beside each other, two in a row. */
const PAIRS = 'lg:mt-2 lg:grid lg:grid-cols-2 lg:items-start lg:gap-x-14';

function Made({ view }: { view: View }) {
  const { owners, left } = view;
  const groups = owners.flatMap((owner) => owner.groups.map((group) => ({ owner, group })));
  const one = groups.length === 1 ? groups[0] : undefined;
  const onlyRoot = one?.group.way === 'root';
  return (
    <section>
      <H1>{headOf(view, onlyRoot)}</H1>
      {view.just?.ended && <Ended {...view.just.ended} />}
      {view.goal && <PlanWaits some={freeOwners(view).length > 0} />}
      {!left.length && !view.goal && <Lead>{one ? one.group.about : CHOOSE}</Lead>}
      {view.just?.calendar && <CalendarSaid />}
      {!view.goal && <LeftLines left={left} />}
      {one ? (
        <>
          <KeyPictures {...one} />
          {wantsService(one.group) && !waits(view, one.owner.id) && <SignNext owner={one.owner} />}
          <Quiet>{CHOOSE}</Quiet>
          {!wantsService(one.group) && !waits(view, one.owner.id) && <AddKey {...one} />}
        </>
      ) : (
        <div className={owners.length > 1 ? undefined : PAIRS}>
          {owners.map((owner) => (
            <OwnerKeys key={owner.id} owner={owner} named={owners.length > 1} />
          ))}
        </div>
      )}
      {(!view.goal || freeOwners(view).length > 0) && <GoalList />}
    </section>
  );
}

/** With several owners the heading is the name of the owner, so a group says in one line what it is: "Certificate root “X”." */
function groupLine({ way, name, state }: KeyGroup) {
  const { whole } = WAY_WORDS[way];
  const what = `${whole.charAt(0).toUpperCase()}${whole.slice(1)}${name ? ` “${name}”` : ''}`;
  return state ? `${what}, ${state.charAt(0).toLowerCase()}${state.slice(1)}` : `${what}.`;
}

/** With one owner a strong line stands above each kind of key. With several it stands above the owner, and a thin one here. */
const WAY = 'mt-8.5 border-t-2 border-rule pt-4.5 lg:mt-4.5';
const WAY_OF_OWNER = 'mt-4 border-t border-line pt-3.5 lg:mt-4.5';

function OwnerKeys({ owner, named }: { owner: Owner; named: boolean }) {
  const { groups } = owner;
  const waiting = waits(useView(), owner.id);
  const [only] = groups;
  const pictures = (group: KeyGroup, half: boolean) => <KeyPictures owner={owner} group={group} half={half} className="mt-5.5 mb-6" />;
  const keys = (group: KeyGroup, half: boolean) => (
    <>
      {pictures(group, half)}
      {!waiting && <AddKey owner={owner} group={group} />}
    </>
  );
  if (!named) {
    return groups.map((group, i) => (
      <section className={WAY} key={i}>
        <H2 className="mb-[.1em] text-[1.625rem] font-medium">{WAY_WORDS[group.way].title}</H2>
        <Quiet>{groupState(group)}</Quiet>
        {wantsService(group) && !waiting ? (
          <>
            <SignNext owner={owner} />
            {pictures(group, true)}
          </>
        ) : (
          keys(group, true)
        )}
      </section>
    ));
  }
  return (
    <section className="mt-9.5 border-t-2 border-rule pt-4.5">
      <H2 className="mb-[.1em] text-[1.75rem] font-medium">{owner.name}</H2>
      {only && groups.length === 1 ? (
        <>
          <Quiet>{groupLine(only)}</Quiet>
          {keys(only, false)}
        </>
      ) : (
        <div className={PAIRS}>
          {groups.map((group, i) => (
            <section className={WAY_OF_OWNER} key={i}>
              <h3 className="mb-3 text-body font-semibold">
                <T>{groupLine(group)}</T>
              </h3>
              {keys(group, true)}
            </section>
          ))}
        </div>
      )}
    </section>
  );
}

/** One quiet link at the foot of both tabs. */
export const Foot = () => (
  <p className="mt-10 border-t border-line pt-3.5 text-small text-dim">
    <TextLink to={to.area('files')}>Files and settings</TextLink>
  </p>
);
