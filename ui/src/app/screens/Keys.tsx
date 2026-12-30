// The first tab, "Keys": the first day, a goal that was stopped, or the keys that the person has.
import type { ReactNode } from 'react';
import { Art } from '../draw/Art';
import { Mark } from '../draw/marks';
import { leftLine } from '../areas';
import { useEngine, useOutfit, useView } from '../engine/context';
import type { Goal, KeyGroup, KeyTile, Left, Owner, View } from '../engine/types';
import { to } from '../lib/route';
import { WAYS, WAY_WORDS } from '../lib/words';
import { Button, GoTo, H1, Lead, Quiet, TextLink } from '../ui/bits';
import { Doing, Doings, H2, Kicker, NumberRow, Shelf, Tile, TileLine } from '../ui/layout';
import { Mono, T } from '../ui/T';

export function Keys() {
  const view = useView();
  if (view.goal) return <Stopped goal={view.goal} />;
  return view.owners.length ? <Made view={view} /> : <FirstDay />;
}

function FirstDay() {
  return (
    <section className="grid items-center gap-10 sm:grid-cols-[minmax(0,1fr)_300px]">
      <div>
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
          You can make the others later. <TextLink to={to.area('open')}>Open keys that I made before</TextLink>
        </Quiet>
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

/** The steps of the part where the person is. */
const StepsOfPart = ({ goal, part }: { goal: Goal; part: number }) => (
  <ul className="mt-2">
    {goal.steps.map((s, i) => {
      if (s.part !== part) return null;
      const done = i < goal.at;
      const next = i === goal.at;
      return (
        <li key={i} className={`flex items-baseline gap-[9px] py-0.5 ${next ? 'font-semibold text-ink' : 'text-dim'} ${done ? '*:first:text-ok' : ''}`}>
          <Mark big name={done ? 'tick' : next ? 'open' : 'ring'} />
          <span>
            <T>{s.title}</T>
            {done && <span className="sr-only"> (done)</span>}
            {next && <span className="sr-only"> (next)</span>}
          </span>
        </li>
      );
    })}
  </ul>
);

function Stopped({ goal }: { goal: Goal }) {
  const engine = useEngine();
  const { Question } = useOutfit();
  const step = goal.steps[goal.at];
  if (!step) return null;
  return (
    <section>
      <Kicker>{`${goal.title}. You stopped on ${goal.stopped ?? 'an earlier day'}.`}</Kicker>
      <H1>{`You are in part ${step.part + 1} of ${goal.parts.length}: ${goal.parts[step.part]}.`}</H1>
      <Next title={`Next: ${lower(step.title)}.`} text={`You need ${step.needs}.`}>
        {goal.now.ask ? (
          <Question ask={goal.now.ask} go="Continue" />
        ) : (
          <Button tone="main" onClick={() => void engine.act({ do: 'continue' })}>
            Continue
          </Button>
        )}
      </Next>
      <ol className="my-5 max-w-[640px]">
        {goal.parts.map((name, i) => {
          const done = i < step.part;
          const here = i === step.part;
          return (
            <NumberRow key={i} num={done ? <Mark big name="tick" /> : i + 1} numClass={done ? 'text-ok' : here ? 'text-ink' : undefined}>
              <H2 className={done ? 'font-medium text-dim' : ''}>
                <T>{name}</T>
                {done && <span className="sr-only"> (done)</span>}
              </H2>
              {here && <StepsOfPart goal={goal} part={i} />}
            </NumberRow>
          );
        })}
      </ol>
      <Quiet>Everything that you finished is kept.</Quiet>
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
    Saved: <Mono>ritueel-dates.ics</Mono>. Each entry says only “Renew keys with ritueel”: no card and no address. After a renewal ritueel offers a new file.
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
  return (
    <p className="mb-1.5">
      <GoTo small to={to.area(root ? 'sign' : 'add', owner.id, group.way)}>
        {root ? 'Sign an intermediate' : 'Add a key'}
      </GoTo>
    </p>
  );
}

/** A root that has signed for no service yet: what comes next. */
const wantsService = ({ way, tiles }: KeyGroup) => way === 'root' && tiles.length === 1;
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

function headOf({ left, just }: View, onlyRoot: boolean): string {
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
  const missing = WAYS.filter((way) => !groups.some(({ group }) => group.way === way));
  const onlyRoot = one?.group.way === 'root';
  return (
    <section>
      <H1>{headOf(view, onlyRoot)}</H1>
      {!left.length && <Lead>{one ? one.group.about : CHOOSE}</Lead>}
      {view.just?.calendar && <CalendarSaid />}
      <LeftLines left={left} />
      {one ? (
        <>
          <KeyPictures {...one} />
          {wantsService(one.group) && <SignNext owner={one.owner} />}
          <Quiet>{CHOOSE}</Quiet>
          {!wantsService(one.group) && <AddKey {...one} />}
        </>
      ) : (
        <div className={owners.length > 1 ? undefined : PAIRS}>
          {owners.map((owner) => (
            <OwnerKeys key={owner.id} owner={owner} named={owners.length > 1} />
          ))}
        </div>
      )}
      <Doings>
        {owners.length === 1 && missing.map((way) => <Doing key={way} href={to.result(way)} title={WAY_WORDS[way].make} text={WAY_WORDS[way].what} />)}
        <Doing
          href={to.area('practise')}
          title="Practise with test cards"
          text={onlyRoot ? 'Spare cards and a test root. Nothing that others rely on is made.' : 'Spare cards and test keys. Nothing is published.'}
        />
      </Doings>
      <Foot />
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
  const [only] = groups;
  const pictures = (group: KeyGroup, half: boolean) => <KeyPictures owner={owner} group={group} half={half} className="mt-5.5 mb-6" />;
  const keys = (group: KeyGroup, half: boolean) => (
    <>
      {pictures(group, half)}
      <AddKey owner={owner} group={group} />
    </>
  );
  if (!named) {
    return groups.map((group, i) => (
      <section className={WAY} key={i}>
        <H2 className="mb-[.1em] text-[1.625rem] font-medium">{WAY_WORDS[group.way].title}</H2>
        <Quiet>{groupState(group)}</Quiet>
        {wantsService(group) ? (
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
