// The first tab, "Keys": the first day, a goal that was stopped, or the keys that the person has.
import { Art } from '../draw/Art';
import { Mark } from '../draw/marks';
import { leftLine } from '../areas';
import { useEngine, useOutfit, useView } from '../engine/context';
import type { Goal, KeyGroup, KeyTile, Left, Owner, View } from '../engine/types';
import { to } from '../lib/route';
import { WAYS, WAY_WORDS } from '../lib/words';
import { Button, GoTo, H1, Lead, Quiet } from '../ui/bits';
import { Mono, T } from '../ui/T';

export function Keys() {
  const view = useView();
  if (view.goal) return <Stopped goal={view.goal} />;
  return view.owners.length ? <Made view={view} /> : <FirstDay />;
}

function FirstDay() {
  return (
    <section className="first">
      <div>
        <H1>What do you want to make?</H1>
        <Lead>
          ritueel leads you through it one step at a time: on cards such as YubiKeys, in a cloud key service, or in a locked file. Everything happens in this window. You can stop after any step.
        </Lead>
        {WAYS.map((way) => (
          <a key={way} className="choice" href={to.result(way)}>
            <b>
              {WAY_WORDS[way].choice}
              {way === 'root' && <small>PKI</small>}
            </b>
            <span>{WAY_WORDS[way].what}</span>
          </a>
        ))}
        <p className="quiet">
          You can make the others later.{' '}
          <a className="linkbtn" href={to.area('open')}>
            Open keys that I made before
          </a>
        </p>
      </div>
      <div className="home-art">
        <Art thing={{ name: '', kind: 'card', role: 'new' }} />
      </div>
    </section>
  );
}

/* ---- a goal that was stopped ---- */

const lower = (text: string) => text.charAt(0).toLowerCase() + text.slice(1);

function Stopped({ goal }: { goal: Goal }) {
  const engine = useEngine();
  const { Question } = useOutfit();
  const step = goal.steps[goal.at];
  if (!step) return null;
  return (
    <section>
      <p className="kicker">
        <T>{`${goal.title}. You stopped on ${goal.stopped ?? 'an earlier day'}.`}</T>
      </p>
      <H1>{`You are in part ${step.part + 1} of ${goal.parts.length}: ${goal.parts[step.part]}.`}</H1>
      <div className="next">
        <h2>
          <T>{`Next: ${lower(step.title)}.`}</T>
        </h2>
        <p>
          <T>{`You need ${step.needs}.`}</T>
        </p>
        {goal.now.ask ? (
          <Question ask={goal.now.ask} go="Continue" />
        ) : (
          <Button tone="main" onClick={() => void engine.act({ do: 'continue' })}>
            Continue
          </Button>
        )}
      </div>
      <ol className="plan narrow">
        {goal.parts.map((name, i) => (
          <li key={i} className={i < step.part ? 'done' : i === step.part ? 'now' : undefined}>
            <span className="num" aria-hidden="true">
              {i < step.part ? <Mark name="tick" /> : i + 1}
            </span>
            <h2>
              <T>{name}</T>
              {i < step.part && <span className="vh"> (done)</span>}
            </h2>
            {i === step.part && (
              <ul className="sub">
                {goal.steps.map((s, j) =>
                  s.part === i ? (
                    <li key={j} className={j < goal.at ? 'd' : j === goal.at ? 'n' : undefined}>
                      <Mark name={j < goal.at ? 'tick' : j === goal.at ? 'open' : 'ring'} />
                      <span>
                        <T>{s.title}</T>
                        {j < goal.at && <span className="vh"> (done)</span>}
                        {j === goal.at && <span className="vh"> (next)</span>}
                      </span>
                    </li>
                  ) : null,
                )}
              </ul>
            )}
          </li>
        ))}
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
  <p className="quiet" data-say="">
    Saved: <Mono>ritueel-dates.ics</Mono>. Each entry says only “Renew keys with ritueel”: no card and no address. After a renewal ritueel offers a new file.
  </p>
);

function Tile({ owner, tile }: { owner: Owner; tile: KeyTile }) {
  return (
    <li className={tile.things.length > 1 ? 'two' : undefined}>
      <a className="tile" href={to.area('key', owner.id, tile.id)}>
        <span className="arts">
          {tile.things.map((thing, i) => (
            <Art key={i} thing={thing} />
          ))}
        </span>
        <b>{tile.named ? <Mono>{tile.title}</Mono> : <T>{tile.title}</T>}</b>
        <span className="tile-d">
          <T>{tile.text}</T>
        </span>
      </a>
    </li>
  );
}

const Tiles = ({ owner, group }: { owner: Owner; group: KeyGroup }) => (
  <ul className="shelf">
    {group.tiles.map((tile) => (
      <Tile key={tile.id} owner={owner} tile={tile} />
    ))}
  </ul>
);

const Row = ({ href, title, text }: { href: string; title: string; text: string }) => (
  <li>
    <a className="row" href={href}>
      <span className="row-t">{title}</span>
      <span className="row-d">{text}</span>
    </a>
  </li>
);

const CHOOSE = 'Choose a key to renew it, to make a new one, or to say that it is lost.';

const groupState = (group: KeyGroup) => (group.name ? `“${group.name}”. ${group.state}` : group.state);

function AddKey({ owner, group }: { owner: Owner; group: KeyGroup }) {
  const root = group.way === 'root';
  return (
    <p className="addkey">
      <GoTo small to={to.area(root ? 'sign' : 'add', owner.id, group.way)}>
        {root ? 'Sign an intermediate' : 'Add a key'}
      </GoTo>
    </p>
  );
}

/** A root that has signed for no service yet: what comes next. */
const wantsService = ({ way, tiles }: KeyGroup) => way === 'root' && tiles.length === 1;
const SignNext = ({ owner }: { owner: Owner }) => (
  <div className="next">
    <h2>Next: sign an intermediate.</h2>
    <p>So that a service can make its own certificates. Your root signs a request of the service. ritueel never makes the key of a service.</p>
    <GoTo tone="main" to={to.area('sign', owner.id, 'root')}>
      Sign an intermediate
    </GoTo>
  </div>
);

function headOf({ left, just }: View, onlyRoot: boolean): string {
  if (left.length) return `${LEFT[left.length] ?? `${left.length} things are`} left.`;
  if (just?.made === 'root') return 'Your root is made.';
  return `Your ${onlyRoot ? 'root is' : 'keys are'} in order.`;
}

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
          <Tiles {...one} />
          {wantsService(one.group) && <SignNext owner={one.owner} />}
          <Quiet>{CHOOSE}</Quiet>
          {!wantsService(one.group) && <AddKey {...one} />}
        </>
      ) : (
        <div className={owners.length > 1 ? undefined : 'ways'}>
          {owners.map((owner) => (
            <OwnerKeys key={owner.id} owner={owner} named={owners.length > 1} />
          ))}
        </div>
      )}
      <ul className="doings">
        {owners.length === 1 && missing.map((way) => <Row key={way} href={to.result(way)} title={WAY_WORDS[way].make} text={WAY_WORDS[way].what} />)}
        <Row href={to.area('practise')} title="Practise with test cards" text={onlyRoot ? 'Spare cards and a test root. Nothing that others rely on is made.' : 'Spare cards and test keys. Nothing is published.'} />
      </ul>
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

function OwnerKeys({ owner, named }: { owner: Owner; named: boolean }) {
  const { groups } = owner;
  const [only] = groups;
  const keys = (group: KeyGroup) => (
    <>
      <Tiles owner={owner} group={group} />
      <AddKey owner={owner} group={group} />
    </>
  );
  if (!named) {
    return groups.map((group, i) => (
      <section className="way" key={i}>
        <h2>{WAY_WORDS[group.way].title}</h2>
        <Quiet>{groupState(group)}</Quiet>
        {wantsService(group) ? (
          <>
            <SignNext owner={owner} />
            <Tiles owner={owner} group={group} />
          </>
        ) : (
          keys(group)
        )}
      </section>
    ));
  }
  return (
    <section className="owner">
      <h2>
        <T>{owner.name}</T>
      </h2>
      {only && groups.length === 1 ? (
        <>
          <Quiet>{groupLine(only)}</Quiet>
          {keys(only)}
        </>
      ) : (
        <div className="ways">
          {groups.map((group, i) => (
            <section className="way" key={i}>
              <h3>
                <T>{groupLine(group)}</T>
              </h3>
              {keys(group)}
            </section>
          ))}
        </div>
      )}
    </section>
  );
}

/** One quiet link at the foot of both tabs. */
export const Foot = () => (
  <p className="foot">
    <a href={to.area('files')}>Files and settings</a>
  </p>
);
