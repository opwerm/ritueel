// The lines of "Left to do" about keys and cards that exist. Each one leads to a page. With several owners it names its owner.
import type { ReactNode } from 'react';
import type { ChangesLeft } from '../../engine/changes';
import { useEngine } from '../../engine/context';
import { useLabel } from '../../lib/useLabel';
import { to } from '../../lib/route';
import { Button, GoTo, OutLink } from '../../ui/bits';
import { Mono, T } from '../../ui/T';
import { TaskBox } from '../first/left';
import { link } from './links';
import { oldWords } from './words';

type LeftOf<K extends ChangesLeft['kind']> = { left: Extract<ChangesLeft, { kind: K }> };

const Line = ({ owner, to, button, other, children }: { owner?: string; to: string; button: string; other?: ReactNode; children: ReactNode }) => (
  <>
    {owner && (
      <p className="mt-3.5 mb-1 text-label font-semibold tracking-[.02em] text-dim">
        <T>{owner}</T>
      </p>
    )}
    <TaskBox
      button={
        <>
          <GoTo tone="main" small to={to}>
            {button}
          </GoTo>
          {other}
        </>
      }
    >
      {children}
    </TaskBox>
  </>
);

const Name = ({ children }: { children: string }) => (
  <b>
    <Mono>{children}</Mono>
  </b>
);

/** "old main key root-a", "old root keys root-a and root-b", "old GPG key". */
function OldName({ left: { way, names, brought } }: LeftOf<'old-key-day' | 'old-key-due'>) {
  const { word } = oldWords(way, names.length, brought);
  return (
    <>
      old {word}
      {!brought &&
        names.map((name, i) => (
          <span key={name}>
            {i > 0 ? ' and ' : ' '}
            <Name>{name}</Name>
          </span>
        ))}
    </>
  );
}

export const DayLine = ({ left }: LeftOf<'old-key-day'>) => (
  <Line owner={left.owner} to={link.key(left.key, 'day')} button="Choose the day">
    Choose the day to end your <OldName left={left} />
    {`. Until that day ${oldWords(left.way, left.names.length, left.brought).until}.`}
  </Line>
);

export const DueLine = ({ left }: LeftOf<'old-key-due'>) => (
  <Line owner={left.owner} to={link.key(left.key, 'end')} button="End the old key">
    {left.past ? 'The day to end your ' : 'Today is the day to end your '}
    <OldName left={left} />
    {left.past ? ` was ${left.day}.` : '.'}
  </Line>
);

export const NoDayCardLine = ({ left }: LeftOf<'no-day-card'>) => (
  <Line to={link.add(left.key.split('/')[0] ?? '', 'gpg', 'plan')} button="Add a day-to-day card">
    You have no day-to-day card. Without one you cannot sign, log in or open mail.
  </Line>
);

export function LoginLine({ left }: LeftOf<'old-login'>) {
  const engine = useEngine();
  const label = useLabel();
  return (
    <TaskBox
      button={
        <Button tone="main" small onClick={() => void engine.act({ do: 'login-off', card: left.card })}>
          It is done
        </Button>
      }
    >
      {'Take the old login key of '}
      <Name>{label(left.card)}</Name>
      {' off GitHub and off each server.'}
      <span className="block text-small text-dim">
        <OutLink to={{ page: 'github', kind: 'keys' }} />
      </span>
    </TaskBox>
  );
}

export const SoonLine =({ left }: LeftOf<'service-soon'>) => (
  <Line owner={left.owner} to={link.sign(left.key, left.name)} button="Renew its certificate">
    {'The certificate of '}
    <Name>{left.name}</Name>
    {` ends soon, on ${left.until}.`}
  </Line>
);

/** A GPG key has a Publish page to lead to. A root is not published: its list goes to the machines by hand. */
export const PublishEndedLine = ({ left }: LeftOf<'publish-ended'>) => (
  <TaskBox
    button={
      left.publish ? (
        <GoTo tone="main" small to={to.area('publish', ...left.publish.split('/'))}>
          Open Publish
        </GoTo>
      ) : null
    }
  >
    {left.key === 'gpg'
      ? 'Publish your new public key where others get it. Until then they still use the key that ended.'
      : 'Give the new root list to every machine that trusts your root. Until then it still trusts the key that ended.'}
  </TaskBox>
);

/** The main keys that a new pair replaced are ended after the last day of the overlap, with the command: this window does not end them. */
export const EndReplacedLine = ({ left: { card, key, name, day } }: LeftOf<'end-replaced'>) => (
  <TaskBox button={null}>
    <T>{`After ${day}, end your old main keys. Keep ${card} until then.`}</T>
    {[key, ...(name ? [name] : [])].map((label) => (
      <span className="block" key={label}>
        <Mono>{`ritueel --dir DIR revoke ${label} --reason superseded --material FILE`}</Mono>
      </span>
    ))}
    <span className="block">
      <Mono>ritueel --dir DIR keys publish</Mono>
    </span>
    <T>DIR is the folder of your keys, and FILE the “superseded” file of that key.</T>
  </TaskBox>
);

/** The end of a key that stopped half way comes before all other work with these keys. Only the same end finishes it, on its own page.
 *  When the files do not say why the key ends, the person says it here: each of the two pages keeps its reason for ever. */
export function StoppedLine({ left: { why, key, card, on = '', either, owner } }: LeftOf<'end-stopped'>) {
  const label = useLabel();
  const says = (
    <>
      {'The end of '}
      {card ? (
        <>
          {'the key on '}
          <Name>{label(card)}</Name>
        </>
      ) : (
        'your old GPG key'
      )}
      {' stopped half way. Nothing else can be done with these keys until it is finished.'}
      {why === 'elsewhere' && ' This window cannot finish it: the command ritueel revoke does.'}
      {either && (
        <>
          {' Its files do not say why the key ends, so you say it. The record keeps what you say for ever.'}
          <span className="block">Lost or stolen: somebody else may have the key.</span>
          <span className="block">Only replaced: another key took its place, and nothing was wrong with it.</span>
        </>
      )}
      <span className="block text-small text-dim">If another copy of this folder is newer, use that one instead.</span>
    </>
  );
  const page = why === 'lost' ? on && link.card(on, 'lost') : why !== 'elsewhere' && key && link.key(key, why, ...(on ? [on] : []));
  if (!page) return <TaskBox button={null}>{says}</TaskBox>;
  const replaced = either && key && (
    <GoTo small to={link.key(key, 'end', on)}>
      It was only replaced
    </GoTo>
  );
  return (
    <Line owner={owner} to={page} button={either ? 'It is lost or stolen' : 'Finish it'} other={replaced}>
      {says}
    </Line>
  );
}

export function BehindLine({ left }: LeftOf<'card-behind'>) {
  const label = useLabel();
  return (
    <Line owner={left.owner} to={link.card(left.card, 'up')} button="Bring it up to date">
      <Name>{label(left.name)}</Name>
      {` has no ${left.lacks}. It was not there at the last renewal.`}
    </Line>
  );
}
