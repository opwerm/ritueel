// "Look for older copies" and "Keys we found": who is asked, the day-to-day keys in the copies, what the person says about
// each, and the one plan from it. The button starts that plan as a goal of its own; the yes comes there, with the name.
import type { FoundIn, FoundKey, Older, PublishFacts } from '../../engine/publish';
import { useEngine } from '../../engine/context';
import { to } from '../../lib/route';
import { list } from '../../lib/words';
import { Button, GoTo, Note, Quiet, Radios } from '../../ui/bits';
import { Lines, P } from './parts';

const HEADS: Record<FoundIn, string> = {
  'on-a-card': 'Keys on a card you have',
  'place-unknown': 'Still valid, and ritueel does not know where the key is',
  'only-on-github': 'Still valid, and only in the list on GitHub',
  ended: 'Already ended',
};

const ORDER = Object.keys(HEADS) as FoundIn[];

const named = ({ name, key }: FoundKey) => `${name}, ${key}`;

function One({ id, one, at }: { id: string; one: FoundKey; at: number }) {
  const engine = useEngine();
  const { key, which, places, ends, own, made, why } = one;
  return (
    <div className="mb-4">
      <P>{named(one)}</P>
      <Quiet>{`Found at ${list(places)}.${ends ? ` It ends on ${ends}.` : ''}`}</Quiet>
      {!own && (
        <>
          <P>Your copy does not have it. Did you make this key? If you did not, somebody else can use your main key.</P>
          <Radios
            name={`made-${at}`}
            legend="Did you make it?"
            value={made === undefined ? '' : made ? 'yes' : 'no'}
            options={[
              { value: 'yes', label: 'I made it' },
              { value: 'no', label: 'I did not make it' },
            ]}
            onPick={(picked) => void engine.act({ do: 'publish-made', id, key, made: picked === 'yes' })}
            inline
          />
        </>
      )}
      {which !== 'ended' && (own || made) && (
        <Radios
          name={`say-${at}`}
          legend="What about this key?"
          value={why ?? ''}
          options={[
            { value: '', label: 'Leave it as it is' },
            { value: 'unused', label: 'I do not use it any more' },
            { value: 'lost', label: 'It is lost or stolen' },
          ]}
          onPick={(picked) => void engine.act({ do: 'publish-say', id, key, why: picked })}
        />
      )}
    </div>
  );
}

/** The lines of the plan. A main key that somebody else can use ends with all its keys, so nothing else is a step of its own. */
function planOf(keys: FoundKey[]): string[] {
  if (keys.some((one) => one.made === false)) return ['Somebody else can use your main key. All its keys end with it. The step for a stolen main key is not built in this window yet.'];
  return keys.flatMap((one) => {
    const lines = one.made ? [`Add to your public key: ${named(one)}. You say that you made it.`] : [];
    if (one.why) lines.push(`End ${named(one)}: ${one.why === 'lost' ? 'it is lost or stolen' : 'you do not use it any more'}.`);
    else if (!one.made && one.which !== 'ended') lines.push(`No answer yet about ${named(one)}. It stays as it is.`);
    return lines;
  });
}

function Found({ id, found: { silent, keys } }: { id: string; found: NonNullable<Older['found']> }) {
  const said = keys.some((one) => one.why || one.made !== undefined);
  return (
    <>
      {silent.map((server) => (
        <Note key={server}>{`${server} gave no answer. A key that only it has is not in this list.`}</Note>
      ))}
      {!keys.length && <P>No day-to-day key was found in the copies that were read.</P>}
      {ORDER.map((group) => {
        const here = keys.map((one, at) => ({ one, at })).filter(({ one }) => one.which === group);
        return (
          here.length > 0 && (
            <div key={group}>
              <p className="mb-2 font-semibold">{HEADS[group]}</p>
              {here.map(({ one, at }) => (
                <One key={at} id={id} one={one} at={at} />
              ))}
            </div>
          )
        );
      })}
      {said && (
        <>
          <p className="mb-2 font-semibold">The plan</p>
          <Lines lines={planOf(keys)} />
          {keys.every((one) => one.made !== false) && keys.some((one) => one.made || one.why) && (
            <p className="mb-3">
              {/* the plan has a page of its own, which says what it takes before anything starts */}
              <GoTo to={to.area('found', ...id.split('/'))}>Change my public key</GoTo>
            </p>
          )}
        </>
      )}
    </>
  );
}

export function OlderCopies({ facts: { id, github }, older: { asks, found } }: { facts: PublishFacts; older: Older }) {
  const engine = useEngine();
  const who = [...asks, ...(github.name ? ['GitHub'] : [])];
  return (
    <>
      {who.length ? (
        <>
          <P>{`ritueel asks ${list(who)}. Each of them sees which key is looked for, by its fingerprint, and your network address. No key is sent.`}</P>
          {github.name && <Quiet>GitHub sees your user name in place of the fingerprint.</Quiet>}
          <p className="mb-3">
            <Button small tone={found ? 'plain' : 'main'} onClick={() => void engine.act({ do: 'publish-older', id })}>
              {found ? 'Look again' : 'Look now'}
            </Button>
          </p>
        </>
      ) : (
        <P>No key server is on your list, so there is nobody to ask.</P>
      )}
      {found && <Found id={id} found={found} />}
    </>
  );
}
