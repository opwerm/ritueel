// The page of a certificate root: what it is, where its keys live, until when, and what can happen to them. What happens after
// a click belongs to the area "changes": the addresses are written here, and until those pages exist the app says so.
import { Fragment, type ReactNode } from 'react';
import { Art } from '../../draw/Art';
import { useView } from '../../engine/context';
import type { RootFacts } from '../../engine/root';
import { to } from '../../lib/route';
import { list } from '../../lib/words';
import { NotYet } from '../../screens/NotYet';
import { Actions, GoTo, H1 } from '../../ui/bits';
import { Mono, said, T } from '../../ui/T';

const lives = ({ place, keys }: RootFacts) =>
  ({ cards: `on the root cards ${list(keys.map((k) => k.name))}. Both keys are valid`, cloud: 'in a cloud key service', file: 'in a locked file on this computer' })[place];

const RENEW: Record<RootFacts['place'], string> = {
  cards: 'The same keys on the same cards, with a later last day. You need one root card and its PIN. About 10 minutes.',
  cloud: 'The same key, with a later last day. You need the sign-in to your cloud account. About 5 minutes.',
  file: 'The same key, with a later last day. You need your passphrase. About 5 minutes.',
};

const Row = ({ href, title, text }: { href: string; title: string; text: string }) => (
  <li>
    <a className="row" href={href}>
      <span className="row-t">
        <T>{title}</T>
      </span>
      <span className="row-d">
        <T>{text}</T>
      </span>
    </a>
  </li>
);

export function Sheet({ rest: [ownerId] }: { rest: string[] }) {
  const { owners } = useView();
  const owner = owners.find((o) => o.id === ownerId);
  const group = owner?.groups.find((g) => g.way === 'root');
  const root = group?.root;
  if (!owner || !root) return <NotYet />;
  const both = root.keys.length > 1;
  const onCards = root.place === 'cards';
  const facts: [string, ReactNode][] = [
    ['What it is', both ? 'The keys that your machines trust. They sign for the keys of your services.' : 'The key that your machines trust. It signs for the keys of your services.'],
    ['Name', `“${group.name}”`],
    ['Lives', lives(root)],
    ['Valid until', `${root.until}. Each yearly renewal extends it`],
    ['Next', root.out.length ? `Put ${list(root.out)} in ${root.out.length > 1 ? 'their places' : 'its place'}` : `Renew by ${root.renewBy}`],
    [
      both ? 'Fingerprints' : 'Fingerprint',
      root.keys.map((key, i) => (
        <Fragment key={i}>
          {i > 0 && <br />}
          {both && <T>{`${key.name} `}</T>}
          <span className="small">
            <Mono>{key.fingerprint}</Mono>
          </span>
        </Fragment>
      )),
    ],
    ['Root certificate', `saved in ${root.savedIn}. ${both ? 'It holds both root keys. ' : ''}ritueel cannot see which machines have it`],
  ];
  return (
    <section>
      <p className="kicker">Your certificate root</p>
      <H1>{both ? 'Your root keys.' : 'Your root key.'}</H1>
      <div className="sheetpage">
        <div>
          <div className="arts">
            {group.tiles.flatMap((tile) => tile.things).map((thing, i) => (
              <Art key={i} thing={thing} />
            ))}
          </div>
          <dl className="facts">
            {facts.map(([name, what]) => (
              <Fragment key={name}>
                <dt>{name}</dt>
                <dd>{said(what)}</dd>
              </Fragment>
            ))}
          </dl>
        </div>
        <div>
          <h2>What do you want to do?</h2>
          <ul className="doings">
            <Row href={to.area('renew', owner.id, 'root')} title="Renew for a year" text={RENEW[root.place]} />
            {onCards &&
              root.keys.map(({ name }) => (
                <Row
                  key={name}
                  href={to.area('lost', owner.id, name)}
                  title={`${name} is lost or stolen`}
                  text={`One card is gone. ritueel ends its root key, and a new card gets a second root key beside ${list(root.keys.filter((k) => k.name !== name).map((k) => k.name))}.`}
                />
              ))}
            <Row
              href={to.area('replace', owner.id, 'root')}
              title="Make a new root key"
              text={`In the same kind of place or in another one. ${both ? 'The old keys stay where they are until you end them' : 'The old key stays where it is until you end it'}, on a day that you choose.`}
            />
          </ul>
        </div>
      </div>
      <Actions>
        <GoTo to={to.keys}>Back</GoTo>
      </Actions>
    </section>
  );
}
