// "sign/<owner>/root" and "sign/<owner>/root/<service>": the plan before a root signs an intermediate, the first time or again.
// The steps after "Start" are pages of the area "root".
import { useView } from '../../engine/context';
import { to } from '../../lib/route';
import { Actions, H1 } from '../../ui/bits';
import { BackTo } from '../../screens/BackTo';
import { GoalPage } from './Goal';
import { link } from './links';

export function SignPage({ rest }: { rest: string[] }) {
  const [owner = '', way = '', service] = rest;
  const { changes, owners } = useView();
  const keys = changes?.keys ?? [];
  const root = keys.find((k) => k.id === `${owner}/${way}-main` && k.way === 'root');
  const old = keys.find((k) => k.id === `${owner}/service-${service}`);
  // The program has no sheet for each key yet. Its root is the group "root" of an owner, and the plan is all that it needs.
  if (!changes && service === undefined && way === 'root' && owners.some((o) => o.id === owner && o.groups.some((g) => g.way === 'root'))) {
    return <GoalPage want={{ goal: 'sign', key: `${owner}/root-main` }} back={to.keys} />;
  }
  if (!root || (service !== undefined && !old)) {
    return (
      <section>
        <H1>This key is not here any more.</H1>
        <Actions>
          <BackTo to={to.keys} />
        </Actions>
      </section>
    );
  }
  return <GoalPage want={{ goal: 'sign', key: root.id, service }} back={link.key((old ?? root).id)} />;
}
