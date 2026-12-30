// "sign/<owner>/root" and "sign/<owner>/root/<service>": the plan before a root signs an intermediate, the first time or again.
// The steps after "Start" are pages of the area "root".
import { useView } from '../../engine/context';
import { to } from '../../lib/route';
import { Actions, GoTo, H1 } from '../../ui/bits';
import { GoalPage } from './Goal';
import { link } from './links';

export function SignPage({ rest }: { rest: string[] }) {
  const [owner = '', way = '', service] = rest;
  const keys = useView().changes?.keys ?? [];
  const root = keys.find((k) => k.id === `${owner}/${way}-main` && k.way === 'root');
  const old = keys.find((k) => k.id === `${owner}/service-${service}`);
  if (!root || (service !== undefined && !old)) {
    return (
      <section>
        <H1>This key is not here any more.</H1>
        <Actions>
          <GoTo to={to.keys}>Back</GoTo>
        </Actions>
      </section>
    );
  }
  return <GoalPage want={{ goal: 'sign', key: root.id, service }} back={link.key((old ?? root).id)} />;
}
