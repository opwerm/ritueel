// An address of the app whose page is not built yet, and an address that does not exist.
import { to } from '../lib/route';
import { Actions, Dashed, GoTo, H1 } from '../ui/bits';

export const NotYet = ({ title = 'This page is not here yet.' }: { title?: string }) => (
  <section>
    <H1>{title}</H1>
    <Dashed>This page is not part of the app yet.</Dashed>
    <Actions>
      <GoTo to={to.keys}>Back to the first page</GoTo>
    </Actions>
  </section>
);
