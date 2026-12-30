// Signing an intermediate is not built yet. The button on "Your keys" leads here, and the page says what it will be.
import { to } from '../../lib/route';
import { Actions, Dashed, GoTo, H1, Lead } from '../../ui/bits';

export const Sign = () => (
  <section>
    <H1>Sign an intermediate.</H1>
    <Lead>Your root signs for the key of a service, so that the service can make its own certificates.</Lead>
    <Dashed>This page is not part of the app yet.</Dashed>
    <Actions>
      <GoTo to={to.keys}>Back to the first page</GoTo>
    </Actions>
  </section>
);
