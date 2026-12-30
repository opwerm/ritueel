// Area "publish": the Publish page, the public key, where it is, GitHub by hand, the servers, and putting the cards away.
// The steps are named here, so that the plan can list them. Their pages are not built yet (see areas/publish).
import type { StepBase } from './types';

export type PublishRun = never;
export type PublishStep = StepBase & ({ kind: 'publish' } | { kind: 'public-key' } | { kind: 'put-away' });
export type PublishAct = never;
export type PublishLeft = never;
/** What this area asks beside the shared questions: the one yes that names every server before a send. */
export type PublishAsk = never;
