// Area "publish": the one Publish page, as a step of a plan and on its own ("publish/<owner>/<tile>"), and its line of "Left to
// do". A signing key for a person ("signing-key/<owner>/<way>") is not built yet: its address says so.
// Its steps: engine/publish.ts. Its question: question/parts/publish.tsx. Its part of the made-up engine: try/parts/publish.ts.
import { createElement } from 'react';
import { NotYet } from '../../screens/NotYet';
import { area } from '../area';
import { PublishLine } from './left';
import { PublishPage, PublishStepPage } from './Publish';

const SigningKey = () => createElement(NotYet, { title: 'Make a signing key.' });

export const publish = area({ steps: { publish: PublishStepPage }, pages: { publish: PublishPage, 'signing-key': SigningKey }, left: { publish: PublishLine } });
