// The question of the area "publish": the one yes before a send. It names what is sent and every server that gets it.
import { useState, type ReactNode } from 'react';
import type { PublishAsk } from '../../engine/publish';
import { list } from '../../lib/words';
import { Actions, Check } from '../../ui/bits';
import { T } from '../../ui/T';
import type { QuestionParts } from '../part';

const WHAT: Record<PublishAsk['which'], (names: string[]) => string> = {
  first: () => 'my new keys',
  'new-main': () => 'my new main key',
  'new-day': (names) => `the keys of ${list(names)}`,
  'lost-card': () => 'what changed',
  changed: () => 'what changed',
  'found-keys': () => 'what changed',
  all:() => 'my public key',
};

/** Whether the box is ticked is no secret. A page that names other servers asks again, with an empty box. */
function Yes({ ask, error, children }: { ask: PublishAsk; error?: string; children: ReactNode }) {
  const [yes, setYes] = useState(false);
  return (
    <>
      <div className="mb-2.5">
        <Check big name="yes" checked={yes} onChange={setYes} error={yes ? undefined : error}>
          {`Yes: send ${WHAT[ask.which](ask.names)} to `}
          {ask.servers.map((name, i) => (
            <span key={name}>
              {i > 0 && (i === ask.servers.length - 1 ? ' and ' : ', ')}
              <b className="wrap-anywhere">
                <T>{name}</T>
              </b>
            </span>
          ))}
          . What is sent can never be taken back.
        </Check>
      </div>
      <Actions close>{children}</Actions>
    </>
  );
}

export const publish: QuestionParts = {
  send: {
    form: (ask, { errorOf, button, others }) => (
      <Yes ask={ask} error={errorOf('yes')}>
        {button()}
        {others}
      </Yes>
    ),
    problem: () => 'Tick the box to say yes.',
  },
};
