// The key servers: one closed row for each, with a tick that says whether the yes sends there, and a row to add one.
import type { ReactNode } from 'react';
import type { NotAdded, PublishFacts, PublishServer } from '../../engine/publish';
import { useEngine } from '../../engine/context';
import { Mark } from '../../draw/marks';
import { Button, Quiet, Tick, type OpenRow } from '../../ui/bits';
import { Lines, OneField, P } from './parts';
import { isDue } from './words';

const count = (n: number) => (n === 1 ? '1 difference' : `${n} differences`);

function stateOf({ which, lines, ticked }: PublishServer): Pick<OpenRow, 'state' | 'tone'> {
  const left = ticked === false ? ', left out' : '';
  switch (which) {
    case 'ok':
      return { state: 'Up to date', tone: 'ok' };
    case 'mail':
      return { state: 'Waits for your click in the mail', tone: 'due' };
    case 'silent':
      return { state: 'No answer', tone: 'due' };
    case 'refused':
      return { state: `It refused${left}`, tone: 'due' };
    case 'old':
      return { state: `${count(lines.length)}${left}`, tone: 'due' };
    case 'looking':
      return { state: 'Asking' };
    case 'unread':
      return { state: 'Answer not understood', tone: 'due' };
    case 'more':
      return { state: `It has more than your copy${left}`, tone: 'due' };
    default:
      return { state: `Your key is not there${left}`, tone: 'due' };
  }
}

const MAILS = 'After a send it mails each address in your key. Your address can be found there only after you click the link in that mail.';

function Says({ server }: { server: PublishServer }): ReactNode {
  const { name, which, lines, read, mails, says } = server;
  switch (which) {
    case 'ok':
      return <P>{read ? `ritueel read your key back from ${name}: it is the same as yours.` : 'This server has your newest public key.'}</P>;
    case 'mail':
      return (
        <P>{`${name} sent a mail to each address in your key. Your address can be found there only after you click the link in that mail. Until then others find your key there by its fingerprint only.`}</P>
      );
    case 'silent':
      return <P>{`${name} gave no answer. ritueel does not know whether your key is there, and sends nothing to it. Try again later.`}</P>;
    case 'refused':
      return <P>{`${name} did not take your key. ${says ? `It said: “${says}”.` : 'It did not say why.'} Nothing changed there. Tick the box to send once more.`}</P>;
    case 'looking':
      return <P>{`ritueel is asking ${name}.`}</P>;
    case 'unread':
      return <P>{`${name} gave an answer that ritueel cannot read. It does not know whether your key is there, and sends nothing to it.`}</P>;
    case 'more':
      return (
        <>
          <P>{`The copy on ${name} has something that yours does not have:`}</P>
          <Lines lines={lines} />
        </>
      );
    case 'old':
      return (
        <>
          <P>{`The copy on ${name} is older than your key:`}</P>
          <Lines lines={lines} />
          {mails && <P>{MAILS}</P>}
        </>
      );
    default:
      return <P>{`${name} has no copy of your key.${mails ? ` ${MAILS}` : ''}`}</P>;
  }
}

interface ServerProps {
  facts: PublishFacts;
  server: PublishServer;
  /** The step is finished: the ticks say nothing any more. */
  done: boolean;
  /** The person pressed "Take off the list" for this server. */
  leaving: boolean;
  leave: (name: string | undefined) => void;
  /** The row is gone. */
  onGone: () => void;
}

function Server({ facts: { id }, server, done, leaving, leave, onGone }: ServerProps) {
  const engine = useEngine();
  const { name, which, ticked } = server;
  const again = { mail: 'I clicked the link. Look again', silent: 'Ask again' }[which as string];
  return (
    <>
      <Says server={server} />
      <Lines lines={server.standby} />
      {isDue(server) && which !== 'refused' && !done && (
        <Quiet>{ticked ? 'It has a tick: your yes at the bottom sends there. Take the tick away to leave this server out.' : 'Left out: nothing is sent there. Tick the box to send there too.'}</Quiet>
      )}
      {again && (
        <p className="mb-3">
          <Button small tone="main" onClick={() => void engine.act({ do: 'publish-look', id, at: name })}>
            {again}
          </Button>
        </p>
      )}
      {leaving ? (
        <>
          <P>{`Keys that were sent stay on ${name}: nobody can take them back. ritueel only stops sending and looking there.`}</P>
          <div className="flex flex-wrap gap-3">
            <Button
              small
              onClick={() => {
                onGone();
                void engine.act({ do: 'publish-off', id, server: name });
              }}
            >
              Take it off
            </Button>
            <Button small onClick={() => leave(undefined)}>
              Keep it
            </Button>
          </div>
        </>
      ) : (
        <Button small onClick={() => leave(name)}>
          Take off the list
        </Button>
      )}
    </>
  );
}

function TickOf({ facts: { id }, server, done }: Pick<ServerProps, 'facts' | 'server' | 'done'>) {
  const engine = useEngine();
  const { name, which, ticked } = server;
  if (which === 'ok') return <Mark name="tick" />;
  if (ticked === undefined || (done && which !== 'refused')) return null;
  return <Tick checked={ticked} onChange={(on) => void engine.act({ do: 'publish-tick', id, server: name, on })} label={`Send to ${name}`} />;
}

/** The row of a server is known by its place in the list: a name from outside is drawn as text only, never as an id. */
export const serverRow = (at: number) => `server-${at}`;

export const serverRows = ({ facts, ...rest }: Omit<ServerProps, 'server' | 'leaving'> & { leaving?: string }): OpenRow[] =>
  facts.servers.map((server, at) => ({
    id: serverRow(at),
    title: server.name,
    ...stateOf(server),
    tick: <TickOf facts={facts} server={server} done={rest.done} />,
    body: <Server {...rest} facts={facts} server={server} leaving={rest.leaving === server.name} />,
  }));

const REFUSED: Record<NotAdded, (name: string) => string> = {
  form: () => 'Type the address of a key server, like keys.example.org.',
  there: () => 'This server is on your list already.',
  silent: (name) => `ritueel got no answer from ${name}. It is not added.`,
  other: (name) => `${name} answered, but it is not a key server. It is not added.`,
};

export function AddServer({ facts: { id, owner, notAdded }, onSend }: { facts: PublishFacts; onSend: (typed: string) => void }) {
  const engine = useEngine();
  return (
    <>
      <OneField
        id="server"
        label="Address of the key server"
        button="Add"
        placeholder="keys.example.org"
        error={notAdded && REFUSED[notAdded.why](notAdded.name)}
        onSend={(address) => {
          onSend(address);
          void engine.act({ do: 'publish-add', id, address });
        }}
      />
      <Quiet>
        {`ritueel asks the server first, and adds it only after it answered. A server that is not on your list gets no key. One list for this computer${owner ? ', for every owner' : ''}.`}
      </Quiet>
    </>
  );
}
