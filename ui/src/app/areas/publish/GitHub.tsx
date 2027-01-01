// GitHub, by hand: ritueel never signs in there. The person gets a link, a short manual and a button that copies the key. With
// the name of the person ritueel reads the public list of that name, and says whether the key is there.
import { useState, type ReactNode } from 'react';
import { isGitHubName, type GitHubEntry, type PublishFacts } from '../../engine/publish';
import { useEngine } from '../../engine/context';
import { Button, DoneLine, Quiet, type OpenRow } from '../../ui/bits';
import { Mono, said, T } from '../../ui/T';
import { Lines, OneField, Out, P, Take } from './parts';

const count = (n: number) => (n === 1 ? '1 difference' : `${n} differences`);
const WORDS = {
  gpg: { row: 'GitHub, GPG key', key: 'public key', copy: 'Copy the public key', took: 'key', page: 'GPG', at: 'github' },
  ssh: { row: 'GitHub, login key', key: 'login key', copy: 'Copy the login key', took: 'login-key', page: 'SSH', at: 'github-login' },
} as const;

const Steps = ({ children }: { children: ReactNode }) => <ol className="mt-1.5 mb-3 max-w-[620px] list-none [counter-reset:by-hand]">{children}</ol>;
const Step = ({ say, children }: { say: ReactNode; children?: ReactNode }) => (
  <li className="grid grid-cols-[30px_minmax(0,1fr)] gap-x-2 border-t border-line py-2.5 [counter-increment:by-hand] before:font-semibold before:text-dim before:content-[counter(by-hand)]">
    <div>
      <p className={children ? 'mb-1.5' : ''}>{said(say)}</p>
      {children}
    </div>
  </li>
);

function Manual({ facts, kind, entry }: { facts: PublishFacts; kind: 'gpg' | 'ssh'; entry: GitHubEntry }) {
  const { key, copy, took, page } = WORDS[kind];
  const ssh = kind === 'ssh';
  return (
    <>
      <Steps>
        {entry.remove && (
          <Step
            say={
              <>
                {`GitHub cannot change a key. Open your keys there, and delete the entry ${ssh ? 'of ' : 'with the key ID '}`}
                {ssh ? <T>{entry.remove}</T> : <Mono>{entry.remove}</Mono>}
                {`. Leave the other entries${ssh ? '' : ': an older main key has another ID'}.`}
              </>
            }
          >
            <Out to={{ page: 'github', kind: 'keys' }}>Open GitHub: your keys</Out>
          </Step>
        )}
        {facts.noCopy && !ssh ? (
          <Step say="Save the public key file, open it, and copy all its text.">
            <Take facts={facts} kind="file">
              Save the public key file
            </Take>
            {facts.took?.kind === 'file' && (
              <div className="mt-2 -mb-[1em]">
                <DoneLine>{`Saved: ${facts.file}, in your folder Documents.`}</DoneLine>
              </div>
            )}
          </Step>
        ) : (
          <Step say={`Copy your ${key}.`}>
            <Take facts={facts} kind={took}>
              {copy}
            </Take>
            {facts.took?.kind === took && (
              <div className="mt-2 -mb-[1em]">
                <DoneLine>Copied.</DoneLine>
              </div>
            )}
          </Step>
        )}
        <Step say={`Open the page of GitHub for a new ${page} key. There: paste, press “Add ${page} key”, and confirm that it is you.`}>
          <Out to={{ page: 'github', kind }}>{`Open GitHub: new ${page} key`}</Out>
        </Step>
        <Step
          say={
            entry.which === 'ask'
              ? 'Then give your name on GitHub below. ritueel reads the public list of that name, and says whether the key is there.'
              : 'Then let ritueel look again, with the button below.'
          }
        />
      </Steps>
      <Quiet>ritueel never signs in to GitHub.</Quiet>
    </>
  );
}

/** `kind` is part of the id of the field: both rows are in the page at once. */
function NameForm({ facts: { id }, kind }: { facts: PublishFacts; kind: 'gpg' | 'ssh' }) {
  const engine = useEngine();
  const [wrong, setWrong] = useState(false);
  return (
    <>
      <OneField
        id={`github-name-${kind}`}
        label="Your name on GitHub"
        button="Save the name"
        error={wrong ? 'Type your name on GitHub, like example-person.' : undefined}
        onSend={(name) => {
          setWrong(!isGitHubName(name));
          if (isGitHubName(name)) void engine.act({ do: 'publish-github', id, name });
        }}
      />
      <Button small onClick={() => void engine.act({ do: 'publish-github-use', id, used: false })}>
        I do not use GitHub
      </Button>
    </>
  );
}

function Body({ facts, kind, entry }: { facts: PublishFacts; kind: 'gpg' | 'ssh'; entry: GitHubEntry }) {
  const engine = useEngine();
  const { id, github } = facts;
  const { key, at } = WORDS[kind];
  const change = (
    <p className="mt-3 mb-0">
      <Button small onClick={() => void engine.act({ do: 'publish-github', id, name: '' })}>
        Change the name
      </Button>
    </p>
  );
  if (entry.which === 'ok') {
    return (
      <>
        <P>{`GitHub has your newest ${key}. ritueel read the public list of ${github.name}. It cannot see whose account that is.`}</P>
        {change}
      </>
    );
  }
  if (entry.which === 'looking') return <P>ritueel is asking GitHub.</P>;
  if (entry.which === 'silent' || entry.which === 'unread') {
    return (
      <>
        <P>{entry.which === 'silent' ? 'GitHub gave no answer. ritueel does not know whether your key is there.' : 'GitHub gave an answer that ritueel cannot read.'}</P>
        <Button small tone="main" onClick={() => void engine.act({ do: 'publish-look', id, at })}>
          Ask again
        </Button>
        {change}
      </>
    );
  }
  if (entry.which === 'more') {
    return (
      <>
        <P>{`The copy in the public list of ${github.name} has something that yours does not have:`}</P>
        <Lines lines={entry.lines} />
        {change}
      </>
    );
  }
  return (
    <>
      {entry.which === 'none' &&<P>{`Your ${key} is not in the public list of ${github.name}.`}</P>}
      {entry.which === 'old' && (
        <>
          <P>{`The copy in the public list of ${github.name} is older than your key:`}</P>
          <Lines lines={entry.lines} />
        </>
      )}
      <Manual facts={facts} kind={kind} entry={entry} />
      {entry.which === 'ask' ? (
        <NameForm facts={facts} kind={kind} />
      ) : (
        <div className="flex flex-wrap gap-3">
          <Button small tone="main" onClick={() => void engine.act({ do: 'publish-look', id, at })}>
            I did it. Look again
          </Button>
          <Button small onClick={() => void engine.act({ do: 'publish-github', id, name: '' })}>
            Change the name
          </Button>
        </div>
      )}
    </>
  );
}

function stateOf({ which, lines }: GitHubEntry): Pick<OpenRow, 'state' | 'tone'> {
  if (which === 'ok') return { state: 'Up to date', tone: 'ok' };
  if (which === 'ask') return { state: 'By hand, with a link' };
  if (which === 'looking') return { state: 'Asking' };
  if (which === 'silent') return { state: 'No answer', tone: 'due' };
  if (which === 'unread') return { state: 'Answer not understood', tone: 'due' };
  if (which === 'more') return { state: 'It has more than your copy', tone: 'due' };
  return { state: which === 'old' ? count(lines.length) : 'Your key is not there', tone: 'due' };
}

function Unused({ facts: { id } }: { facts: PublishFacts }) {
  const engine = useEngine();
  return (
    <>
      <P>ritueel does not look at GitHub, and does not remind you of it.</P>
      <Button small onClick={() => void engine.act({ do: 'publish-github-use', id, used: true })}>
        I use GitHub
      </Button>
    </>
  );
}

export function gitHubRows(facts: PublishFacts): (OpenRow & { done?: boolean })[] {
  const { unused, gpg, login } = facts.github;
  if (unused) return [{ id: 'github', title: 'GitHub', state: 'you do not use it', body: <Unused facts={facts} /> }];
  const purpose = {
    gpg: facts.way === 'software' ? 'so that GitHub shows what you sign as “Verified”' : 'so that your commits show “Verified”',
    ssh: 'so that you can push and log in with your day-to-day card',
  };
  const row = (kind: 'gpg' | 'ssh', entry: GitHubEntry) => ({
    id: WORDS[kind].at,
    title: WORDS[kind].row,
    purpose: purpose[kind],
    ...stateOf(entry),
    done: entry.which === 'ok',
    body: (
      <>
        <Lines lines={entry.standby} />
        <Body facts={facts} kind={kind} entry={entry} />
      </>
    ),
  });
  return [row('gpg', gpg), ...(login ? [row('ssh', login)] : [])];
}
