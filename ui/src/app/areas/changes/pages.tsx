// The small pages of this area: which key to add, practise, files and settings, and opening keys that were made before.
import { useEngine, useView } from '../../engine/context';
import type { ChangesView } from '../../engine/changes';
import type { Place } from '../../engine/types';
import { swapTo, to } from '../../lib/route';
import { WAYS, WAY_WORDS } from '../../lib/words';
import { Actions, Button, Dashed, GoTo, H1, Lead } from '../../ui/bits';
import { Mono, T } from '../../ui/T';
import { GoalPage } from './Goal';
import { link } from './links';
import { Facts, Pick } from './Sheet';
import { kickerOf } from './words';

/** "add/<owner>/<way>": a new key below a main key. */
export function AddPage({ rest }: { rest: string[] }) {
  const { owners, changes } = useView();
  const [id = '', way, page] = rest;
  const owner = owners.find((o) => o.id === id);
  const group = owner?.groups.find((g) => g.way === way);
  const main = changes?.keys.find((k) => k.kind === 'top' && k.way === 'gpg' && k.id.startsWith(`${id}/`));
  const back = (
    <Actions>
      <GoTo to={to.keys}>Back</GoTo>
    </Actions>
  );
  if (owner && group?.way === 'gpg' && changes && main) {
    if (page === 'plan') return <GoalPage want={{ goal: 'add-card', key: main.id }} back={link.add(id, 'gpg')} />;
    return (
      <section>
        <p className="kicker">
          <T>{kickerOf('gpg', owners.length > 1 ? owner.name : undefined)}</T>
        </p>
        <H1>Which key do you want to add?</H1>
        <Lead>Your main key signs for it. Your other keys stay as they are.</Lead>
        <ul className="pick">
          <Pick to={link.add(id, 'gpg', 'plan')} thing={changes.nextDay} title="A day-to-day card" text="It signs, logs in and opens mail. You need a new card." />
          <Pick
            to={link.signingKey(id, 'gpg')}
            thing={{ name: 'sign', kind: 'cloud', role: 'sign', colour: 'teal' }}
            title="A signing key in a cloud key service"
            text="It signs only, without a person, for the workflow that you allow. Login and mail stay on your card."
          />
        </ul>
        {back}
      </section>
    );
  }
  return (
    <section>
      <H1>Add a key.</H1>
      <Dashed>This page is not part of the app yet.</Dashed>
      {back}
    </section>
  );
}

/** "practise/<way>": the same steps with test cards. */
export function PractisePage({ rest }: { rest: string[] }) {
  const { owners } = useView();
  const has = owners.flatMap((o) => o.groups.map((g) => g.way));
  const way = WAYS.find((w) => w === rest[0]) ?? WAYS.find((w) => has.includes(w)) ?? 'gpg';
  return (
    <>
      <GoalPage want={{ goal: 'practise', way }} back={to.keys} />
      <p className="quiet practise">
        Practise something else:{' '}
        {WAYS.filter((w) => w !== way).map((w, i) => (
          <span key={w}>
            {i > 0 && ', '}
            <a className="linkbtn" href={link.practise(w)}>
              {WAY_WORDS[w].choice}
            </a>
          </span>
        ))}
        .
      </p>
    </>
  );
}

/* ---- files and settings ---- */

const Path = ({ children }: { children: string }) => <Mono>{children}</Mono>;

export function FilesPage() {
  const { changes } = useView();
  if (!changes) return null;
  const { folders, settings, backups, done, keys } = changes;
  const published = keys.find((k) => k.kind === 'top' && k.way !== 'root');
  const many = folders.length > 1;
  return (
    <section>
      <H1>Files and settings.</H1>
      <Lead>Where ritueel keeps its files, where the key servers are, and what was done. No key can be changed here.</Lead>
      <h2 className="dh">Where the files are</h2>
      <ul className="plainlist">
        {folders.map(({ owner, path }, i) => (
          <li key={i}>
            {many ? <T>{`${owner}: folder `}</T> : 'Your keys: folder '}
            <Path>{path}</Path>
            {many ? '.' : ', locked with your passphrase.'}
          </li>
        ))}
        {many && <li>Each folder is locked with your passphrase. Nothing of one owner is in the folder of another.</li>}
        <li>
          The list of your owners, the names of your cards and these settings: <Path>{settings}</Path>. No key is in it.
        </li>
        {folders.length > 0 && (
          <li>
            <T>{`Backup in ${backups.join(' and ')}.`}</T>
          </li>
        )}
      </ul>
      <p className="quiet">
        Do you have keys that ritueel made before, on another computer or in a backup?{' '}
        <a className="linkbtn" href={link.open}>
          Open keys that I made before
        </a>
      </p>
      {published && (
        <>
          <h2 className="dh">Key servers</h2>
          <p className="quiet">
            {`ritueel publishes a GPG key to key servers. One list for this computer${many ? ', for every owner' : ''}. You see and change it on the Publish page of a key.`}
          </p>
          <p>
            <GoTo small to={link.publish(published.id)}>
              Open Publish
            </GoTo>
          </p>
        </>
      )}
      <h2 className="dh">What was done</h2>
      <ul className="plainlist">
        {done.map(({ day, text }, i) => (
          <li key={i}>
            <T>{`${day}. ${text}`}</T>
          </li>
        ))}
        {!done.length && <li>Nothing yet.</li>}
      </ul>
      <Actions>
        <GoTo to={to.keys}>Back</GoTo>
      </Actions>
    </section>
  );
}

/* ---- keys that ritueel made before ---- */

const LIVES: Record<Place, string> = { cards: 'on root cards', cloud: 'in a cloud key service', file: 'in a locked file' };

export function OpenPage() {
  const { changes } = useView();
  return changes ? <OpenKeys changes={changes} /> : null;
}

function OpenKeys({ changes: { found, settings } }: { changes: ChangesView }) {
  const engine = useEngine();
  return (
    <section>
      <H1>Open keys that I made before.</H1>
      <Lead>
        For keys that ritueel made before: on another computer, or in a backup. Choose their folder. ritueel reads it and adds its owner to your list. It changes nothing in the folder.
      </Lead>
      <ul className="places">
        <li>
          <b>Folder</b>
          <span className="small">
            <Mono>{found?.folder ?? 'none chosen'}</Mono>
          </span>
          <Button small onClick={() => void engine.act({ do: 'open-folder' })}>
            {found ? 'Change' : 'Choose a folder'}
          </Button>
        </li>
      </ul>
      {found && (
        <>
          <h2 className="dh" data-say="">
            ritueel found one owner in this folder.
          </h2>
          <Facts
            rows={[
              ['Owner', found.owner],
              ['Keys', found.keys],
              ['Lives', LIVES[found.place]],
              ['Valid until', found.until],
            ]}
          />
          <p className="quiet">
            The folder stays where it is. ritueel only adds it to its list in <Path>{settings}</Path>.
          </p>
        </>
      )}
      <Actions>
        {found && (
          <Button
            tone="main"
            onClick={() => {
              void engine.act({ do: 'open-keys' });
              swapTo(to.keys);
            }}
          >
            Open these keys
          </Button>
        )}
        <GoTo to={to.keys}>Back</GoTo>
      </Actions>
    </section>
  );
}
