// The small pages of this area: which key to add, practise, files and settings, and opening keys that were made before.
import { useState, type ReactNode } from 'react';
import { useEngine, useView } from '../../engine/context';
import type { ChangesView } from '../../engine/changes';
import type { Place } from '../../engine/types';
import { swapTo, to } from '../../lib/route';
import { WAYS, WAY_WORDS } from '../../lib/words';
import { Actions, Button, Dashed, GoTo, H1, Lead, OutLink, Quiet, TextLink } from '../../ui/bits';
import { H2, Kicker, LINES, PlaceList, PlaceRow } from '../../ui/layout';
import { Mono, said } from '../../ui/T';
import { BackTo } from '../../screens/BackTo';
import { GoalPage } from './Goal';
import { link } from './links';
import { Facts, Pick, Picks } from './Sheet';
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
      <BackTo to={to.keys} />
    </Actions>
  );
  if (owner && group?.way === 'gpg' && changes && main) {
    if (page === 'plan') return <GoalPage want={{ goal: 'add-card', key: main.id }} back={link.add(id, 'gpg')} />;
    return (
      <section>
        <Kicker>{kickerOf('gpg', owners.length > 1 ? owner.name : undefined)}</Kicker>
        <H1>Which key do you want to add?</H1>
        <Lead>Your main key signs for it. Your other keys stay as they are.</Lead>
        <Picks>
          <Pick to={link.add(id, 'gpg', 'plan')} thing={changes.nextDay} title="A day-to-day card" text="It signs, logs in and opens mail. You need a new card." />
          <Pick
            to={link.signingKey(id, 'gpg')}
            thing={{ name: 'sign', kind: 'cloud', role: 'sign', colour: 'teal' }}
            title="A signing key in a cloud key service"
            text="It signs only, without a person, for the workflow that you allow. Login and mail stay on your card."
          />
        </Picks>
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

/** "found/<owner>/main": what to do with the keys that were found, which the Publish page asked about. */
export function FoundPage({ rest }: { rest: string[] }) {
  const id = rest.slice(0, 2).join('/');
  return <GoalPage want={{ goal: 'found-keys', key: id }} back={link.publish(id)} />;
}

/** "practise/<way>": the same steps with test cards. */
export function PractisePage({ rest }: { rest: string[] }) {
  const { owners } = useView();
  const has = owners.flatMap((o) => o.groups.map((g) => g.way));
  const way = WAYS.find((w) => w === rest[0]) ?? WAYS.find((w) => has.includes(w)) ?? 'gpg';
  return (
    <>
      <GoalPage want={{ goal: 'practise', way }} back={to.keys} />
      <div className="mt-6.5">
        <Quiet>
          No cards? You can try ritueel on its website, which needs none: <OutLink to={{ page: 'try' }} />
        </Quiet>
        <Quiet>
          Practise something else:{' '}
          {WAYS.filter((w) => w !== way).map((w, i) => (
            <span key={w}>
              {i > 0 && ', '}
              <TextLink to={link.practise(w)}>{WAY_WORDS[w].choice}</TextLink>
            </span>
          ))}
          .
        </Quiet>
      </div>
    </>
  );
}

/* ---- files and settings ---- */

const Path = ({ children }: { children: string }) => <Mono>{children}</Mono>;

/** The heading of a part of the page. The first one stands nearer to the lead above it. */
const Part = ({ first, children }: { first?: boolean; children: string }) => <H2 className={`${first ? 'mt-4.5' : 'mt-7.5'} mb-1.5 text-[1.25rem]`}>{children}</H2>;
/** Sentences, one below the other, with a line between them. */
const Lines = ({ children }: { children: ReactNode }) => <ul className="mb-[1.4em] max-w-[760px]">{children}</ul>;
const Line = ({ children }: { children: ReactNode }) => <li className={`${LINES} py-[7px] wrap-anywhere`}>{said(children)}</li>;

export function FilesPage() {
  const { changes, publish } = useView();
  if (!changes) return null;
  const { folders, settings, backups, done, keys } = changes;
  // Only a key that has a Publish page: ritueel publishes nothing of a software key on cards.
  const published = keys.find((k) => k.kind === 'top' && publish?.some((p) => p.id === k.id));
  const many = folders.length > 1;
  return (
    <section>
      <H1>Files and settings.</H1>
      <Lead>Where ritueel keeps its files, where the key servers are, and what was done. No key can be changed here.</Lead>
      <Part first>Where the files are</Part>
      <Lines>
        {folders.map(({ owner, path }, i) => (
          <Line key={i}>
            {many ? `${owner}: folder ` : 'Your keys: folder '}
            <Path>{path}</Path>
            {many ? '.' : ', locked with your passphrase.'}
          </Line>
        ))}
        {many && <Line>Each folder is locked with your passphrase. Nothing of one owner is in the folder of another.</Line>}
        <Line>
          The list of your owners, the names of your cards and these settings: <Path>{settings}</Path>. No key is in it.
        </Line>
        {backups.length > 0 && <Line>{`Backup in ${backups.join(' and ')}.`}</Line>}
      </Lines>
      <Quiet>
        Do you have keys that ritueel made before, on another computer or in a backup? <TextLink to={link.open}>Use my keys on another computer</TextLink>
      </Quiet>
      {published && (
        <>
          <Part>Key servers</Part>
          <Quiet>
            {`ritueel publishes a GPG key to key servers. One list for this computer${many ? ', for every owner' : ''}. You see and change it on the Publish page of a key.`}
          </Quiet>
          <p className="mb-[1em]">
            <GoTo small to={link.publish(published.id, 'files')}>
              Open Publish
            </GoTo>
          </p>
        </>
      )}
      <Part>What was done</Part>
      <Lines>
        {done.map(({ day, text }, i) => (
          <Line key={i}>{`${day}. ${text}`}</Line>
        ))}
        {!done.length && <Line>Nothing yet.</Line>}
      </Lines>
      <OffEntries />
      <Actions>
        <BackTo to={to.keys} />
      </Actions>
    </section>
  );
}

/** At the foot of the files, for each folder that can be taken off the list. */
function OffEntries() {
  const { changes } = useView();
  const engine = useEngine();
  const folders = changes?.folders.filter((folder) => folder.off) ?? [];
  return folders.map(({ path }) => (
    <p key={path} className="mb-2 wrap-anywhere">
      <Button
        small
        onClick={() => {
          void engine.act({ do: 'folder-off-look', path });
          window.location.hash = link.folderOff;
        }}
      >
        Take this folder off the list
      </Button>{' '}
      <Path>{path}</Path>
    </p>
  ));
}

/** "folder-off": what follows, then the way to the yes. The yes is given on the question page, never here. */
export function FolderOffPage() {
  const off = useView().changes?.off;
  const engine = useEngine();
  return (
    <section>
      <H1>{off?.done ? 'The folder is off the list.' : 'Take this folder off the list.'}</H1>
      {!off && <Quiet>Choose the folder on the page of the files.</Quiet>}
      {off && (
        <Lines>
          {(off.done ?? off.lines).map((line) => (
            <Line key={line}>{line}</Line>
          ))}
        </Lines>
      )}
      {off?.why && <Quiet say>{off.why}</Quiet>}
      {off && !off.why && !off.done && <Quiet>You say yes on the next page: you type a name there. Before that, nothing changes.</Quiet>}
      <Actions>
        {off && !off.why && !off.done && (
          <Button tone="danger" onClick={() => void engine.act({ do: 'folder-off' })}>
            Take this folder off the list
          </Button>
        )}
        <BackTo to={link.files} />
      </Actions>
    </section>
  );
}

/* ---- keys that ritueel made before ---- */

const LIVES: Record<Place, string> = { cards: 'on root cards', cloud: 'in a cloud key service', file: 'in a locked file' };

export function OpenPage() {
  const { changes } = useView();
  // a computer with no keys has no facts of keys yet, and this page is for it too
  return <OpenKeys changes={changes} />;
}

function OpenKeys({ changes }: { changes?: ChangesView }) {
  const { found, refused, settings } = changes ?? {};
  const engine = useEngine();
  const { cards } = useView();
  // What was opened just now: the page leads on to the day-to-day cards of it that can be used here.
  const [opened, setOpened] = useState<{ owner: string; days: string[] }>();
  if (opened && !found) {
    const usable = opened.days.filter((name) => cards.some((card) => card.name === name && card.use));
    return (
      <section>
        <H1>Your keys are on your list.</H1>
        <Lead>{`ritueel added the folder of ${opened.owner}. It changed nothing in it.`}</Lead>
        {usable.map((name) => (
          <p key={name} className="mb-2">
            <TextLink to={to.area('use', name)}>{`Use ${name} on this computer`}</TextLink>
          </p>
        ))}
        <Actions>
          <BackTo to={to.keys} />
        </Actions>
      </section>
    );
  }
  return (
    <section>
      <H1>Use my keys on another computer.</H1>
      <Lead>
        For keys that ritueel made before: on another computer, or in a backup. Choose their folder. ritueel reads it and adds its owner to your list. It changes nothing in the folder.
      </Lead>
      <PlaceList>
        <PlaceRow
          name="Folder"
          button={
            <Button small onClick={() => void engine.act({ do: 'open-folder' })}>
              {found ? 'Change' : 'Choose a folder'}
            </Button>
          }
        >
          <Mono>{found?.folder ?? 'none chosen'}</Mono>
        </PlaceRow>
      </PlaceList>
      {refused && <Quiet say>{refused}</Quiet>}
      {found && (
        <>
          <div data-say="">
            <Part>ritueel found one owner in this folder.</Part>
          </div>
          <Facts
            rows={[
              ['Owner', found.owner],
              ['Keys', found.keys],
              ['Lives', LIVES[found.place]],
              ['Valid until', found.until],
            ]}
          />
          <Quiet>
            The folder stays where it is. ritueel only adds it to its list{settings ? <> in <Path>{settings}</Path></> : null}.
          </Quiet>
          {found.place === 'cards' && (
            <Quiet>
              Your day-to-day card works on this computer after you have run “gpg --import” with your public key file, and then “gpg --card-status”.
            </Quiet>
          )}
        </>
      )}
      <Actions>
        {found && (
          <Button
            tone="main"
            onClick={() => {
              void engine.act({ do: 'open-keys' });
              // keys with day-to-day cards: this page goes on to their use
              if (found.days?.length) setOpened({ owner: found.owner, days: found.days });
              else swapTo(to.keys);
            }}
          >
            Open these keys
          </Button>
        )}
        <BackTo to={to.keys} />
      </Actions>
    </section>
  );
}
