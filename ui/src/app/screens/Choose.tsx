// The page that chooses a folder or a file (engine/choose.ts). It starts with the places, goes into one folder at a time,
// and sends back only what ritueel listed. Names are drawn as text, like every other string.
import { useEffect, useState, type ReactNode } from 'react';
import type { ChooseKind, ChooseView, PlaceKind } from '../engine/choose';
import { useEngine } from '../engine/context';
import { Actions, Button, H1, Hint, Lead, Note, Quiet } from '../ui/bits';
import { Mark } from '../draw/marks';
import { plainText, T } from '../ui/T';

const WORDS: Record<ChooseKind, { title: string; why: string; file?: boolean }> = {
  'old-key': { title: 'Choose the file of your old key.', why: 'ritueel reads it to open your old key.', file: true },
  'backup-place': { title: 'Choose a folder for a copy.', why: 'ritueel saves the files that can end a key there, with a backup.' },
  'keys-folder': { title: 'Choose the folder of your keys.', why: 'The folder that ritueel made before, or its backup. ritueel changes nothing in it.' },
  'certificate-place': { title: 'Choose where to save your root certificate.', why: 'It is one file. ritueel saves it in the folder that you choose.' },
  'keyring-place': { title: 'Choose where to save the keyring file.', why: 'It is one file. ritueel saves it in the folder that you choose.' },
  request: { title: 'Choose the request file.', why: 'The file that the service wrote for your root to sign. ritueel reads it, and the proof beside it.', file: true },
  'end-place': { title: 'Choose the folder with the files that can end a key.', why: 'You saved them when the key was made. ritueel reads the ones that it needs.' },
  'answer-place': { title:'Choose where to save the answer.', why: 'ritueel saves the answer files there, for you to take to the service.' },
};

const PLACE_WORDS: Record<PlaceKind, string> = { stick: 'USB stick', disk: 'Disk', desktop: 'Folder', documents: 'Folder', downloads: 'Folder', home: 'Home folder' };

const WHY = {
  gone: 'That is not there any more. If you pulled out a USB stick, plug it in again.',
  closed: 'That folder may not be opened.',
  same: 'That is the other place already. Choose another one.',
};

const ROW = 'flex w-full items-center gap-3 px-2.5 py-3 text-left';
const PRESS = `${ROW} cursor-pointer hover:bg-sunk`;
const NAME = 'min-w-0 flex-1 wrap-anywhere';
const KIND = 'flex-none text-small text-dim';

const Row = ({ children }: { children: ReactNode }) => <li className="border-b border-line">{children}</li>;
const List = ({ label, children }: { label: string; children: ReactNode }) => (
  <ul className="mb-4 max-w-[720px] border-t border-line" aria-label={label}>
    {children}
  </ul>
);

/** A browser opens a file that is dropped on it and leaves the page. Here a drop does nothing. */
function useNoDrop(): void {
  useEffect(() => {
    const stop = (e: DragEvent) => e.preventDefault();
    window.addEventListener('dragover', stop);
    window.addEventListener('drop', stop);
    return () => {
      window.removeEventListener('dragover', stop);
      window.removeEventListener('drop', stop);
    };
  }, []);
}

export function Choose({ choose }: { choose: ChooseView }) {
  const engine = useEngine();
  useNoDrop();
  const { kind, nth, places, folder, why, dropped, hint } = choose;
  const { title, why: reason, file } = WORDS[kind];
  const [picked, setPicked] = useState<string>();
  const place = places.find((p) => p.path === folder?.place);
  const chosen = folder?.entries.some((e) => !e.folder && e.name === picked) ? picked : undefined;
  const open = (to: string[]) => folder && void engine.act({ do: 'choose-open', place: folder.place, names: to });
  const use = (names: string[]) => folder && void engine.act({ do: 'choose-use', place: folder.place, names });

  return (
    <section>
      <H1>{title}</H1>
      <Lead>{nth ? `Place ${nth}. ${reason}` : reason}</Lead>
      {dropped && (
        <Note>
          A dropped file gives ritueel only its name, and that was not enough to find it. Choose it here: <T>{dropped.join(', ')}</T>
        </Note>
      )}
      {why && <Note kind={why === 'gone' ? 'stop' : 'warn'}>{WHY[why]}</Note>}

      {folder ? (
        <>
          <nav aria-label="Where you are" data-say="" className="mb-3 flex max-w-[720px] flex-wrap items-center gap-x-1.5 gap-y-2">
            <Button small onClick={() => void engine.act({ do: 'choose-places' })}>
              Places
            </Button>
            {[place?.name ?? 'this place', ...folder.names].map((name, i, all) => (
              <span key={i} className="flex min-w-0 items-center gap-1.5">
                <span aria-hidden="true">›</span>
                {i < all.length - 1 ? (
                  <Button small aria-label={`Back to ${plainText(name, 80)}`} onClick={() => open(folder.names.slice(0, i))}>
                    <span className="wrap-anywhere">
                      <T>{name}</T>
                    </span>
                  </Button>
                ) : (
                  <b className="min-w-0 wrap-anywhere" aria-current="location">
                    <T>{name}</T>
                  </b>
                )}
              </span>
            ))}
          </nav>
          {folder.entries.length === 0 ? (
            <Quiet say>{folder.notShown ? 'Nothing here can be chosen.' : file ? 'This folder is empty.' : 'This folder is empty. You can use it.'}</Quiet>
          ) : (
            <List label="What is in this folder">
              {folder.entries.map((e) => (
                <Row key={`${e.folder} ${e.name}`}>
                  {e.folder ? (
                    <button type="button" className={PRESS} onClick={() => open([...folder.names, e.name])}>
                      <Mark name="open" />
                      <span className={`${NAME} font-semibold underline underline-offset-4`}>
                        <T>{e.name}</T>
                      </span>
                      <span className={KIND}>folder</span>
                    </button>
                  ) : file ? (
                    <button type="button" className={PRESS} aria-pressed={e.name === chosen} onClick={() => setPicked(e.name)}>
                      <span className={e.name === chosen ? 'text-ok' : 'invisible'}>
                        <Mark name="tick" />
                      </span>
                      <span className={`${NAME} ${e.name === chosen ? 'font-semibold' : ''}`}>
                        <T>{e.name}</T>
                      </span>
                      <span className={KIND}>file</span>
                    </button>
                  ) : (
                    <span className={`${ROW} text-dim`}>
                      <span className={NAME}>
                        <T>{e.name}</T>
                      </span>
                      <span className={KIND}>file</span>
                    </span>
                  )}
                </Row>
              ))}
            </List>
          )}
          {folder.notShown > 0 && <Quiet>{`${folder.notShown} ${folder.notShown === 1 ? 'name is' : 'names are'} not shown: links, devices and names that a page cannot show.`}</Quiet>}
          {folder.more && <Quiet say>This folder has too many names, so not all are listed. If yours is missing, put it in a folder with fewer names.</Quiet>}
        </>
      ) : places.length ? (
        <List label="Places">
          {places.map((p) => (
            <Row key={p.path}>
              <button type="button" className={PRESS} onClick={() => void engine.act({ do: 'choose-open', place: p.path, names: [] })}>
                <span className={`${NAME} font-semibold underline underline-offset-4`}>
                  <T>{p.name}</T>
                </span>
                <span className={KIND}>{PLACE_WORDS[p.kind]}</span>
              </button>
            </Row>
          ))}
        </List>
      ) : (
        <Quiet say>ritueel sees no place to choose from.</Quiet>
      )}
      {hint && <Hint>{hint}</Hint>}

      <div className="sticky bottom-[var(--bar,0px)] z-2 mt-4 max-w-[720px] border-t border-line bg-bg py-3">
        {chosen !== undefined && (
          <p className="mb-2 wrap-anywhere" data-say="">
            Chosen: <b><T>{chosen}</T></b>
          </p>
        )}
        <Actions close>
          {folder && (
            <Button tone="main" disabled={!!file && chosen === undefined} onClick={() => use(file ? [...folder.names, chosen ?? ''] : folder.names)}>
              {file ? 'Use this file' : 'Use this folder'}
            </Button>
          )}
          {!folder && (why === 'gone' || !places.length) && <Button onClick={() => void engine.act({ do: 'choose-places' })}>Look again</Button>}
          <Button onClick={() => void engine.act({ do: 'choose-back' })}>Back</Button>
        </Actions>
      </div>
    </section>
  );
}
