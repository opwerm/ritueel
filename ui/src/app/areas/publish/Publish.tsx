// The one Publish page. As a step of a plan it says what is sent and asks for the yes; on its own ("publish/<owner>/<tile>")
// it says where the public key is. The rows between are the same: the public key, the key servers, GitHub.
import { useEffect, useEffectEvent, useRef, useState, type ReactNode } from 'react';
import { serverName, type Older, type PublishFacts, type Took } from '../../engine/publish';
import { useEngine, useOutfit, useView } from '../../engine/context';
import type { View } from '../../engine/types';
import { Mark } from '../../draw/marks';
import { to } from '../../lib/route';
import { list, WAY_WORDS } from '../../lib/words';
import { BackTo } from '../../screens/BackTo';
import { Actions, Button, DoneLine, GuideLine, H1, Lead, Note, OpenRows, Quiet, type OpenRow } from '../../ui/bits';
import { Kicker } from '../../ui/layout';
import { Mono, T } from '../../ui/T';
import type { StepProps } from '../area';
import { gitHubRows } from './GitHub';
import { OlderCopies } from './Older';
import { P, Take } from './parts';
import { AddServer, serverRow, serverRows } from './Servers';
import { countOf, headOf, isDue, kickerOf, readyWords, titleOf, whatIsSent } from './words';

/* ---- the row with the public key ---- */

const TOOK: Record<Took, string> = {
  file: '',
  key: 'Copied. Paste it where somebody asks for your public key.',
  fingerprint: 'Copied. Paste it where somebody asks for your fingerprint.',
  'login-key': 'The login key is copied.',
};

function PublicKey({ facts }: { facts: PublishFacts }) {
  const { file, fingerprint, took, sent, way, noCopy } = facts;
  return (
    <>
      <p className="mb-3 text-small wrap-anywhere">
        Fingerprint: <Mono>{fingerprint}</Mono>
      </p>
      <div className="mb-4 flex flex-wrap gap-3">
        <Take facts={facts} kind="file">
          Save the public key file
        </Take>
        {!noCopy && (
          <>
            <Take facts={facts} kind="key">
              Copy the public key
            </Take>
            <Take facts={facts} kind="fingerprint">
              Copy the fingerprint
            </Take>
          </>
        )}
      </div>
      {noCopy && <Quiet>Copying does not work in this window yet. Save the file.</Quiet>}
      {took && <DoneLine>{took.kind === 'file' ? `Saved: ${file}, in your folder Documents.` : TOOK[took.kind]}</DoneLine>}
      <Quiet>
        Give it to whoever must check what you sign. All three are public: no secret place is needed. The fingerprint is the short name of your key: write it on the paper with your PINs too.
      </Quiet>
      {!!sent?.to.length && <Quiet>{`A tip: get your public key on another computer, and sign something with your ${way === 'software' ? 'signing key' : 'day-to-day card'}.`}</Quiet>}
    </>
  );
}

const olderRow = (facts: PublishFacts, older: Older): OpenRow => ({
  id: 'older',
  title: 'Look for older copies',
  state: older.found ? `Keys we found: ${older.found.keys.length}` : 'Your old GPG key may be on servers that ritueel never sent it to.',
  body: <OlderCopies facts={facts} older={older} />,
});

/* ---- the end of the page, with the yes ---- */

/** The yes stands at the end of the list and sticks to nothing: the person passes every row before it. */
const END = 'mt-5.5 max-w-[720px] border-t-2 border-rule pt-3 pb-2.5';

function Outcome({ facts, done }: { facts: PublishFacts; done: boolean }) {
  const { sent, servers } = facts;
  if (!sent) return null;
  // A server that the person took off the list has no row to open.
  const refused = servers.filter((s) => s.which === 'refused' && sent.refused.includes(s.name)).map((s) => s.name);
  const { notShown = [], unsure = [] } = sent;
  const left = servers.filter((s) => isDue(s) && !refused.includes(s.name) && !unsure.includes(s.name)).map((s) => s.name);
  return (
    <>
      {sent.to.length > 0 && <DoneLine>{`ritueel sent it to ${list(sent.to)}, and read it back from ${sent.to.length > 1 ? 'each' : 'it'}.`}</DoneLine>}
      {refused.length > 0 && <Note>{`${list(refused)} did not take it. Open ${refused.length > 1 ? 'their rows' : 'its row'} to see why.`}</Note>}
      {notShown.length > 0 && <Note>{`${list(notShown)} said that the key was taken, and did not show it. Look again later.`}</Note>}
      {unsure.length > 0 && <Note>{`ritueel does not know whether ${list(unsure)} got your key. Look again. Sending once more does no harm.`}</Note>}
      {done && left.length > 0 &&<Quiet say>{`${list(left)} ${left.length > 1 ? 'were' : 'was'} left out. The first page reminds you.`}</Quiet>}
    </>
  );
}

function why({ servers, sent, noYes }: PublishFacts): string {
  if (noYes) return noYes;
  if (!servers.length) return 'No key server is on your list. Nothing is sent.';
  if (servers.some(isDue)) return 'No key server has a tick. Nothing is sent.';
  if (sent) return '';
  return servers.every((s) => s.which === 'silent') ? 'No key server gives an answer. Nothing is sent.' : 'There is nothing to send.';
}

function YesBar({ facts, plan, done, back }: { facts: PublishFacts; plan: boolean; done: boolean; back?: ReactNode }) {
  const engine = useEngine();
  const { Question } = useOutfit();
  const { ask, servers } = facts;
  const next = (words: string, main: boolean) => (
    <Button tone={main ? 'main' : 'plain'} onClick={() => void engine.act({ do: 'publish-next' })}>
      {words}
    </Button>
  );
  // In a plan there is always a way on: nobody has to take the ticks away first.
  const others = plan ? next(done ? 'Go on' : 'Go on without sending', false) : back;
  if (ask) {
    const out = servers.filter((s) => s.ticked === false).map((s) => s.name);
    return (
      <>
        <Outcome facts={facts} done={false} />
        {out.length > 0 && !done && <Quiet>{`Left out: ${list(out)}. Nothing is sent there.`}</Quiet>}
        {/* Another list of servers is another question: its box is empty again. */}
        <Question key={ask.servers.join()} ask={ask} go="Publish">
          {others}
        </Question>
      </>
    );
  }
  const words = done ? '' : why(facts);
  return (
    <>
      <Outcome facts={facts} done={done} />
      {words && (
        <p className="mb-2.5" data-say="">
          <T>{words}</T>
        </p>
      )}
      <Actions close>{plan ? next(done ? 'Go on' : 'Go on without sending', true) : back}</Actions>
    </>
  );
}

/* ---- the rows and the yes ---- */

/** The strip of "Try it" and the edge of the window. */
const FOOT = 60;

/** A named part of the page. */
const Part = ({ title, note, children }: { title: string; note?: string; children: ReactNode }) => (
  <div className="mt-5.5 [&>div]:mt-1.5">
    <h2 className="text-body font-semibold">
      <T>{title}</T>
    </h2>
    {note && (
      <p className="text-small text-dim">
        <T>{note}</T>
      </p>
    )}
    {children}
  </div>
);

/** While ritueel sends, the program refuses every act of these rows, so they are off. */
const Off = ({ when, children }: { when?: boolean; children: ReactNode }) => (
  <fieldset disabled={when} className="min-w-0 border-0 p-0 disabled:[&_button]:opacity-50 disabled:[&_input]:opacity-50">
    {children}
  </fieldset>
);

function Places({ facts, plan = false, done = false, back }: { facts: PublishFacts; plan?: boolean; done?: boolean; back?: ReactNode }) {
  const { given } = useOutfit();
  const box = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(done ? 'key' : undefined);
  const [leaving, setLeaving] = useState<string>();
  const [wanted, setWanted] = useState<string>();
  /** The open row was opened by the page and not by the person. */
  const byItself = useRef(false);
  const row = (id: string) => document.getElementById(`row-${id}`);
  const { servers, sent } = facts;

  const show = (id: string | undefined) => {
    byItself.current = false;
    setLeaving(undefined);
    setOpen(id);
  };
  // After the send the public key is what the person takes. The page stays at its heading, which says what happened.
  useEffect(() => {
    if (!done) return;
    byItself.current = true;
    setOpen('key');
  }, [done]);

  // A server that was added shows its row. The person comes from the field, so the focus goes with it.
  const added = wanted === undefined ? -1 : servers.findIndex((s) => s.name === wanted);
  useEffect(() => {
    if (added < 0) return;
    byItself.current = false;
    setOpen(serverRow(added));
    setWanted(undefined);
    row(serverRow(added))?.focus();
  }, [added]);

  // A button that did its work can be gone. The focus is never lost: it goes to the row, or after a send to the heading.
  const first = useRef(true);
  const keepFocus = useEffectEvent((afterSend: boolean) => {
    const heading = box.current?.closest('main')?.querySelector<HTMLElement>('h1');
    if (afterSend && !plan) {
      window.scrollTo(0, 0);
      heading?.focus({ preventScroll: true });
    } else if (!document.activeElement || document.activeElement === document.body) (open === undefined ? heading : (row(open) ?? heading))?.focus({ preventScroll: true });
  });
  const lastSent = useRef(sent);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    const afterSend = !!sent && sent !== lastSent.current;
    keepFocus(afterSend);
    lastSent.current = sent;
    if (!afterSend) grown();
  }, [facts, leaving, sent]);
  /** The row in which the person works got longer, for example by an error. */
  const grown = useEffectEvent(() => {
    if (open !== undefined && row(open)?.closest('.grid')?.contains(document.activeElement)) seen(open, false);
  });

  /** A row can open below the window, and a row above it that closes draws it up. The page scrolls so far that it is seen. */
  const seen = (id: string, opened: boolean) => {
    const at = row(id)?.closest('.grid')?.getBoundingClientRect();
    if (!at) return;
    const foot = window.innerHeight - FOOT;
    const hidden = Math.min(at.bottom + 12 - foot, at.top - 16);
    if (hidden > 0 || (opened && at.top < 0)) window.scrollBy({ top: hidden });
  };

  // The part has the name already, so the row says what to do with it.
  const publicKey: OpenRow[] = [{ id: 'key', title: facts.noCopy ? 'Save it' : 'Save or copy it', state: 'ready', body: <PublicKey facts={facts} /> }];
  const gitHub: OpenRow[] = gitHubRows(facts).map(({ done: there, ...one }) => ({ ...one, tick: there && <Mark name="tick" /> }));
  const keyServers: OpenRow[] = [
    ...serverRows({ facts, done, leaving, leave: setLeaving, onGone: () => show('add') }),
    { id: 'add', title: 'Add a server', state: 'a key server of your own', body: <AddServer key={servers.length} facts={facts} onSend={(typed) => setWanted(servers.some((s) => s.name === serverName(typed)) ? undefined : serverName(typed))} /> },
    ...(facts.older && !plan ? [olderRow(facts, facts.older)] : []),
  ];
  const part = (rows: OpenRow[]) => <OpenRows ticks rows={rows} open={open} onOpen={show} onOpened={(id) => byItself.current || seen(id, true)} />;
  // Saving and copying the public key go on while ritueel sends. Everything else waits.
  const waiting = (rows: OpenRow[]) => part(rows.map((one) => ({ ...one, tick: one.tick && <Off when={facts.sending}>{one.tick}</Off>, body: <Off when={facts.sending}>{one.body}</Off> })));
  return (
    <div ref={box}>
      {given && <Quiet>{given}</Quiet>}
      <Quiet>{`On this page: your public key, GitHub by hand, and the key servers${facts.ask && !done ? ', with one yes' : ''}.`}</Quiet>
      <Part title="Your public key">{part(publicKey)}</Part>
      <Part title="GitHub, by hand" note="ritueel never signs in there">
        {waiting(gitHub)}
      </Part>
      <Part title="Key servers" note="what is sent can never be taken back">
        {waiting(keyServers)}
      </Part>
      <div className={END}>
        <YesBar facts={facts} plan={plan} done={done} back={back} />
      </div>
    </div>
  );
}

/* ---- the two pages ---- */

/** The step "Publish" of a plan. */
export function PublishStepPage({ step, now }: StepProps<'publish'>) {
  const facts = useView().publish?.find((f) => f.id === step.id);
  const engine = useEngine();
  if (!facts) return null;
  if (facts.practice) {
    return (
      <>
        <H1>Publishing is not part of practising.</H1>
        <Lead>{facts.noYes}</Lead>
        <Actions>
          <Button tone="main" onClick={() => void engine.act({ do: 'publish-next' })}>
            Go on
          </Button>
        </Actions>
      </>
    );
  }
  const done = now.phase === 'done';
  const head = headOf(step, done, facts.noCopy);
  // Not every server has it: the heading says how many do.
  const count = done ? countOf(facts.servers) : undefined;
  const title = count ?? head.title;
  const lead = count ? readyWords(facts.noCopy) : head.lead;
  return (
    <>
      <H1>{title}</H1>
      <Lead>{lead}</Lead>
      {!done && (
        <>
          {step.which !== 'lost-card' && facts.backups.length > 0 && <DoneLine>{`Backup saved in ${list(facts.backups)}.`}</DoneLine>}
          <p className="mb-[1em] max-w-[62ch]">
            <b>What is sent:</b> <T>{whatIsSent(step)}</T>
          </p>
        </>
      )}
      <Places facts={facts} plan done={done} />
    </>
  );
}

/** Where the person came from: the first page, "Files and settings", or the sheet of the key. */
const backTo = (owner: string, tile: string, from: string | undefined) => (from === 'home' ? to.keys : from === 'files' ? to.area('files') : to.area('key', owner, tile));

/** "publish/<owner>/<tile>", for a main key. */
export function PublishPage({ rest }: { rest: string[] }) {
  const view = useView();
  const engine = useEngine();
  const [owner = '', tile = '', from] = rest;
  const id = `${owner}/${tile}`;
  const facts = view.publish?.find((f) => f.id === id);
  // The opening is the asking: ritueel looks what each server has.
  const known = !!facts;
  useEffect(() => {
    if (known) void engine.act({ do: 'publish-open', id });
  }, [engine, id, known]);
  if (!facts) return tile === 'root-main' ? <RootPage view={view} owner={owner} back={backTo(owner, tile, from)} /> : <Gone />;
  return (
    <section>
      <Kicker>{kickerOf(facts)}</Kicker>
      <H1>{titleOf(facts)}</H1>
      <Lead>Others find your public key on these key servers and on GitHub. ritueel sends nothing without your yes.</Lead>
      <div className="mb-3.5 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-small text-dim">
        <p data-say="">
          <T>{`ritueel looked ${facts.again ? 'again ' : ''}on ${facts.looked}.`}</T>
        </p>
        <Button small disabled={facts.sending} onClick={() => void engine.act({ do: 'publish-look', id })}>
          Look again
        </Button>
      </div>
      <Places facts={facts} back={<BackTo to={backTo(owner, tile, from)} />} />
      <GuideLine to={{ page: 'guide', slug: 'after-a-ceremony' }} />
    </section>
  );
}

const Gone = () => (
  <section>
    <H1>This key is not here any more.</H1>
    <Actions>
      <BackTo to={to.keys} />
    </Actions>
  </section>
);

/** A certificate root is not published: the person gives its file to the machines. */
function RootPage({ view, owner, back }: { view: View; owner: string; back: string }) {
  const one = view.owners.find((o) => o.id === owner);
  const group = one?.groups.find((g) => g.way === 'root');
  if (!one || !group) return <Gone />;
  return (
    <section>
      <Kicker>{view.owners.length > 1 ? `${one.name}: ${WAY_WORDS.root.whole}` : WAY_WORDS.root.title}</Kicker>
      <H1>A certificate root is not published.</H1>
      <Lead>{`No key server takes the root certificate of “${group.name}”, and ritueel sends it to nobody.`}</Lead>
      <P>Who needs it: every machine that must trust your root, before it meets a service with a certificate from you. You give the file to these machines yourself. A machine without it does not trust your services.</P>
      <P>The file is public. No secret place is needed.</P>
      <Actions>
        <BackTo to={back} />
      </Actions>
    </section>
  );
}
