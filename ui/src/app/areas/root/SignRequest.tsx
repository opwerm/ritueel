// Signing an intermediate, the pages that check a request before the root signs: what it says, the limits of a plain request,
// and the fingerprint of its key (record 0024).
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Desk, KeyLane } from '../../draw/Desk';
import { useEngine } from '../../engine/context';
import { rangesOf } from '../../engine/ranges';
import { limitsProblem, namesOf, signsFor, type LimitsProblem, type Program, type Refused, type SignNow, type SignRequest, type Use } from '../../engine/sign';
import { list, USE_WORDS } from '../../lib/words';
import { Actions, Button, ErrorLine, Field, H1, HelpLine, Hint, Lead, Note, Quiet, Radios } from '../../ui/bits';
import { Fact, Facts, Kicker } from '../../ui/layout';
import { Mono, T } from '../../ui/T';
import type { StepProps } from '../area';

const LIVES = { cards: 'on a card in the server', cloud: 'in a cloud key service', file: 'in a locked file' };
const asked = ({ asks }: SignRequest) => (asks ? `to sign for ${USE_WORDS[asks.which]}` : 'no limits of its own');

/* ---- a file, by click or dropped on the page ---- */

/** Files can be dropped anywhere on the page while a request is awaited. Without this the browser would open the file. */
function useDrop(drop: (names: string[]) => void): boolean {
  const [over, setOver] = useState(false);
  const last = useRef(drop);
  useEffect(() => {
    last.current = drop;
  });
  useEffect(() => {
    const enters = (e: DragEvent) => {
      e.preventDefault();
      setOver(true);
    };
    const leaves = (e: DragEvent) => {
      if (!e.relatedTarget) setOver(false);
    };
    const drops = (e: DragEvent) => {
      e.preventDefault();
      setOver(false);
      last.current([...(e.dataTransfer?.files ?? [])].map((file) => file.name));
    };
    window.addEventListener('dragover', enters);
    window.addEventListener('dragleave', leaves);
    window.addEventListener('drop', drops);
    return () => {
      window.removeEventListener('dragover', enters);
      window.removeEventListener('dragleave', leaves);
      window.removeEventListener('drop', drops);
    };
  }, []);
  return over;
}

/** The side of the computer with the file on it. */
function FileDesk({ sign, over }: { sign: SignNow; over: boolean }) {
  const { request, refused, program, hint } = sign;
  const say = !request ? 'no file chosen' : refused ? 'not signed' : program?.plain ? 'a plain request, not signed yet' : 'a request, not signed yet';
  const known = request && refused?.why !== 'damaged' && refused?.why !== 'other-program';
  const [file = '', proof] = request?.files ?? [];
  return (
    <div className={over ? 'outline-3 outline-offset-4 outline-pen outline-dashed' : ''}>
      <Desk>
        <KeyLane thing={{ name: known ? `request of ${request.service}` : 'request file', kind: 'document', role: 'sign', unsigned: true }} size="big" say={say} />
        {request && (
          <p className="ml-4 text-small wrap-anywhere text-dim">
            <Mono>{file}</Mono>
            {proof && (
              <>
                {' and its proof, '}
                <Mono>{proof}</Mono>
              </>
            )}
          </p>
        )}
      </Desk>
      {/* The program has nothing to say here. "Try it" says that it opens no file. */}
      {hint && (
        <div className="mt-2.5">
          <Hint>{hint}</Hint>
        </div>
      )}
    </div>
  );
}

export function Open({ now }: StepProps<'sign-open'>) {
  const engine = useEngine();
  const over = useDrop((files) => void engine.act({ do: 'sign-drop', files }));
  const sign = now.root?.sign;
  if (!sign?.program) return null;
  const { request, refused, program } = sign;
  return (
    <>
      <div>{refused ? <NotSigned sign={sign} why={refused.why} program={program} /> : request ? <Right sign={sign} request={request} program={program} /> : <Choose sign={sign} program={program} />}</div>
      <FileDesk sign={sign} over={over} />
    </>
  );
}

// A browser gives a page only the name of a dropped file. ritueel may not be sure which file that is.
const BY_NAME = 'A dropped file gives ritueel only its name: if that is not enough, you choose it in a list.';
const DROP = { one: `Or drop the file on this page. ${BY_NAME}`, two: `Or drop both files on this page. ${BY_NAME}` };

function Choose({ sign: { again, service = '' }, program }: { sign: SignNow; program: Program }) {
  const engine = useEngine();
  const files = program.plain
    ? `Choose the request file that ${program.title} gave you.`
    : `${program.title} wrote two files for it: the request, and the proof of where the key lives. Choose the request: ritueel takes the proof that lies beside it.`;
  return (
    <>
      <H1>{again ? `Open the new request of ${service}.` : 'Open the request of the service.'}</H1>
      <Lead>{again ? `${service} keeps its key. Your root signs a new certificate only for a new request. ${files}` : `A service does not use your root. It has a key of its own, called an intermediate. ${files}`}</Lead>
      <Actions close>
        <Button tone="main" onClick={() => void engine.act({ do: 'sign-choose' })}>
          Choose the request file
        </Button>
      </Actions>
      <Hint>{program.plain ? DROP.one : DROP.two}</Hint>
    </>
  );
}

const OtherFile = ({ main }: { main?: boolean }) => {
  const engine = useEngine();
  return (
    <Button tone={main ? 'main' : 'plain'} onClick={() => void engine.act({ do: 'sign-choose' })}>
      Open another file
    </Button>
  );
};

/** The request can be signed. The person says whether it is the right one. */
function Right({ sign, request, program }: { sign: SignNow; request: SignRequest; program: Program }) {
  const engine = useEngine();
  const yes = (words: string) => (
    <Actions>
      <Button tone="main" onClick={() => void engine.act({ do: 'sign-request-yes' })}>
        {words}
      </Button>
      <OtherFile />
    </Actions>
  );
  const { lives, service, sameKey } = request;
  if (!lives) {
    return (
      <>
        <H1>Is this the right request?</H1>
        <Facts>
          <Fact name="From">{`${program.title}, a plain request`}</Fact>
          <Fact name="Name in the request">{request.subject ?? ''}</Fact>
          <Fact name="Key type">{request.keyType ?? ''}</Fact>
          {sameKey === false && <Fact name="Its key">a new one, not the key of the certificate before</Fact>}
          <Fact name="The request asks">{asked(request)}</Fact>
        </Facts>
        <Note>
          <b>ritueel cannot check where this key lives.</b> A plain request carries no proof. You set the limits of its certificate on the next page.
        </Note>
        {yes('Yes, set its limits')}
      </>
    );
  }
  const at = LIVES[lives.place];
  return (
    <>
      <H1>Is this the right service?</H1>
      <Facts>
        <Fact name="Service">{service}</Fact>
        <Fact name="May sign for">{`names that end in ${request.names ?? ''}`}</Fact>
        {sameKey ? <Fact name="Its key">{`the same key as before, ${at}`}</Fact> : <Fact name="Its key lives">{`${at}${lives.shared ? ', in the account of your root' : ''}`}</Fact>}
        <Fact name="Valid">{`13 months, until ${sign.until ?? ''}`}</Fact>
        {lives.shared && <Fact name="You check">the role of this service cannot use your root key. ritueel does not read the rules of a role</Fact>}
      </Facts>
      {sign.allowFile ? (
        <>
          <Note>The key of this service is in a locked file, and a file can be copied without a trace. Your root signs for such a key only when you allow files for your services.</Note>
          {yes('Allow files, and sign for this service')}
        </>
      ) : (
        <>
          {lives.shared ? (
            <Note>ritueel recommends another account for the keys of your services: who administers one account can change the permissions of both keys.</Note>
          ) : (
            <Lead>Your root signs a certificate for the key of this service. The key itself stays with the service.</Lead>
          )}
          {yes('Yes, compare its fingerprint')}
        </>
      )}
    </>
  );
}

/** ritueel signs nothing for this file. The person opens another one, or ends the plan. */
function NotSigned({ sign, why, program }: { sign: SignNow; why: Refused; program: Program }) {
  const engine = useEngine();
  const { service = '', subject = '', keyType = '' } = sign.request ?? {};
  const said: Record<Refused, [title: string, text: string]> = {
    'key-type': ['ritueel cannot sign this request.', `ritueel signs an intermediate only over a key of the type P-384. Make a new key and a new request in ${program.title}.`],
    damaged: [
      'ritueel cannot read this file.',
      program.plain
        ? `It is not a request, or it is damaged. Make a new request in ${program.title}, and bring it here again.`
        : 'It is not a request, or the request and its proof do not belong together. ritueel never takes such a request without its proof. Bring both files here again.',
    ],
    'no-proof': [
      'The proof is missing.',
      `${program.title} writes two files: the request, and a proof of where the key lives. ritueel does not sign its request without the proof. Put both files in one folder and choose the request, or drop both files on this page.`,
    ],
    several: ['Open one request at a time.', 'There are several requests among these files. ritueel signs one of them, and then you start again for the next one.'],
    'other-service': ['This is another service.', `This file is from ${service}. This step needs the new request of ${sign.service ?? ''}.`],
    'other-program': ['This is from another program.', `You said that ${program.title} holds the intermediate, and this request is not from it.`],
  };
  const [title, text] = said[why];
  return (
    <>
      <H1>{title}</H1>
      {why === 'key-type' && (
        <Facts>
          <Fact name="From">{`${program.title}, a plain request`}</Fact>
          <Fact name="Name in the request">{subject}</Fact>
          <Fact name="Key type">{keyType}</Fact>
        </Facts>
      )}
      <Note kind="stop">{text}</Note>
      <Quiet>Nothing is signed.</Quiet>
      <Actions>
        <OtherFile main />
        {why === 'other-program' && <Button onClick={() => void engine.act({ do: 'sign-other-program' })}>Another program</Button>}
        <Button onClick={() => void engine.act({ do: 'sign-end' })}>End this plan</Button>
      </Actions>
    </>
  );
}

/* ---- the limits of a plain request ---- */

const USES: Use[] = ['servers', 'clients', 'both'];

/** A made-up address in the field and in the errors, so that a person sees what a name looks like. */
const exampleOf = (service: string) => `${/^[a-z0-9-]{1,40}$/.test(service) ? service.replace(/^example-/, '') : 'service'}.example.org`;

export function Limits({ now }: StepProps<'sign-limits'>) {
  const engine = useEngine();
  const form = useRef<HTMLFormElement>(null);
  const [use, setUse] = useState<Use>();
  const [wrong, setWrong] = useState<LimitsProblem>();
  const [wrongRanges, setWrongRanges] = useState<string>();
  const { request, service = '' } = now.root?.sign ?? {};
  if (!request) return null;
  const example = exampleOf(service);
  const asks = request.asks?.which;
  const NAMES = { empty: `Type one name or more, like ${example}.`, address: 'Type names here, not IP addresses.', signs: `A name looks like ${example}: letters, digits, hyphens and dots.` };
  const USE = {
    empty: 'Choose what it signs certificates for.',
    differs: `The request itself asks for ${asks ? USE_WORDS[asks] : ''}. You chose ${use ? USE_WORDS[use] : ''}. ritueel refuses a request that holds other limits than yours: choose the same, or bring a new request.`,
  };

  function answer() {
    const field = form.current?.querySelector<HTMLInputElement>('#sign-names');
    const names = namesOf(field?.value ?? '');
    const problem = limitsProblem(names, use, asks);
    const rangeField = form.current?.querySelector<HTMLInputElement>('#sign-ranges');
    const read = rangesOf(rangeField?.value ?? '');
    setWrong(problem);
    setWrongRanges('problem' in read ? read.problem : undefined);
    if (problem?.names) field?.focus();
    else if ('problem' in read) rangeField?.focus();
    else if (problem) form.current?.querySelector<HTMLInputElement>('input[type=radio]:checked, input[type=radio]')?.focus();
    else if (use) void engine.act({ do: 'sign-limits', names, ranges: read.ranges, use });
  }

  return (
    <form
      ref={form}
      className="contents"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        answer();
      }}
    >
      <div>
        <H1>{`Set the limits of ${service}.`}</H1>
        <Lead>A plain request sets no limits that ritueel could trust. You set them, and ritueel writes them into the certificate.</Lead>
        <Field
          id="sign-names"
          label="Names it may sign for"
          placeholder={example}
          autoCapitalize="off"
          error={wrong?.names && NAMES[wrong.names]}
          hint="One name or more, with commas between them. A name covers every name that ends in it."
        />
        <Field
          id="sign-ranges"
          label="IP addresses it may sign for (a range)"
          placeholder="192.0.2.0/24"
          autoCapitalize="off"
          error={wrongRanges}
          hint="Empty is normal: then it signs for no IP address. 192.0.2.0/24 means 192.0.2.0 to 192.0.2.255."
        />
        <Radios
          name="sign-use"
          legend="It signs certificates for"
          inline
          value={use ?? ''}
          options={USES.map((value) => ({ value, label: USE_WORDS[value] }))}
          onPick={(picked) => {
            if (picked) setUse(picked);
            setWrong(wrong?.names && { names: wrong.names });
          }}
        />
        {wrong?.use && <ErrorLine id="e-sign-use">{USE[wrong.use]}</ErrorLine>}
      </div>
      <div className="max-lg:mt-5 lg:mt-2">
        <Actions close>
          <Button type="submit" tone="main">
            Continue
          </Button>
        </Actions>
        <div className="mt-6.5">
          <Facts>
            <Fact name="The request asks">{asked(request)}</Fact>
            <Fact name="ritueel also writes">no further intermediate below it; valid for 13 months; no IP address outside your ranges</Fact>
          </Facts>
        </div>
        <Quiet>The intermediate can then sign only inside these limits. A request that itself asks for other limits is refused.</Quiet>
      </div>
    </form>
  );
}

/* ---- the fingerprint ---- */

export function Compare({ now }: StepProps<'sign-compare'>) {
  const engine = useEngine();
  const { service = '', program, fingerprint = '', keyId, differs, limits } = now.root?.sign ?? {};
  if (!program) return null;
  if (differs) {
    return (
      <>
        <Kicker>ritueel stops</Kicker>
        <H1>The fingerprints differ. Nothing is signed.</H1>
        <Lead>{`This request is not from the key that ${service} showed you. Do not use this file. Make a new request on the service, and bring it here yourself.`}</Lead>
        <Actions>
          <Button tone="main" onClick={() => void engine.act({ do: 'sign-end' })}>
            End this plan
          </Button>
        </Actions>
        <HelpLine code="fingerprint-differs" />
      </>
    );
  }
  const answer = (same: boolean) => void engine.act({ do: 'sign-compared', same });
  let where: ReactNode;
  if (program.plain) where = <T>{`See the fingerprint of the same key on the side of ${program.title}, and compare. How to see it there is still to be checked.`}</T>;
  else {
    where = (
      <>
        <T>{`${program.title} printed it when it made the request. On the machine of the service, `}</T>
        <Mono>sluis key status</Mono> shows its first 16 characters.
      </>
    );
  }
  return (
    <>
      <H1>Compare the fingerprint.</H1>
      <Lead>{`Before your root signs: see that this request is from the key of ${service}, and from no other key. This is the fingerprint of the key in the request.`}</Lead>
      <p className="mb-3.5 max-w-[23ch] font-mono text-[1.1875rem] leading-[1.6] tracking-[.04em] wrap-anywhere" id="sign-fingerprint">
        <T>{fingerprint}</T>
      </p>
      {keyId && (
        <p className="mb-3.5 max-w-[60ch] wrap-anywhere">
          Some programs show the key identifier instead, as subject_key_id: <Mono>{keyId}</Mono>. One of the two is enough, and every character of it must be the same.
        </p>
      )}
      <p className="mb-[1em] max-w-[60ch]">{where}</p>
      <Quiet>
        It is the SHA-256 fingerprint of the public key. Compare every group, on the machine of the service itself.
        {limits && ` Its certificate will be for ${list(signsFor(limits))}, for ${USE_WORDS[limits.which]}.`}
      </Quiet>
      <Actions>
        <Button tone="main" onClick={() => answer(true)}>
          It is the same
        </Button>
        <Button onClick={() => answer(false)}>It is different</Button>
      </Actions>
    </>
  );
}
