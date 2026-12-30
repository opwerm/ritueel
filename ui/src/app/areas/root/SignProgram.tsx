// Signing an intermediate, the pages about the other program: which one holds the intermediate, how the request file comes from
// it, and how the answer goes back into it. ritueel calls no other program and copies nothing here (record 0018): a command is
// typed, or the steps are saved as a text file.
import { Fragment, type ReactNode } from 'react';
import { useEngine } from '../../engine/context';
import type { HowStep, Program as ProgramFacts, SignNow } from '../../engine/sign';
import type { LinkName } from '../../engine/types';
import { isOnline } from '../../lib/links';
import { Actions, Button, DoneLine, GuideLine, H1, Hint, Lead, Quiet } from '../../ui/bits';
import { LINES } from '../../ui/layout';
import { T } from '../../ui/T';
import type { StepProps } from '../area';

const MARK = 'ml-2.5 inline-block rounded-[3px] border-[1.5px] border-dashed border-gold px-[7px] py-1 align-[.12em] font-mono text-tiny leading-none font-semibold tracking-[.04em] whitespace-nowrap text-dim';
const NotTried = () => <span className={MARK}>Not tried yet</span>;

export function Program({ now }: StepProps<'sign-program'>) {
  const engine = useEngine();
  const { programs = [] } = now.root?.sign ?? {};
  return (
    <>
      <H1>Get the request file.</H1>
      <Lead>
        Your root signs a request. It never makes the key of a service: the program of the service makes the key, and a request file for it. Which program holds this intermediate?
      </Lead>
      {programs.map(({ id, title, summary, plain, note, notTried }) => (
        <button
          key={id}
          type="button"
          className="mb-3 block w-full max-w-[520px] cursor-pointer rounded-md border-[1.5px] border-rule px-5 py-[13px] text-left hover:bg-sunk"
          onClick={() => void engine.act({ do: 'sign-program', id })}
        >
          <b className="block text-[1.25rem] font-semibold">
            <T>{title}</T>
            {notTried && <NotTried />}
          </b>
          <span className="block text-small opacity-86">
            <T>{plain ? `${summary} You set its limits here. ${note ?? ''}` : `${summary} Recommended.`}</T>
          </span>
        </button>
      ))}
      {programs.some((p) => p.notTried) && <Quiet>“Not tried yet”: ritueel was not tested with this program. The steps come from its own documentation.</Quiet>}
    </>
  );
}

/** Said on each page with steps: that nobody tried the program with ritueel, or with which version and on which day. */
const TriedNote = ({ program: { title, notTried, tried } }: { program: ProgramFacts }) => {
  if (!notTried)
    return (
      tried && (
        <p className="mb-2 max-w-[60ch] text-small text-dim" data-say="">
          <T>{tried}</T>
        </p>
      )
    );
  return (
    <p className="mb-2 max-w-[60ch] text-small text-dim" data-say="">
      <span className="mr-2 *:ml-0">
        <NotTried />
      </span>
      <T>{`ritueel was not tested with ${title}. These steps are from the documentation of ${title}.`}</T>
    </p>
  );
};

const Commands = ({ steps }: { steps: HowStep[] }) => (
  <ol className="mt-1.5 max-w-[620px]">
    {steps.map(({ text, command }, i) => (
      <li key={i} className={`${LINES} grid grid-cols-[30px_minmax(0,1fr)] gap-x-2 py-2`}>
        <span className="font-semibold text-dim" aria-hidden="true">
          {i + 1}
        </span>
        <div>
          <p>
            <T>{text}</T>
          </p>
          {command && (
            <code className="mt-1 mb-0.5 block max-sm:-ml-[38px] border-l-3 border-line bg-sunk px-2.5 py-2 font-mono text-small leading-[1.45] wrap-anywhere whitespace-pre-wrap">
              {/* A line ends between two words. The browser would also end it after the hyphens of an option. */}
              {command.split(' ').map((word, at) => (
                <Fragment key={at}>
                  {at > 0 && ' '}
                  <span className="inline-block">
                    <T>{word}</T>
                  </span>
                </Fragment>
              ))}
            </code>
          )}
        </div>
      </li>
    ))}
  </ol>
);

const GUIDE: LinkName = { page: 'guide', slug: 'sign-an-intermediate' };

/** The steps for another machine at the left. At the right the button of the page, and how to take the steps along. */
function HowTo({ sign, title, button, children }: { sign: SignNow; title: string; button: ReactNode; children?: ReactNode }) {
  const engine = useEngine();
  const { program, steps } = sign;
  if (!program || !steps) return null;
  const typed = steps.list.some((s) => s.command);
  const toFill = steps.list.some((s) => /\b[A-Z]{4,}\b/.test(s.command ?? ''));
  return (
    <>
      <div>
        <H1>{title}</H1>
        <TriedNote program={program} />
        <Commands steps={steps.list} />
        {toFill && <Hint>The words in capitals are yours to fill in.</Hint>}
      </div>
      <div className="max-lg:mt-6 lg:mt-2">
        <Actions close>{button}</Actions>
        <div className="mt-5.5 mb-2">
          <Button small onClick={() => void engine.act({ do: 'sign-save-steps' })}>
            Save these steps as a file
          </Button>
        </div>
        {steps.saved && <DoneLine>{`Saved: ${steps.saved}, in your folder Documents.`}</DoneLine>}
        <Quiet>{`Nothing is copied here. ${typed ? 'Type the command, save' : 'Save'} these steps as a text file${isOnline(GUIDE) ? ', or read them in the guide in your normal browser' : ''}.`}</Quiet>
        {children}
        <GuideLine to={GUIDE} />
      </div>
    </>
  );
}

export function Get({ goal, now }: StepProps<'sign-get'>) {
  const engine = useEngine();
  const sign = now.root?.sign;
  if (!sign?.program) return null;
  const { program, again, service } = sign;
  const files = program.plain ? 'file' : 'files';
  return (
    <HowTo
      sign={sign}
      title={again ? `Get a new request from ${service ?? ''}.` : `Get the request ${files} from ${program.title}.`}
      button={
        <Button tone="main" onClick={() => void engine.act({ do: 'sign-have-files' })}>
          {program.have}
        </Button>
      }
    >
      {again && <Quiet>{`${service ?? ''} has a certificate that is valid until ${again.until}. ${program.title} holds its key.`}</Quiet>}
      {goal.steps[0]?.kind === 'sign-program' && (
        <div className="mb-[1em]">
          <Button small onClick={() => void engine.act({ do: 'sign-other-program' })}>
            Another program
          </Button>
        </div>
      )}
    </HowTo>
  );
}

export function Install({ goal, now }: StepProps<'sign-install'>) {
  const engine = useEngine();
  const sign = now.root?.sign;
  if (!sign?.program) return null;
  return (
    <HowTo
      sign={sign}
      title={`Install the answer in ${sign.program.title}.`}
      button={
        <Button tone="main" onClick={() => void engine.act({ do: 'sign-installed' })}>
          {goal.at === goal.steps.length - 1 ? 'Finish' : 'Go on'}
        </Button>
      }
    >
      <Quiet>ritueel cannot install it for you, and cannot see whether it is installed.</Quiet>
    </HowTo>
  );
}
