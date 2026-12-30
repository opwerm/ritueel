// "Use day-a on this computer": the last part of making a GPG key, and afterwards a page of the card. ritueel gives the
// commands and names the guides. It changes nothing on the computer: git and SSH are the person's to set up.
import type { ReactNode } from 'react';
import { useEngine, useOutfit, useView } from '../../engine/context';
import type { Card } from '../../engine/types';
import { to } from '../../lib/route';
import { list } from '../../lib/words';
import { Actions, Button, GoTo, H1, Lead, OutLink, Quiet } from '../../ui/bits';
import { Kicker, LINES } from '../../ui/layout';
import { Mono, T } from '../../ui/T';
import type { StepProps } from '../area';

/** The commands of the guides, for the person to run. `file` is the public key file, as the program names it. */
const commands = (file: string) => [`gpg --import ${file}`, 'gpg --card-status'];

const GUIDES = [
  { slug: 'openpgp-sign-git', title: 'Sign git commits and tags', what: 'So that your commits carry your signature.' },
  { slug: 'openpgp-ssh-authentication', title: 'Log in with SSH and a key on a card', what: 'So that you can log in and push with the card.' },
  { slug: 'openpgp-sign-releases', title: 'Sign a release with a key on a card', what: 'If you publish releases.' },
];

const Row = ({ title, children }: { title: string; children: ReactNode }) => (
  <li className={`${LINES} py-3.5`}>
    <b className="block">{title}</b>
    {children}
  </li>
);

interface Props {
  name: string;
  /** The buttons at the end. */
  children: ReactNode;
}

function Use({ name, children }: Props) {
  const engine = useEngine();
  const { given } = useOutfit();
  const card = useView().cards.find((c) => c.name === name);
  const use: Card['use'] = card?.use;
  return (
    <>
      <Kicker>{`Your GPG key: ${name}`}</Kicker>
      <H1>{`Use ${name} on this computer.`}</H1>
      <Lead>ritueel made the keys. It changes nothing else on your computer: git and SSH are yours to set up. Each guide ends with a check that it worked.</Lead>
      <ol className="mt-4 mb-4 max-w-[700px]">
        <Row title="Give GnuPG your public key">
          <p className="text-small">
            <T>ritueel saves your public key and these commands as files. Run the commands in a terminal, in the folder of the files, with the card plugged in.</T>
          </p>
          <ul className="my-2 rounded-md border border-line bg-sunk px-3.5 py-2.5 text-small wrap-anywhere">
            {commands(use?.file ?? 'your-public-key.asc').map((command) => (
              <li key={command}>
                <Mono>{command}</Mono>
              </li>
            ))}
          </ul>
          <Button small onClick={() => void engine.act({ do: 'use-save', card: name })}>
            Save as a text file
          </Button>
          {use?.saved && (
            <Quiet say>
              <T>{`Saved in ${use.saved.folder}: ${list(use.saved.files)}.${given ? ` ${given}` : ''}`}</T>
            </Quiet>
          )}
        </Row>
        {GUIDES.map((guide) => (
          <Row key={guide.slug} title={guide.title}>
            <span className="block text-small text-dim">{guide.what}</span>
            <span className="block text-small wrap-anywhere">
              <OutLink to={{ page: 'guide', slug: guide.slug }} />
            </span>
          </Row>
        ))}
      </ol>
      {use && (
        <Quiet>
          <T>{`The address in your key is ${use.address}. Use the same one in git and on GitHub.`}</T>
        </Quiet>
      )}
      <Actions>{children}</Actions>
    </>
  );
}

/** The step of the first key. */
export function UseStep({ step }: StepProps<'use-card'>) {
  const engine = useEngine();
  const { card } = step;
  return (
    <Use name={card}>
      <Button tone="main" onClick={() => void engine.act({ do: 'card-used', card })}>
        Done
      </Button>
      <Button onClick={() => void engine.act({ do: 'card-use-later', card })}>Later</Button>
    </Use>
  );
}

/** "use/<card>": the same page from the card, or from "Left to do". */
export function UsePage({ rest }: { rest: string[] }) {
  const engine = useEngine();
  const { cards, left } = useView();
  const [name = ''] = rest;
  const card = cards.find((c) => c.name === name && c.use);
  if (!card) {
    return (
      <section>
        <H1>This card is not here any more.</H1>
        <Actions>
          <GoTo to={to.cards}>Back</GoTo>
        </Actions>
      </section>
    );
  }
  const open = left.some((l) => l.kind === 'use-card' && l.card === name);
  return (
    <section>
      <Use name={name}>
        {open && (
          <Button tone="main" onClick={() => void engine.act({ do: 'card-used', card: name })}>
            Done
          </Button>
        )}
        <GoTo to={to.keys}>Back</GoTo>
      </Use>
    </section>
  );
}
