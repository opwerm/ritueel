// The name of the root. It is written into the root certificate, so it takes few signs.
import { useRef, useState } from 'react';
import { useEngine } from '../../engine/context';
import { endsInRoot, ROOT_NAME_LONGEST, rootCertificateNames, rootNameProblem } from '../../engine/root';
import { list } from '../../lib/words';
import { Actions, Button, Field, H1, Lead, Quiet } from '../../ui/bits';
import { T } from '../../ui/T';
import type { StepProps } from '../area';

const WRONG = { empty: 'Type a name.', signs: `Use letters, digits, single spaces and hyphens, at most ${ROOT_NAME_LONGEST}.` };

/** What stands under the field for the name as it is typed now. */
export function NameSaid({ name, labels = [], test }: { name: string; labels?: string[]; test?: boolean }) {
  if (rootNameProblem(name.trim()) || !labels.length) return null;
  const names = rootCertificateNames(name, labels, test);
  return (
    <Quiet say>
      <T>{`${names.length > 1 ? 'Your certificates' : 'Your certificate'} will be called: ${list(names)}`}</T>
      {endsInRoot(name) && <span className="block">ritueel adds the word Root itself. Leave it out of the name.</span>}
    </Quiet>
  );
}

export function Name({ step }: StepProps<'root-name'>) {
  const engine = useEngine();
  const form = useRef<HTMLFormElement>(null);
  const [wrong, setWrong] = useState<string>();
  const [typed, setTyped] = useState('');

  function answer() {
    const field = form.current?.querySelector<HTMLInputElement>('#root-name');
    const name = field?.value.trim() ?? '';
    const problem = rootNameProblem(name);
    setWrong(problem && WRONG[problem]);
    if (problem) field?.focus();
    else void engine.act({ do: 'root-name', name });
  }

  return (
    <>
      <H1>Name your root.</H1>
      <Lead>The name is written into the root certificate. Everybody who trusts your root sees it. It cannot be changed later: a new name is a new root.</Lead>
      <form
        ref={form}
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          answer();
        }}
      >
        <Field id="root-name" label="Name of the root" error={wrong} hint={`For example: Example Lab Root. Letters, digits, spaces and hyphens, at most ${ROOT_NAME_LONGEST}.`} onChange={(e) => setTyped(e.target.value)} />
        <NameSaid name={typed} labels={step.labels} test={step.test} />
        <Actions>
          <Button type="submit" tone="main">
            Continue
          </Button>
        </Actions>
      </form>
    </>
  );
}
