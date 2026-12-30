// The name of the root. It is written into the root certificate, so it takes few signs.
import { useRef, useState } from 'react';
import { useEngine } from '../../engine/context';
import { ROOT_NAME_LONGEST, rootNameProblem } from '../../engine/root';
import { Actions, Button, Field, H1, Lead } from '../../ui/bits';

const WRONG = { empty: 'Type a name.', signs: `Use letters, digits, single spaces and hyphens, at most ${ROOT_NAME_LONGEST}.` };

export function Name() {
  const engine = useEngine();
  const form = useRef<HTMLFormElement>(null);
  const [wrong, setWrong] = useState<string>();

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
        <Field id="root-name" label="Name of the root" error={wrong} hint={`For example: Example Lab Root. Letters, digits, spaces and hyphens, at most ${ROOT_NAME_LONGEST}.`} />
        <Actions>
          <Button type="submit" tone="main">
            Continue
          </Button>
        </Actions>
      </form>
    </>
  );
}
