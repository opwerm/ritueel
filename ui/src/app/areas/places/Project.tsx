import { useState } from 'react';
import { useEngine } from '../../engine/context';
import { Actions, Button, Field, H1, Lead } from '../../ui/bits';

export function Project() {
  const engine = useEngine();
  const [wrong, setWrong] = useState<{ name?: string; address?: string }>({});

  function answer(form: HTMLFormElement) {
    const data = new FormData(form);
    const name = String(data.get('project') ?? '').trim();
    const address = String(data.get('release-address') ?? '').trim();
    const problems = {
      name: name ? undefined : 'Type the name of the project.',
      address: /^\S+@\S+\.\S+$/.test(address) ? undefined : 'Type an address, like releases@example.org.',
    };
    setWrong(problems);
    if (problems.name || problems.address) form.querySelector<HTMLInputElement>(problems.name ? '#project' : '#release-address')?.focus();
    else void engine.act({ do: 'project', name, address });
  }

  return (
    <>
      <H1>Name your project.</H1>
      <Lead>The name and the release address are written into the key. Everybody who checks a release sees them. No name of a person: the key belongs to the project.</Lead>
      <form
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          answer(e.currentTarget);
        }}
      >
        <Field id="project" label="Name of the project" error={wrong.name} />
        <Field id="release-address" label="Release address" type="email" hint="For example: releases@example.org." error={wrong.address} />
        <Actions>
          <Button type="submit" tone="main">
            Continue
          </Button>
        </Actions>
      </form>
    </>
  );
}
