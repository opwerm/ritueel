import { useState } from 'react';
import { useEngine } from '../../engine/context';
import { Actions, Button, Field, H1, Lead } from '../../ui/bits';

export function Who() {
  const engine = useEngine();
  const [wrong, setWrong] = useState<{ name?: string; address?: string }>({});

  function answer(form: HTMLFormElement) {
    const data = new FormData(form);
    const name = String(data.get('name') ?? '').trim();
    const address = String(data.get('address') ?? '').trim();
    const problems = {
      name: name ? undefined : 'Type the name.',
      address: /^\S+@\S+\.\S+$/.test(address) ? undefined : 'Type a mail address, like person@example.org.',
    };
    setWrong(problems);
    if (problems.name || problems.address) form.querySelector<HTMLInputElement>(problems.name ? '#name' : '#address')?.focus();
    else void engine.act({ do: 'who', name, address });
  }

  return (
    <>
      <H1>Whose keys are these?</H1>
      <Lead>The name and the address are written into the keys. People see them. Use the address that GitHub knows.</Lead>
      <form
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          answer(e.currentTarget);
        }}
      >
        <Field id="name" label="Name" error={wrong.name} />
        <Field id="address" label="Mail address" type="email" error={wrong.address} />
        <Actions>
          <Button type="submit" tone="main">
            Continue
          </Button>
        </Actions>
      </form>
    </>
  );
}
