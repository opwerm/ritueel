// What ritueel asks: a passphrase, a PIN, a yes. This folder is the only place with a field for a secret, and no screen
// imports it: the entry of the page gives it to the app as the Question of the outfit. In the program the same forms stand on
// a page of their own, outside the app.
//
// A secret is read from the form at the moment of the answer and goes to `answer`. It is never in a React state, never in
// an attribute, and the field is emptied after a wrong answer.
import { useEffect, useRef, useState, type ReactNode } from 'react';
import type { Ask, Problem } from '../engine/types';
import { pinField } from '../engine/pin';
import { Actions, Button, Check, ErrorLine, Field, FieldLabel, Input, type FieldProps } from '../ui/bits';
import { T } from '../ui/T';
import { partOf } from './parts';
import { newPinHint, NOT_WEBSITES, pinHint, pinLabel, problemText } from './words';

/** Gives an answer to ritueel. An empty list means that it is taken. */
export type AnswerTo = (ask: Ask, fields: Record<string, string>) => Problem[] | Promise<Problem[]>;

interface Props {
  ask: Ask;
  go: string;
  children?: ReactNode;
  answer: AnswerTo;
}

/** An answer that is wrong as a whole is typed again. One that has a wrong form can be corrected. */
const TYPE_AGAIN: ReadonlySet<Problem['why']> = new Set<Problem['why']>(['wrong', 'locked', 'not-same']);

/** A field and the buttons beside it. The place around the form can give the field less room with --sit. */
const IN_ONE_LINE = 'flex flex-wrap items-center gap-x-3 gap-y-2.5';

export function QuestionForm({ ask, go, children, answer }: Props) {
  const form = useRef<HTMLFormElement>(null);
  const [problems, setProblems] = useState<Problem[]>([]);
  const [show, setShow] = useState(false);

  useEffect(() => {
    const fields = problems.flatMap((p) => {
      const field = form.current?.elements.namedItem(p.field);
      if (!(field instanceof HTMLInputElement)) return [];
      if (TYPE_AGAIN.has(p.why)) field.value = '';
      return [field];
    });
    fields[0]?.focus();
  }, [problems]);

  async function send(at: HTMLFormElement) {
    const fields: Record<string, string> = {};
    for (const [name, value] of new FormData(at)) if (typeof value === 'string') fields[name] = value;
    setProblems(await answer(ask, fields));
  }

  const part = partOf(ask.kind);
  const errorOf = (field: string) => {
    const problem = problems.find((p) => p.field === field);
    return problem && (part ? part.problem(ask, problem) : problemText(ask, problem));
  };
  const secret = (id: string, label: ReactNode, more: Partial<FieldProps> = {}) => <Field id={id} label={label} type={show ? 'text' : 'password'} error={errorOf(id)} {...more} />;
  const showBox = (
    <Check checked={show} onChange={setShow}>
      Show what I type
    </Check>
  );
  const answerButton = (tone: 'main' | 'danger' = 'main') => (
    <Button type="submit" tone={tone}>
      {go}
    </Button>
  );
  const button = answerButton();
  const buttons = (
    <Actions close>
      {button}
      {children}
    </Actions>
  );

  let body: ReactNode;
  switch (ask.kind) {
    case 'open':
      // With other buttons beside it, all stand in one line, so that the main button is seen without scrolling.
      body = children ? (
        <>
          <div className="mb-2.5">
            <FieldLabel htmlFor="passphrase">
              Your passphrase <span className="ml-1.5 text-small font-normal text-dim">the one that you chose for ritueel</span>
            </FieldLabel>
            <div className={IN_ONE_LINE}>
              <div className="max-w-[440px] flex-[1_1_var(--sit,240px)]">
                <Input id="passphrase" type={show ? 'text' : 'password'} error={errorOf('passphrase')} />
              </div>
              {button}
              {children}
            </div>
            {errorOf('passphrase') && <ErrorLine id="e-passphrase">{errorOf('passphrase') ?? ''}</ErrorLine>}
          </div>
          {showBox}
        </>
      ) : (
        <>
          {secret('passphrase', 'Your passphrase', { hint: 'The one that you chose for ritueel.' })}
          {showBox}
          {button}
        </>
      );
      break;
    case 'new-passphrase':
      body = (
        <>
          {secret('passphrase', 'Passphrase', { hint: `${ask.shortest} characters or more. A few words are fine.` })}
          {secret('passphrase-again', 'The same passphrase again')}
          {showBox}
          {buttons}
        </>
      );
      break;
    case 'old-key':
      body = (
        <>
          {secret('old-passphrase', 'Passphrase of the old key', { hint: 'It stays in this window.' })}
          {showBox}
          {buttons}
        </>
      );
      break;
    case 'new-pin':
      body = (
        <>
          {secret(pinField(ask.pin.card), pinLabel(ask.pin), { mono: true, hint: newPinHint(ask.pin) })}
          {showBox}
          {buttons}
        </>
      );
      break;
    case 'begin':
      body = (
        <>
          {ask.pins.length > 0 && (
            <>
              <div className="grid grid-cols-[repeat(auto-fit,minmax(150px,210px))] gap-x-4 [--field-gap:8px]">
                {ask.pins.map((pin) => (
                  <Field key={pin.card} id={pinField(pin.card)} label={pinLabel(pin)} type={show ? 'text' : 'password'} mono hint={pinHint(pin)} error={errorOf(pinField(pin.card))} />
                ))}
              </div>
              <p className="mb-3.5 text-small text-dim">{ask.pins.length > 1 ? 'These are not the PINs you use for websites.' : NOT_WEBSITES}</p>
            </>
          )}
          {ask.oldKey && secret('old-passphrase', 'Passphrase of the old key')}
          {(ask.pins.length > 0 || ask.oldKey) && showBox}
          {buttons}
        </>
      );
      break;
    case 'yes': {
      const error = errorOf('yes-name');
      body = (
        <div className="mt-3">
          <FieldLabel light htmlFor="yes-name">
            Type{' '}
            <b>
              <T>{ask.name}</T>
            </b>{' '}
            to say yes.
          </FieldLabel>
          <div className={IN_ONE_LINE}>
            <div className="max-w-[320px] flex-[1_1_220px]">
              <Input id="yes-name" error={error} autoCapitalize="off" />
            </div>
            {button}
            {children}
          </div>
          {error && <ErrorLine id="e-yes-name">{error}</ErrorLine>}
        </div>
      );
      break;
    }
    default:
      body = part?.form(ask, { secret, errorOf, showBox, button: answerButton, others: children });
  }

  return (
    <form
      ref={form}
      noValidate
      autoComplete="off"
      onSubmit={(e) => {
        e.preventDefault();
        void send(e.currentTarget);
      }}
    >
      {body}
    </form>
  );
}
