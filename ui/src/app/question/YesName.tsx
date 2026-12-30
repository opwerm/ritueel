// The typed yes: the person types a name as it is written above the field, and the button stands beside it.
import type { ReactNode } from 'react';
import { ErrorLine, FieldLabel, Input } from '../ui/bits';
import { T } from '../ui/T';

/** A field and the buttons beside it. The place around the form can give the field less room with --sit. */
export const IN_ONE_LINE = 'flex flex-wrap items-center gap-x-3 gap-y-2.5';

/** `id`: the name of the field in the answer. `children`: the buttons. */
export const YesName = ({ id, name, error, children }: { id: string; name: string; error?: string; children: ReactNode }) => (
  <div className="mt-3">
    <FieldLabel light htmlFor={id}>
      Type{' '}
      <b>
        <T>{name}</T>
      </b>{' '}
      to say yes.
    </FieldLabel>
    <div className={IN_ONE_LINE}>
      <div className="max-w-[320px] flex-[1_1_220px]">
        <Input id={id} error={error} autoCapitalize="off" />
      </div>
      {children}
    </div>
    {error && <ErrorLine id={`e-${id}`}>{error}</ErrorLine>}
  </div>
);
