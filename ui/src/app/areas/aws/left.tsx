// The lines of "Left to do" about a signing key in AWS KMS: what the release workflow needs, to copy by hand, and a key
// that a run left and that is not bound. They have no button: ritueel cannot see the workflow or delete a key.
import type { ReactNode } from 'react';
import type { AwsLeft } from '../../engine/aws';
import { Mono } from '../../ui/T';
import { TaskBox } from '../first/left';

export const WorkflowLine = ({ left }: { left: Extract<AwsLeft, { kind: 'release-workflow' }> }) => (
  <TaskBox button={null}>
    <b>Put these into your release workflow:</b>
    <span className="block text-small">
      Key: <Mono>{left.key}</Mono>
    </span>
    <span className="block text-small">
      Region: <Mono>{left.region}</Mono>
    </span>
    <span className="block text-small">
      Signing role: <Mono>{left.role}</Mono>
    </span>
  </TaskBox>
);

type KeyLeft = Extract<AwsLeft, { kind: 'signing-key-left' }>;

/** What can be done with a key whose name is known. Only a key that is not wanted is deleted. */
const way = ({ why, name }: KeyLeft): ReactNode => {
  switch (why) {
    case 'stands':
      return '“Add a signing key” on the page of your key goes on with it. When you do not want it, delete it.';
    case 'apply':
      return 'Another signing key signs already, so only ritueel apply goes on with this one. When you do not want it, delete it.';
    case 'entry':
      return (
        <>
          The entry <Mono>{name}</Mono> of this key in ritueel.yaml is gone or was changed. Put it back as it was, and “Add a signing key” on the page of
          your key goes on with this key. When you do not want it, delete it.
        </>
      );
    case 'unused':
      return 'ritueel does not use it.';
  }
};

/** ritueel does not ask AWS for the key: a key with no name may not be there, and the line stays when the key is deleted. */
export const KeyLeftLine = ({ left }: { left: KeyLeft }) => (
  <TaskBox button={null}>
    <b>{left.key ? 'A run left a signing key in your AWS account. It costs money until it is deleted.' : 'A run may have left a signing key in your AWS account.'}</b>
    <span className="block text-small">
      Account <Mono>{left.account}</Mono>, Region <Mono>{left.region}</Mono>
    </span>
    {left.key ? (
      <>
        <span className="block text-small">
          Key: <Mono>{left.key}</Mono>
        </span>
        <span className="block text-small">{way(left)}</span>
      </>
    ) : (
      <>
        <span className="block text-small">
          Its name did not come back. It has the description <Mono>{`a signing key of ritueel: ${left.name}`}</Mono> and the tag{' '}
          <Mono>ritueel:openpgp-created</Mono> with the value <Mono>{left.created ?? ''}</Mono>.
        </span>
        {left.not && (
          <span className="block text-small">
            It is not <Mono>{left.not}</Mono>, which a main key signed for.
          </span>
        )}
        <span className="block text-small">
          When you find a key with both, ritueel does not use it, and it costs money until it is deleted. When no key has both, nothing is left.
        </span>
      </>
    )}
    <span className="block text-small">
      The role <Mono>{left.role}</Mono> schedules the deletion, with a waiting period of 30 days, in the AWS console under KMS or with aws kms
      schedule-key-deletion. ritueel does not look into your account, so this line stays {left.key ? 'after that' : 'in any case'}.
    </span>
  </TaskBox>
);
